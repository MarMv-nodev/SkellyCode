use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use notify_debouncer_mini::{
    DebounceEventResult, DebouncedEventBatch, Debouncer, new_debouncer,
    notify::{RecommendedWatcher, RecursiveMode},
};
use serde::{Deserialize, Serialize};
use skellycode_core::{
    DiscoveryStats, EdgeKind, LocalEmbedder, NodeKind, OverviewReport, ProjectConfig,
    ProjectIdentity, ProjectPaths, RefreshPolicyMode, ScaleTier, SkellyStore, SnapshotKind,
    TIER1_MAX_FILES, TraverseDirection, ValidatedProfile, VfsMode, annotations_fingerprint,
    clear_all_snapshots, create_dir_all_private, default_local_model_id, delete_snapshot,
    format_overview_compact, format_search_compact, format_traverse_compact,
    frame_untrusted_output, harden_file_mode_private, is_code_workspace, load_annotations,
    load_effective_config, load_profile, profile_identity, read_snapshot_input_bounded,
    redact_sensitive, resolve_embeddings_policy, resolve_local_model_id, resolve_project_identity,
    resolve_project_paths, rrf_fuse_hits, sanitize_inline_untrusted, should_activate_embeddings,
    write_annotation, write_snapshot_private,
};
use skellycode_graph::{
    TransientGraph, find_bridge, find_bridge_with_graph, format_bridge_compact,
    run_transient_analytics,
};
use skellycode_parse::{
    IndexStats, PARSER_VERSION, index_os_profile, index_repository,
    snapshot::normalize_snapshot_text,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Cross-platform advisory OS file lock (`std::fs::File::lock`/`try_lock`, Rust 1.89+)
/// on the sentinel `index.lock` file (NEVER `graph.db`), preventing cold-index stampedes.
struct IndexLock {
    _file: std::fs::File,
}

impl IndexLock {
    fn open_lock_file(cache_dir: &Path) -> Option<std::fs::File> {
        let _ = create_dir_all_private(cache_dir);
        let p = cache_dir.join("index.lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&p)
            .ok()?;
        harden_file_mode_private(&p);
        Some(f)
    }

    fn try_acquire(cache_dir: &Path) -> Option<Self> {
        let file = Self::open_lock_file(cache_dir)?;
        file.try_lock().ok()?;
        Some(Self { _file: file })
    }

    fn acquire_blocking(cache_dir: &Path) -> Option<Self> {
        let file = Self::open_lock_file(cache_dir)?;
        file.lock().ok()?;
        Some(Self { _file: file })
    }
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".skellycode",
    "vendor",
    "thirdparty",
    "third_party",
];

fn default_watch_limit() -> usize {
    static WATCH_LIMIT: OnceLock<usize> = OnceLock::new();
    *WATCH_LIMIT.get_or_init(|| {
        #[cfg(target_os = "linux")]
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
            && let Ok(max_w) = raw.trim().parse::<usize>()
        {
            return (max_w / 8).clamp(2048, 8192);
        }
        4096
    })
}

fn fmt_or_json<T: Serialize>(
    val: &T,
    json: bool,
    compact: impl FnOnce() -> String,
) -> Result<String> {
    let raw = if json {
        serde_json::to_string_pretty(val)?
    } else {
        compact()
    };
    Ok(redact_sensitive(&raw))
}

pub fn resolve_root(root: Option<&Path>) -> Result<PathBuf> {
    match root {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().context("failed to determine current working directory"),
    }
}

fn maybe_refresh_analytics(store: &mut SkellyStore, stats: &IndexStats) -> Result<()> {
    if stats.updated_files > 0 || stats.removed_files > 0 {
        let analytics_ready = store.get_meta("analytics_version")?.is_some();
        let changed_n = stats.updated_files + stats.removed_files;
        if !analytics_ready
            || !ScaleTier::from_file_count(stats.total_files).batches_incremental_analytics()
            || changed_n >= 25
        {
            run_transient_analytics(store)
                .context("failed to refresh transient graph analytics")?;
        } else {
            let dirty = store
                .get_meta("analytics_dirty_edits")?
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0)
                + changed_n;
            if dirty >= 25 {
                run_transient_analytics(store)
                    .context("failed to refresh transient graph analytics")?;
            } else {
                store.set_meta("analytics_dirty_edits", &dirty.to_string())?;
            }
        }
    }
    Ok(())
}

fn refresh_opened_locked(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
) -> Result<IndexStats> {
    let stats = index_repository(identity, paths, store)?;
    maybe_refresh_analytics(store, &stats)?;
    Ok(stats)
}

fn refresh_mode_label(profile: &ValidatedProfile) -> String {
    match profile.profile.refresh.mode {
        RefreshPolicyMode::Manual => "manual".to_string(),
        RefreshPolicyMode::Ttl => {
            format!("ttl:{}s", profile.profile.refresh.ttl_secs.unwrap_or(3600))
        }
    }
}

fn write_profile_meta(
    store: &mut SkellyStore,
    profile: &ValidatedProfile,
    stats: &IndexStats,
) -> Result<()> {
    let runs = store
        .get_meta("profile_index_runs")?
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        + 1;
    let roots_json: Vec<serde_json::Value> = profile
        .roots
        .iter()
        .map(|r| {
            serde_json::json!({
                "path": r.canon_path.to_string_lossy(),
                "dev": r.dev,
                "fs_type": r.fs_type,
                "is_anchor": r.is_anchor,
                "optional": r.optional,
            })
        })
        .collect();
    store.set_meta("profile_name", &profile.name)?;
    store.set_meta("profile_fingerprint", &profile.fingerprint)?;
    store.set_meta("profile_refresh", &refresh_mode_label(profile))?;
    store.set_meta("profile_indexed_at", &Utc::now().to_rfc3339())?;
    store.set_meta("profile_index_runs", &runs.to_string())?;
    store.set_meta("profile_stats", &serde_json::to_string(&stats.skipped)?)?;
    store.set_meta("profile_roots", &serde_json::to_string(&roots_json)?)?;
    Ok(())
}

fn refresh_profile_locked(
    profile: &ValidatedProfile,
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
) -> Result<IndexStats> {
    let stats = index_os_profile(profile, identity, paths, store)?;
    maybe_refresh_analytics(store, &stats)?;
    write_profile_meta(store, profile, &stats)?;
    Ok(stats)
}

fn profile_db_parser_check(name: &str, store: &SkellyStore) -> Result<()> {
    let ver = store.get_meta("parser_version")?;
    if ver.as_deref() != Some(PARSER_VERSION) {
        let got = ver.as_deref().unwrap_or("none");
        bail!(
            "OS profile '{name}' index uses parser v{got} (expected v{PARSER_VERSION}); run: skellycode index --profile {name}"
        );
    }
    Ok(())
}

fn profile_overview_header_line(store: &SkellyStore, profile: &ValidatedProfile) -> String {
    let indexed = store
        .get_meta("profile_indexed_at")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".into());
    let sk: DiscoveryStats = store
        .get_meta("profile_stats")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    format!(
        "profile: {} | refresh={} | roots={} | indexed={} | skipped=sens:{},perm:{}f/{}d,excl:{},xdev:{},sym:{}\n",
        sanitize_inline_untrusted(&profile.name),
        refresh_mode_label(profile),
        profile.roots.len(),
        sanitize_inline_untrusted(&indexed),
        sk.sensitive,
        sk.permission_files,
        sk.permission_dirs,
        sk.excluded,
        sk.xdev,
        sk.symlinks
    )
}

fn inject_profile_header(compact: String, header_line: &str) -> String {
    if let Some(pos) = compact.find('\n') {
        let mut out = String::with_capacity(compact.len() + header_line.len());
        out.push_str(&compact[..=pos]);
        out.push_str(header_line);
        out.push_str(&compact[pos + 1..]);
        out
    } else {
        format!("{compact}\n{header_line}")
    }
}

fn profile_ttl_expired(store: &SkellyStore, ttl: Duration) -> bool {
    let Some(raw) = store.get_meta("profile_indexed_at").ok().flatten() else {
        return true;
    };
    let Ok(ts) = DateTime::parse_from_rfc3339(&raw) else {
        return true;
    };
    let Ok(age) = Utc::now()
        .signed_duration_since(ts.with_timezone(&Utc))
        .to_std()
    else {
        return false;
    };
    age >= ttl
}

fn open_profile_store(
    profile: &ValidatedProfile,
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    read_only_manual: bool,
) -> Result<SkellyStore> {
    match profile.profile.refresh.mode {
        RefreshPolicyMode::Manual => {
            if !paths.db_path.exists() {
                bail!(
                    "OS profile '{}' is not indexed yet; run: skellycode index --profile {}",
                    profile.name,
                    profile.name
                );
            }
            let store = if read_only_manual {
                SkellyStore::open_read_only(&paths.db_path)?
            } else {
                SkellyStore::open(&paths.db_path)?
            };
            profile_db_parser_check(&profile.name, &store)?;
            Ok(store)
        }
        RefreshPolicyMode::Ttl => {
            let ttl = Duration::from_secs(profile.profile.refresh.ttl_secs.unwrap_or(3600));
            let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
            let mut store = SkellyStore::open(&paths.db_path)?;
            let needs_refresh = store.get_meta("parser_version")?.as_deref()
                != Some(PARSER_VERSION)
                || store.get_meta("profile_fingerprint")?.as_deref()
                    != Some(profile.fingerprint.as_str())
                || profile_ttl_expired(&store, ttl);
            if needs_refresh {
                refresh_profile_locked(profile, identity, paths, &mut store)?;
            }
            Ok(store)
        }
    }
}

fn open_profile_for_mode(
    name: &str,
    read_only_manual: bool,
) -> Result<(ValidatedProfile, ProjectIdentity, ProjectPaths, SkellyStore)> {
    let profile = load_profile(name)?;
    let identity = profile_identity(&profile.name);
    let paths = resolve_project_paths(&identity)?;
    let store = open_profile_store(&profile, &identity, &paths, read_only_manual)?;
    Ok((profile, identity, paths, store))
}

/// Strictly read-only profile open in `Manual` mode (never reindexes or writes).
pub fn open_profile_for_read(
    name: &str,
) -> Result<(ValidatedProfile, ProjectIdentity, ProjectPaths, SkellyStore)> {
    open_profile_for_mode(name, true)
}

pub fn open_and_refresh(
    root: Option<&Path>,
) -> Result<(ProjectIdentity, ProjectPaths, SkellyStore, IndexStats)> {
    let identity = resolve_project_identity(&resolve_root(root)?)?;
    let paths = resolve_project_paths(&identity)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let mut store = SkellyStore::open(&paths.db_path)?;
    let stats = refresh_opened_locked(&identity, &paths, &mut store)?;
    Ok((identity, paths, store, stats))
}

pub fn watcher_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "inotify"
    }
    #[cfg(target_os = "macos")]
    {
        "FSEvents"
    }
    #[cfg(windows)]
    {
        "ReadDirectoryChangesW"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        "notify"
    }
}

fn path_in_skip_dirs(root: &Path, event_path: &Path) -> bool {
    let rel = event_path.strip_prefix(root).unwrap_or(event_path);
    rel.components().any(|c| {
        let name = c.as_os_str().to_string_lossy();
        SKIP_DIRS.contains(&name.as_ref())
    })
}

/// Cross-platform debounced OS filesystem watcher (`notify-debouncer-mini`:
/// Linux `inotify`, macOS `FSEvents`, Windows `ReadDirectoryChangesW`).
/// Filters ignored directories BEFORE registering watches on Linux and in callbacks everywhere.
struct DirWatcher {
    _debouncer: Debouncer<RecommendedWatcher>,
    dirty: Arc<AtomicBool>,
    needs_rewatch: Arc<AtomicBool>,
}

impl DirWatcher {
    fn watch_tree(root: &Path, max_dirs: usize) -> std::result::Result<Self, String> {
        let dirty = Arc::new(AtomicBool::new(false));
        let needs_rewatch = Arc::new(AtomicBool::new(false));
        let dirty_cb = Arc::clone(&dirty);
        let rewatch_cb = Arc::clone(&needs_rewatch);
        let root_cb = root.to_path_buf();

        let mut debouncer = new_debouncer(
            Duration::from_millis(50),
            move |res: DebounceEventResult| match res {
                Ok(DebouncedEventBatch::Events(events)) => {
                    let mut saw_relevant = false;
                    let mut saw_dir_change = false;
                    for ev in events {
                        if path_in_skip_dirs(&root_cb, &ev.path) {
                            continue;
                        }
                        saw_relevant = true;
                        if ev.path.is_dir() || !ev.path.exists() {
                            saw_dir_change = true;
                        }
                    }
                    if saw_relevant {
                        dirty_cb.store(true, Ordering::Release);
                    }
                    #[cfg(target_os = "linux")]
                    if saw_dir_change {
                        rewatch_cb.store(true, Ordering::Release);
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = saw_dir_change;
                }
                Ok(DebouncedEventBatch::Rescan) | Err(_) => {
                    dirty_cb.store(true, Ordering::Release);
                    rewatch_cb.store(true, Ordering::Release);
                }
                Ok(_) => {}
            },
        )
        .map_err(|e| {
            format!(
                "failed to initialize {} watcher: {e}",
                watcher_backend_name()
            )
        })?;

        #[cfg(target_os = "linux")]
        {
            let mut stack = vec![root.to_path_buf()];
            let mut count = 0usize;
            while let Some(dir) = stack.pop() {
                if count >= max_dirs {
                    return Err(format!(
                        "non-ignored directory count exceeds inotify budget ({max_dirs})"
                    ));
                }
                debouncer
                    .watcher()
                    .watch(&dir, RecursiveMode::NonRecursive)
                    .map_err(|e| format!("inotify watch failed at {}: {e}", dir.display()))?;
                count += 1;
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for e in rd.flatten() {
                    if !e.file_type().is_ok_and(|t| t.is_dir()) {
                        continue;
                    }
                    let name = e.file_name();
                    if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                        continue;
                    }
                    stack.push(e.path());
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = max_dirs;
            debouncer
                .watcher()
                .watch(root, RecursiveMode::Recursive)
                .map_err(|e| format!("{} recursive watch failed: {e}", watcher_backend_name()))?;
        }

        Ok(Self {
            _debouncer: debouncer,
            dirty,
            needs_rewatch,
        })
    }

    /// Returns `(is_dirty, needs_rewatch)` and clears both flags atomically.
    fn poll_dirty(&self) -> (bool, bool) {
        (
            self.dirty.swap(false, Ordering::AcqRel),
            self.needs_rewatch.swap(false, Ordering::AcqRel),
        )
    }
}

/// Read-only watcher health diagnostic used by `skellycode doctor`.
pub fn check_watcher_health(root: &Path) -> (bool, String) {
    let backend = watcher_backend_name();
    let limit = default_watch_limit();
    #[cfg(target_os = "linux")]
    {
        let mut stack = vec![root.to_path_buf()];
        let mut count = 0usize;
        while let Some(dir) = stack.pop() {
            count += 1;
            if count > limit {
                return (
                    false,
                    format!(
                        "degraded ({backend}: >{limit} non-ignored dirs; falls back to 2s scan — increase fs.inotify.max_user_watches)"
                    ),
                );
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = e.file_name();
                if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    continue;
                }
                stack.push(e.path());
            }
        }
        (
            true,
            format!("native {backend} ({count} dirs, budget={limit})"),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = limit;
        match DirWatcher::watch_tree(root, limit) {
            Ok(_) => (true, format!("native {backend} (recursive)")),
            Err(reason) => (false, format!("degraded ({reason}; falls back to 2s scan)")),
        }
    }
}

const MAX_CACHED_REPOS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshMode {
    Watcher,
    Poll2s,
    Manual,
    Ttl(Duration),
}

struct CachedRepo {
    identity: ProjectIdentity,
    paths: ProjectPaths,
    store: SkellyStore,
    watcher: Option<DirWatcher>,
    watcher_exceeded: bool,
    refresh: RefreshMode,
    profile: Option<ValidatedProfile>,
    last_fs_scan: Instant,
    last_data_ver: i64,
    last_ann_sig: String,
    cached_config: ProjectConfig,
    transient_graph: Option<TransientGraph>,
    in_degrees: Option<HashMap<String, u32>>,
    cached_overview: Option<((usize, bool), OverviewReport)>,
}

struct RepoSlot {
    repo: Arc<Mutex<CachedRepo>>,
    last_used: Instant,
}

/// Persistent warm session cache for long-lived MCP servers:
/// keeps SQLite WAL, mmap, prepared statements, lazy `TransientGraph`, and `OverviewReport` hot,
/// using kernel `inotify` (1 µs poll) to invalidate immediately with 0 ms staleness on any edit.
/// OS profiles opt into `Manual` or `Ttl` refresh and never attach watchers or 2 s polling.
/// Separates the short-lived map lock from per-repository locks so concurrent MCP calls across
/// different repositories never block one another.
#[derive(Default)]
pub struct RepoSessionCache {
    repos: Mutex<HashMap<PathBuf, RepoSlot>>,
    profile_anchors: Vec<(PathBuf, ValidatedProfile)>,
}

impl RepoSessionCache {
    pub fn with_profiles(profiles: Vec<ValidatedProfile>) -> Self {
        let mut anchors = Vec::new();
        for p in profiles {
            if let Some(a) = p.anchor.clone() {
                anchors.push((a, p));
            }
        }
        // Longest anchor prefix wins if nested (validated disjoint at MCP startup).
        anchors.sort_by_key(|a| std::cmp::Reverse(a.0.as_os_str().len()));
        Self {
            repos: Mutex::new(HashMap::new()),
            profile_anchors: anchors,
        }
    }

    fn match_profile_for_root(&self, canon_input: &Path) -> Option<&ValidatedProfile> {
        self.profile_anchors
            .iter()
            .find(|(anchor, _)| canon_input.starts_with(anchor))
            .map(|(_, p)| p)
    }

    fn get_or_open_repo(&self, root: Option<&Path>) -> Result<(Arc<Mutex<CachedRepo>>, bool)> {
        let raw_key = resolve_root(root)?;
        let canon_input = dunce::canonicalize(&raw_key).unwrap_or(raw_key);

        if let Some(profile) = self.match_profile_for_root(&canon_input) {
            let synth_key = PathBuf::from(format!("\0profile:{}", profile.name));
            {
                let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = map.get_mut(&synth_key) {
                    slot.last_used = Instant::now();
                    return Ok((Arc::clone(&slot.repo), false));
                }
            }
            let identity = profile_identity(&profile.name);
            debug_assert_eq!(identity.vfs_mode, VfsMode::OsProfile);
            let paths = resolve_project_paths(&identity)?;
            let refresh = match profile.profile.refresh.mode {
                RefreshPolicyMode::Manual => RefreshMode::Manual,
                RefreshPolicyMode::Ttl => RefreshMode::Ttl(Duration::from_secs(
                    profile.profile.refresh.ttl_secs.unwrap_or(3600),
                )),
            };
            let store = open_profile_store(profile, &identity, &paths, true)?;
            let last_data_ver = store.data_version().unwrap_or(0);
            let last_ann_sig = annotations_fingerprint(&paths);
            let cached_config = load_effective_config(&paths);
            let now = Instant::now();
            let opened = Arc::new(Mutex::new(CachedRepo {
                identity,
                paths,
                store,
                watcher: None,
                watcher_exceeded: false,
                refresh,
                profile: Some(profile.clone()),
                last_fs_scan: now,
                last_data_ver,
                last_ann_sig,
                cached_config,
                transient_graph: None,
                in_degrees: None,
                cached_overview: None,
            }));
            return Ok((self.insert_slot(synth_key, opened, now), true));
        }

        {
            let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&canon_input) {
                slot.last_used = Instant::now();
                return Ok((Arc::clone(&slot.repo), false));
            }
        }

        let identity = resolve_project_identity(&canon_input)?;
        let wt_key = dunce::canonicalize(&identity.worktree_root)
            .unwrap_or_else(|_| identity.worktree_root.clone());
        {
            let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&wt_key) {
                slot.last_used = Instant::now();
                return Ok((Arc::clone(&slot.repo), false));
            }
        }

        // Cold open & initial index outside the global map lock so other repos stay unblocked.
        let watch_limit = default_watch_limit();
        let paths = resolve_project_paths(&identity)?;
        let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
        let mut store = SkellyStore::open(&paths.db_path)?;
        // Establish watcher BEFORE indexing on standard local FS; skip recursive walk on VFS/sparse repos to avoid hydrating virtual trees.
        let watcher = if identity.vfs_mode == VfsMode::Standard {
            DirWatcher::watch_tree(&identity.worktree_root, watch_limit).ok()
        } else {
            None
        };
        let watcher_exceeded = watcher.is_none();
        let refresh = if watcher.is_some() {
            RefreshMode::Watcher
        } else {
            RefreshMode::Poll2s
        };
        refresh_opened_locked(&identity, &paths, &mut store)?;
        let last_data_ver = store.data_version().unwrap_or(0);
        let last_ann_sig = annotations_fingerprint(&paths);
        let cached_config = load_effective_config(&paths);
        let now = Instant::now();
        let opened = Arc::new(Mutex::new(CachedRepo {
            identity,
            paths,
            store,
            watcher,
            watcher_exceeded,
            refresh,
            profile: None,
            last_fs_scan: now,
            last_data_ver,
            last_ann_sig,
            cached_config,
            transient_graph: None,
            in_degrees: None,
            cached_overview: None,
        }));

        let existing = self.insert_slot(wt_key, opened, now);
        Ok((existing, true))
    }

    fn insert_slot(
        &self,
        key: PathBuf,
        opened: Arc<Mutex<CachedRepo>>,
        now: Instant,
    ) -> Arc<Mutex<CachedRepo>> {
        let (existing_opt, evicted_opt) = {
            let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get_mut(&key) {
                existing.last_used = Instant::now();
                (Some(Arc::clone(&existing.repo)), None)
            } else {
                let evicted = if map.len() >= MAX_CACHED_REPOS
                    && let Some(oldest_k) = map
                        .iter()
                        .min_by_key(|(_, s)| s.last_used)
                        .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_k)
                } else {
                    None
                };
                map.insert(
                    key,
                    RepoSlot {
                        repo: Arc::clone(&opened),
                        last_used: now,
                    },
                );
                (None, evicted)
            }
        };
        drop(evicted_opt);
        if let Some(existing) = existing_opt {
            drop(opened);
            existing
        } else {
            opened
        }
    }

    fn invalidate_caches(repo: &mut CachedRepo) {
        repo.transient_graph = None;
        repo.in_degrees = None;
        repo.cached_overview = None;
        repo.last_data_ver = repo.store.data_version().unwrap_or(0);
        repo.last_ann_sig = annotations_fingerprint(&repo.paths);
        repo.cached_config = load_effective_config(&repo.paths);
    }

    fn ensure_fresh(repo: &mut CachedRepo) -> Result<()> {
        let cur_dv = repo.store.data_version().unwrap_or(0);
        let cur_ann = annotations_fingerprint(&repo.paths);
        let db_or_ann_changed = cur_dv != repo.last_data_ver || cur_ann != repo.last_ann_sig;

        match repo.refresh {
            RefreshMode::Manual => {
                // Never scan filesystem or reindex in manual OS-profile mode; only drop in-memory caches when DB/notes change externally.
                if db_or_ann_changed {
                    Self::invalidate_caches(repo);
                }
            }
            RefreshMode::Ttl(ttl) => {
                if profile_ttl_expired(&repo.store, ttl) {
                    if let Some(profile_name) = repo.profile.as_ref().map(|p| p.name.clone()) {
                        let _lock = IndexLock::acquire_blocking(&repo.paths.worktree_cache_dir);
                        // Re-check expiration under the lock and reload the profile from disk so root/mode/denylist/refresh edits apply live.
                        let fresh_profile = load_profile(&profile_name)?;
                        let new_refresh = match fresh_profile.profile.refresh.mode {
                            RefreshPolicyMode::Manual => RefreshMode::Manual,
                            RefreshPolicyMode::Ttl => RefreshMode::Ttl(Duration::from_secs(
                                fresh_profile.profile.refresh.ttl_secs.unwrap_or(3600),
                            )),
                        };
                        if new_refresh == RefreshMode::Manual {
                            repo.profile = Some(fresh_profile);
                            repo.refresh = RefreshMode::Manual;
                            if db_or_ann_changed {
                                Self::invalidate_caches(repo);
                            }
                            return Ok(());
                        }
                        let effective_ttl = match new_refresh {
                            RefreshMode::Ttl(d) => d,
                            _ => ttl,
                        };
                        let needs = repo.store.get_meta("parser_version")?.as_deref()
                            != Some(PARSER_VERSION)
                            || repo.store.get_meta("profile_fingerprint")?.as_deref()
                                != Some(fresh_profile.fingerprint.as_str())
                            || profile_ttl_expired(&repo.store, effective_ttl);
                        if needs {
                            let stats = refresh_profile_locked(
                                &fresh_profile,
                                &repo.identity,
                                &repo.paths,
                                &mut repo.store,
                            )?;
                            repo.profile = Some(fresh_profile);
                            repo.refresh = new_refresh;
                            repo.last_fs_scan = Instant::now();
                            if stats.updated_files > 0
                                || stats.removed_files > 0
                                || db_or_ann_changed
                            {
                                Self::invalidate_caches(repo);
                            } else {
                                repo.last_data_ver = repo.store.data_version().unwrap_or(0);
                                repo.last_ann_sig = annotations_fingerprint(&repo.paths);
                            }
                        } else {
                            repo.profile = Some(fresh_profile);
                            repo.refresh = new_refresh;
                            if db_or_ann_changed {
                                Self::invalidate_caches(repo);
                            }
                        }
                    }
                } else if db_or_ann_changed {
                    Self::invalidate_caches(repo);
                }
            }
            RefreshMode::Watcher | RefreshMode::Poll2s => {
                let watch_limit = default_watch_limit();
                let (fs_dirty, needs_rewatch) = match repo.watcher.as_ref() {
                    Some(w) => w.poll_dirty(),
                    None => (repo.last_fs_scan.elapsed() >= Duration::from_secs(2), false),
                };
                if fs_dirty || db_or_ann_changed {
                    if needs_rewatch
                        && !repo.watcher_exceeded
                        && repo.identity.vfs_mode == VfsMode::Standard
                    {
                        repo.watcher =
                            DirWatcher::watch_tree(&repo.identity.worktree_root, watch_limit).ok();
                        if repo.watcher.is_none() {
                            repo.watcher_exceeded = true;
                            repo.refresh = RefreshMode::Poll2s;
                        }
                    }
                    let _lock = IndexLock::acquire_blocking(&repo.paths.worktree_cache_dir);
                    let stats =
                        refresh_opened_locked(&repo.identity, &repo.paths, &mut repo.store)?;
                    repo.last_fs_scan = Instant::now();
                    if stats.updated_files > 0 || stats.removed_files > 0 || db_or_ann_changed {
                        Self::invalidate_caches(repo);
                    } else {
                        repo.last_data_ver = repo.store.data_version().unwrap_or(0);
                        repo.last_ann_sig = annotations_fingerprint(&repo.paths);
                        repo.cached_config = load_effective_config(&repo.paths);
                    }
                }
            }
        }
        Ok(())
    }

    fn with_cached_repo<T>(
        &self,
        root: Option<&Path>,
        f: impl FnOnce(&mut CachedRepo) -> Result<T>,
    ) -> Result<T> {
        let (repo_arc, first_open) = self.get_or_open_repo(root)?;
        let mut repo = repo_arc.lock().unwrap_or_else(|e| e.into_inner());
        if !first_open {
            Self::ensure_fresh(&mut repo)?;
        }
        f(&mut repo)
    }

    #[cfg(test)]
    pub fn with_repo<T>(
        &self,
        root: Option<&Path>,
        f: impl FnOnce(&ProjectIdentity, &ProjectPaths, &mut SkellyStore) -> Result<T>,
    ) -> Result<T> {
        self.with_cached_repo(root, |repo| {
            let res = f(&repo.identity, &repo.paths, &mut repo.store);
            let new_dv = repo.store.data_version().unwrap_or(repo.last_data_ver);
            let new_ann = annotations_fingerprint(&repo.paths);
            if new_dv != repo.last_data_ver || new_ann != repo.last_ann_sig {
                repo.transient_graph = None;
                repo.in_degrees = None;
                repo.cached_overview = None;
                repo.cached_config = load_effective_config(&repo.paths);
                repo.last_data_ver = new_dv;
                repo.last_ann_sig = new_ann;
            }
            res
        })
    }

    pub fn annotate_cached(
        &self,
        root: Option<&Path>,
        target_id: &str,
        summary: &str,
        tags: &[String],
        invariants: &[String],
    ) -> Result<String> {
        self.with_cached_repo(root, |repo| {
            let res = if repo.identity.vfs_mode == VfsMode::OsProfile
                && repo.refresh == RefreshMode::Manual
            {
                // Manual OS profile handles stay read-only for queries; open a short-lived writer only for annotate.
                let mut writable = SkellyStore::open(&repo.paths.db_path)?;
                annotate_on(
                    &repo.identity,
                    &repo.paths,
                    &mut writable,
                    target_id,
                    summary,
                    tags,
                    invariants,
                )?
            } else {
                annotate_on(
                    &repo.identity,
                    &repo.paths,
                    &mut repo.store,
                    target_id,
                    summary,
                    tags,
                    invariants,
                )?
            };
            // Explicit invalidation: SQLite PRAGMA data_version does not increment on same-connection writes.
            Self::invalidate_caches(repo);
            Ok(res)
        })
    }

    pub fn overview_cached(
        &self,
        root: Option<&Path>,
        max_dirs: usize,
        outlines: bool,
        token_budget: usize,
        json: bool,
    ) -> Result<String> {
        self.with_cached_repo(root, |repo| {
            let key = (max_dirs, outlines);
            if repo.cached_overview.as_ref().is_none_or(|(k, _)| *k != key) {
                let rep = repo.store.overview(&repo.identity, max_dirs, outlines)?;
                repo.cached_overview = Some((key, rep));
            }
            let rep = &repo.cached_overview.as_ref().unwrap().1;
            let profile_line = repo
                .profile
                .as_ref()
                .map(|p| profile_overview_header_line(&repo.store, p));
            fmt_or_json(rep, json, || {
                let compact = format_overview_compact(rep, token_budget);
                match profile_line {
                    Some(ref line) => inject_profile_header(compact, line),
                    None => compact,
                }
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn bridge_cached(
        &self,
        root: Option<&Path>,
        from_q: &[String],
        to_q: &[String],
        max_hops: usize,
        max_paths: usize,
        token_budget: usize,
        json: bool,
    ) -> Result<String> {
        self.with_cached_repo(root, |repo| {
            if repo.transient_graph.is_none() {
                repo.transient_graph = Some(TransientGraph::load_from_store(&repo.store)?);
            }
            let tg = repo.transient_graph.as_ref().unwrap();
            let report =
                find_bridge_with_graph(&repo.store, tg, from_q, to_q, max_hops, max_paths)?;
            fmt_or_json(&report, json, || {
                format_bridge_compact(&report, token_budget)
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search_cached(
        &self,
        root: Option<&Path>,
        query: &str,
        scope: Option<&str>,
        kind: Option<&str>,
        limit: usize,
        token_budget: usize,
        json: bool,
    ) -> Result<String> {
        self.with_cached_repo(root, |repo| {
            let allow_sync = !(repo.identity.vfs_mode == VfsMode::OsProfile
                && repo.refresh == RefreshMode::Manual);
            search_on_with_context(
                &mut repo.store,
                &repo.cached_config,
                query,
                scope,
                kind,
                limit,
                token_budget,
                json,
                allow_sync,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn traverse_cached(
        &self,
        root: Option<&Path>,
        entity: &str,
        direction: &str,
        edge_kinds: Option<&[String]>,
        max_hops: u32,
        limit: usize,
        token_budget: usize,
        json: bool,
    ) -> Result<String> {
        self.with_cached_repo(root, |repo| {
            if repo.in_degrees.is_none() {
                repo.in_degrees = Some(repo.store.load_all_in_degrees()?);
            }
            traverse_on_with_in_degrees(
                &repo.store,
                repo.in_degrees.as_ref(),
                entity,
                direction,
                edge_kinds,
                max_hops,
                limit,
                token_budget,
                json,
            )
        })
    }
}

pub fn overview_on(
    id: &ProjectIdentity,
    store: &SkellyStore,
    max_dirs: usize,
    outlines: bool,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let report = store.overview(id, max_dirs, outlines)?;
    fmt_or_json(&report, json, || {
        format_overview_compact(&report, token_budget)
    })
}

#[allow(clippy::too_many_arguments)]
pub fn search_on(
    paths: &ProjectPaths,
    store: &mut SkellyStore,
    query: &str,
    scope: Option<&str>,
    kind: Option<&str>,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let cfg = load_effective_config(paths);
    search_on_with_context(
        store,
        &cfg,
        query,
        scope,
        kind,
        limit,
        token_budget,
        json,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_on_with_context(
    store: &mut SkellyStore,
    cfg: &ProjectConfig,
    query: &str,
    scope: Option<&str>,
    kind: Option<&str>,
    limit: usize,
    token_budget: usize,
    json: bool,
    allow_embedding_sync: bool,
) -> Result<String> {
    let kind_parsed = kind.and_then(NodeKind::parse);
    let bm25 = store.search(query, scope, kind_parsed, limit)?;
    let allow_file_vectors = kind_parsed.is_none() || kind_parsed == Some(NodeKind::File);
    let mut missing_model_notice: Option<String> = None;
    let embeddings_policy = resolve_embeddings_policy(&cfg.embeddings);
    let policy_disabled = !should_activate_embeddings(&embeddings_policy, true);
    let hits = if allow_file_vectors
        && allow_embedding_sync
        && !policy_disabled
        && let Some(model_id) = resolve_local_model_id(cfg.embeddings_model.as_deref())
    {
        match LocalEmbedder::load_cached_only_cached(&model_id)? {
            Some(emb) => {
                store.sync_semantic_card_embeddings(emb.as_ref())?;
                let wants_tests = query.to_ascii_lowercase().contains("test");
                let q_vec = emb.embed_one(query);
                let vec_ranked =
                    store.vector_search(&q_vec, &emb.model_id, scope, wants_tests, limit * 2)?;
                rrf_fuse_hits(
                    bm25,
                    &vec_ranked,
                    |ids| store.lookup_nodes_as_hits(ids).unwrap_or_default(),
                    limit,
                )
            }
            None => {
                if should_activate_embeddings(&embeddings_policy, false) {
                    missing_model_notice = Some(model_id);
                }
                bm25
            }
        }
    } else {
        bm25
    };
    fmt_or_json(&hits, json, || {
        let mut out = format_search_compact(query, &hits, token_budget);
        if let Some(ref model_id) = missing_model_notice {
            if default_local_model_id().as_deref() == Some(model_id.as_str()) {
                out.push_str(&format!(
                    "info: semantic model '{model_id}' not cached (BM25 only; run `skellycode models prefetch` for offline hybrid RRF)\n"
                ));
            } else {
                out.push_str(&format!(
                    "info: custom semantic model '{model_id}' not found in local cache (BM25 only; place tokenizer.json + model.safetensors in local model cache)\n"
                ));
            }
        }
        out
    })
}

#[allow(clippy::too_many_arguments)]
pub fn traverse_on(
    store: &SkellyStore,
    entity: &str,
    direction: &str,
    edge_kinds: Option<&[String]>,
    max_hops: u32,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    traverse_on_with_in_degrees(
        store,
        None,
        entity,
        direction,
        edge_kinds,
        max_hops,
        limit,
        token_budget,
        json,
    )
}

#[allow(clippy::too_many_arguments)]
fn traverse_on_with_in_degrees(
    store: &SkellyStore,
    in_degrees: Option<&HashMap<String, u32>>,
    entity: &str,
    direction: &str,
    edge_kinds: Option<&[String]>,
    max_hops: u32,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let parsed: Option<Vec<EdgeKind>> =
        edge_kinds.map(|ks| ks.iter().filter_map(|k| EdgeKind::parse(k)).collect());
    let slice = parsed.as_deref().filter(|s| !s.is_empty());
    let Some(report) = store.traverse_with_in_degrees(
        entity,
        TraverseDirection::parse(direction),
        slice,
        max_hops,
        limit,
        in_degrees,
    )?
    else {
        return Ok(format!(
            "TRAVERSE: entity not found matching \"{entity}\"\n"
        ));
    };
    fmt_or_json(&report, json, || {
        format_traverse_compact(&report, token_budget)
    })
}

pub fn bridge_on(
    store: &SkellyStore,
    from_queries: &[String],
    to_queries: &[String],
    max_hops: usize,
    max_paths: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let report = find_bridge(store, from_queries, to_queries, max_hops, max_paths)?;
    fmt_or_json(&report, json, || {
        format_bridge_compact(&report, token_budget)
    })
}

pub fn annotate_on(
    id: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
    target_id: &str,
    summary: &str,
    tags: &[String],
    invariants: &[String],
) -> Result<String> {
    let resolved = store
        .resolve_entity_id(target_id)?
        .map(|(x, _, _)| x)
        .unwrap_or_else(|| target_id.to_string());
    let hash = store.current_content_hash(&resolved)?;
    let (ann, saved) = write_annotation(id, paths, &resolved, summary, tags, invariants, &hash)?;
    store.sync_annotations(&load_annotations(paths))?;
    store.set_meta("ann_sig", &annotations_fingerprint(paths))?;
    Ok(format!(
        "ANNOTATED {} [hash={}]\nfile: {}\nsummary: {}",
        ann.target_id,
        ann.content_hash,
        saved.display(),
        ann.summary
    ))
}

pub fn run_index(root: Option<&Path>) -> Result<String> {
    let (id, paths, _, s) = open_and_refresh(root)?;
    Ok(format!(
        "INDEXED {} ({}) | {} files ({} updated, {} removed, {} cached) in {}ms\ndb: {}",
        id.project_id,
        id.identity_source,
        s.total_files,
        s.updated_files,
        s.removed_files,
        s.skipped_unchanged,
        s.elapsed_ms,
        paths.db_path.display()
    ))
}

pub fn run_index_profile(name: &str) -> Result<String> {
    let profile = load_profile(name)?;
    let identity = profile_identity(&profile.name);
    let paths = resolve_project_paths(&identity)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let mut store = SkellyStore::open(&paths.db_path)?;
    let s = refresh_profile_locked(&profile, &identity, &paths, &mut store)?;
    let sk = &s.skipped;
    let warn_part = if profile.warnings.is_empty() {
        String::new()
    } else {
        format!("\nwarnings: {}", profile.warnings.join("; "))
    };
    Ok(format!(
        "INDEXED {} (os_profile, refresh={}) | {} files ({} updated, {} removed, {} cached) in {}ms\nskipped: sensitive={}, permission={}f/{}d, excluded={}, xdev={}, special={}, too_large={}, unclassified={}, symlinks={}\ndb: {}{warn_part}",
        identity.project_id,
        refresh_mode_label(&profile),
        s.total_files,
        s.updated_files,
        s.removed_files,
        s.skipped_unchanged,
        s.elapsed_ms,
        sk.sensitive,
        sk.permission_files,
        sk.permission_dirs,
        sk.excluded,
        sk.xdev,
        sk.special,
        sk.too_large,
        sk.unclassified,
        sk.symlinks,
        paths.db_path.display()
    ))
}

pub fn run_import_snapshot_profile(name: &str, kind_str: &str, from: &str) -> Result<String> {
    let kind: SnapshotKind = kind_str.parse()?;
    let profile = load_profile(name)?;
    let identity = profile_identity(&profile.name);
    let paths = resolve_project_paths(&identity)?;
    let raw = read_snapshot_input_bounded(from)?;
    let norm = normalize_snapshot_text(kind, &raw);
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let target = write_snapshot_private(&paths, kind, &norm.content)?;
    let mut store = SkellyStore::open(&paths.db_path)?;
    let stats = refresh_profile_locked(&profile, &identity, &paths, &mut store)?;
    Ok(format!(
        "IMPORTED snapshot '{}' for profile '{}' ({} items, {} skipped lines, 0600): {}\nINDEXED {} files ({} updated, {} removed) in {}ms",
        kind.as_str(),
        profile.name,
        norm.items,
        norm.skipped_lines,
        target.display(),
        stats.total_files,
        stats.updated_files,
        stats.removed_files,
        stats.elapsed_ms,
    ))
}

pub fn run_clear_snapshots_profile(name: &str, kind_str: Option<&str>) -> Result<String> {
    let profile = load_profile(name)?;
    let identity = profile_identity(&profile.name);
    let paths = resolve_project_paths(&identity)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let removed: Vec<SnapshotKind> = if let Some(k) = kind_str {
        let kind: SnapshotKind = k.parse()?;
        if delete_snapshot(&paths, kind)? {
            vec![kind]
        } else {
            Vec::new()
        }
    } else {
        clear_all_snapshots(&paths)?
    };
    let refreshed = if paths.db_path.exists() {
        let mut store = SkellyStore::open(&paths.db_path)?;
        let stats = refresh_profile_locked(&profile, &identity, &paths, &mut store)?;
        format!(
            " | graph refreshed ({} files, {} removed)",
            stats.total_files, stats.removed_files
        )
    } else {
        String::new()
    };
    let labels = if removed.is_empty() {
        "none".to_string()
    } else {
        removed
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    Ok(format!(
        "CLEARED snapshots for profile '{}': {labels}{refreshed}",
        profile.name
    ))
}

pub fn run_overview_profile(
    name: &str,
    max_dirs: usize,
    outlines: bool,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (profile, id, _, store) = open_profile_for_read(name)?;
    let report = store.overview(&id, max_dirs, outlines)?;
    let line = profile_overview_header_line(&store, &profile);
    fmt_or_json(&report, json, || {
        inject_profile_header(format_overview_compact(&report, token_budget), &line)
    })
}

pub fn run_search_profile(
    name: &str,
    query: &str,
    scope: Option<&str>,
    kind: Option<&str>,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (profile, _, paths, mut store) = open_profile_for_read(name)?;
    let cfg = load_effective_config(&paths);
    let allow_sync = profile.profile.refresh.mode != RefreshPolicyMode::Manual;
    search_on_with_context(
        &mut store,
        &cfg,
        query,
        scope,
        kind,
        limit,
        token_budget,
        json,
        allow_sync,
    )
}

#[allow(clippy::too_many_arguments)] // Mirrors run_traverse flat CLI flag forwarding.
pub fn run_traverse_profile(
    name: &str,
    entity: &str,
    direction: &str,
    edge_kinds: Option<&[String]>,
    max_hops: u32,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (_, _, _, store) = open_profile_for_read(name)?;
    traverse_on(
        &store,
        entity,
        direction,
        edge_kinds,
        max_hops,
        limit,
        token_budget,
        json,
    )
}

pub fn run_bridge_profile(
    name: &str,
    from_queries: &[String],
    to_queries: &[String],
    max_hops: usize,
    max_paths: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (_, _, _, store) = open_profile_for_read(name)?;
    bridge_on(
        &store,
        from_queries,
        to_queries,
        max_hops,
        max_paths,
        token_budget,
        json,
    )
}

pub fn run_annotate_profile(
    name: &str,
    target_id: &str,
    summary: &str,
    tags: &[String],
    invariants: &[String],
) -> Result<String> {
    let (_, id, paths, mut store) = open_profile_for_mode(name, false)?;
    annotate_on(
        &id, &paths, &mut store, target_id, summary, tags, invariants,
    )
}

pub fn run_overview(
    root: Option<&Path>,
    max_dirs: usize,
    outlines: bool,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (id, _, store, _) = open_and_refresh(root)?;
    overview_on(&id, &store, max_dirs, outlines, token_budget, json)
}

pub fn run_search(
    root: Option<&Path>,
    query: &str,
    scope: Option<&str>,
    kind: Option<&str>,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (_, paths, mut store, _) = open_and_refresh(root)?;
    search_on(
        &paths,
        &mut store,
        query,
        scope,
        kind,
        limit,
        token_budget,
        json,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_traverse(
    root: Option<&Path>,
    entity: &str,
    direction: &str,
    edge_kinds: Option<&[String]>,
    max_hops: u32,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    traverse_on(
        &store,
        entity,
        direction,
        edge_kinds,
        max_hops,
        limit,
        token_budget,
        json,
    )
}

pub fn run_bridge(
    root: Option<&Path>,
    from_queries: &[String],
    to_queries: &[String],
    max_hops: usize,
    max_paths: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    bridge_on(
        &store,
        from_queries,
        to_queries,
        max_hops,
        max_paths,
        token_budget,
        json,
    )
}

pub fn run_annotate(
    root: Option<&Path>,
    target_id: &str,
    summary: &str,
    tags: &[String],
    invariants: &[String],
) -> Result<String> {
    let (id, paths, mut store, _) = open_and_refresh(root)?;
    annotate_on(
        &id, &paths, &mut store, target_id, summary, tags, invariants,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntigravityHookInput {
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    workspace_paths: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
}

fn count_files_up_to(root: &Path, cap: usize) -> usize {
    let mut stack = vec![root.to_path_buf()];
    let mut count = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let name = e.file_name();
                if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    continue;
                }
                stack.push(e.path());
            } else if ft.is_file() {
                count += 1;
                if count > cap {
                    return count;
                }
            }
        }
    }
    count
}

/// Lifecycle hook handler (`SessionStart` / `PostToolUse`).
/// Refreshes all active code workspaces (offloading huge cold repos to background),
/// uses non-blocking `IndexLock` so concurrent hooks never deadlock/timeout,
/// and on `SessionStart` injects a concise status & stale-notes cue for the agent.
pub fn run_hook_from_stdin(stdin_payload: &str) -> Result<String> {
    let Ok(parsed) = serde_json::from_str::<AntigravityHookInput>(stdin_payload) else {
        return Ok("{}".to_string());
    };
    let is_session_start = parsed.hook_event_name.as_deref() == Some("SessionStart");
    let candidates: Vec<PathBuf> = if !parsed.workspace_paths.is_empty() {
        parsed
            .workspace_paths
            .into_iter()
            .map(PathBuf::from)
            .collect()
    } else if let Some(cwd) = parsed.cwd {
        vec![PathBuf::from(cwd)]
    } else {
        Vec::new()
    };

    let mut seen_roots = std::collections::HashSet::new();
    let mut notices = Vec::new();
    for dir in candidates {
        if !is_code_workspace(&dir) {
            continue;
        }
        let Ok(identity) = resolve_project_identity(&dir) else {
            continue;
        };
        if !seen_roots.insert(identity.worktree_root.clone()) {
            continue;
        }
        let Ok(paths) = resolve_project_paths(&identity) else {
            continue;
        };
        let root_str = identity.worktree_root.to_string_lossy().into_owned();
        let safe_root = sanitize_inline_untrusted(&root_str);

        let Some(lock) = IndexLock::try_acquire(&paths.worktree_cache_dir) else {
            if is_session_start {
                notices.push(format!(
                    "workspace={safe_root} status=indexing in progress (project_root=\"{safe_root}\")"
                ));
            }
            continue;
        };

        let needs_cold = !paths.db_path.exists()
            || SkellyStore::open(&paths.db_path)
                .ok()
                .and_then(|s| s.get_meta("parser_version").ok().flatten())
                .is_none();

        if needs_cold
            && ScaleTier::from_file_count(count_files_up_to(
                &identity.worktree_root,
                TIER1_MAX_FILES,
            ))
            .background_cold_index()
        {
            drop(lock);
            if let Ok(exe) = std::env::current_exe() {
                let _ = std::process::Command::new(exe)
                    .args(["index", "--root", &root_str])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
            }
            if is_session_start {
                notices.push(format!(
                    "workspace={safe_root} status=indexing_background (project_root=\"{safe_root}\")"
                ));
            }
            continue;
        }

        if let Ok(mut store) = SkellyStore::open(&paths.db_path)
            && refresh_opened_locked(&identity, &paths, &mut store).is_ok()
            && is_session_start
            && let Ok(ov) = store.overview(&identity, 0, false)
        {
            if ov.file_count == 0 && ov.annotated_count == 0 {
                continue;
            }
            let stale_cnt = ov.stale_annotations.len();
            let active_cnt = ov.annotated_count.saturating_sub(stale_cnt);
            let notes_part = if stale_cnt > 0 {
                let shown: Vec<String> = ov
                    .stale_annotations
                    .iter()
                    .take(3)
                    .map(|s| sanitize_inline_untrusted(s))
                    .collect();
                let extra = if stale_cnt > shown.len() {
                    format!(", +{} more", stale_cnt - shown.len())
                } else {
                    String::new()
                };
                format!(
                    "; {active_cnt} active, {stale_cnt} stale notes ({}{extra})",
                    shown.join(", ")
                )
            } else if active_cnt > 0 {
                format!("; {active_cnt} active notes")
            } else {
                String::new()
            };
            notices.push(format!(
                "workspace={safe_root} ({} files, {}{notes_part}; project_root=\"{safe_root}\")",
                ov.file_count,
                ov.scale_tier.as_str()
            ));
        }
    }

    if is_session_start && !notices.is_empty() {
        let framed = frame_untrusted_output(
            "[SkellyCode] Workspaces ready. Use `skellycode_skellycode` MCP (`skelly_overview`/`skelly_search`/`skelly_traverse`/`skelly_bridge`/`skelly_annotate` with `project_root`) or `skellycode` CLI before broad grepping.",
            &notices.join("\n"),
        );
        let out = serde_json::json!({
            "injectSteps": [{
                "systemMessage": {
                    "systemMessage": framed
                }
            }]
        });
        return Ok(serde_json::to_string(&out)?);
    }
    Ok("{}".to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{fs, sync::Mutex};

    pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn legacy_visual_config_is_ignored_and_never_generates_view_html() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let (_, paths, _, _) = open_and_refresh(Some(&repo)).unwrap();
        assert!(!paths.worktree_cache_dir.join("view.html").exists());

        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\n[visual]\nauto_update = true\n",
        )
        .unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello_v2() {}\n").unwrap();
        let (_, paths2, _, _) = open_and_refresh(Some(&repo)).unwrap();
        assert!(!paths2.worktree_cache_dir.join("view.html").exists());

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn session_cache_detects_edits_creates_and_deletes_immediately() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_watch"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn alpha_orig() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let r1 = sess
            .with_repo(Some(&repo), |_, p, s| {
                search_on(p, s, "alpha_orig", None, None, 5, 1000, false)
            })
            .unwrap();
        assert!(r1.contains("alpha_orig"));

        // Helper: wait up to 450ms (well below the 2000ms fallback scan) for the 50ms debounced OS watcher.
        let wait_until = |needle: &str, query: &str| {
            let start = Instant::now();
            loop {
                let out = sess
                    .with_repo(Some(&repo), |_, p, s| {
                        search_on(p, s, query, None, None, 5, 1000, false)
                    })
                    .unwrap();
                if out.contains(needle) {
                    return out;
                }
                assert!(
                    start.elapsed() < Duration::from_millis(600),
                    "debounced watcher did not observe '{needle}' in time; last:\n{out}"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
        };

        // Edit file in-place -> visible via native debounced watcher well before 2s fallback
        fs::write(repo.join("src/lib.rs"), "pub fn beta_updated() {}\n").unwrap();
        let r2 = wait_until("beta_updated", "beta_updated");
        assert!(r2.contains("beta_updated"));

        // Create file in new subdir -> visible via native debounced watcher
        fs::create_dir_all(repo.join("src/sub")).unwrap();
        fs::write(repo.join("src/sub/extra.rs"), "pub fn gamma_new() {}\n").unwrap();
        let r3 = wait_until("gamma_new", "gamma_new");
        assert!(r3.contains("gamma_new"));

        // Delete file -> disappears via native debounced watcher
        fs::remove_file(repo.join("src/sub/extra.rs")).unwrap();
        let r4 = wait_until("(0 hits)", "gamma_new");
        assert!(r4.contains("(0 hits)"));

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn session_cache_traverse_caches_and_invalidates_in_degrees_on_edit() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_indeg"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn target_fn() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let run = || {
            sess.traverse_cached(Some(&repo), "target_fn", "both", None, 2, 10, 1500, false)
                .unwrap()
        };
        let total = || -> Option<u32> {
            let map = sess.repos.lock().unwrap();
            let slot = map.values().next().expect("repo cached");
            let r = slot.repo.lock().unwrap();
            r.in_degrees.as_ref().map(|m| m.values().sum())
        };
        assert!(sess.repos.lock().unwrap().is_empty());
        let _ = run();
        let before = total().expect("traverse_cached must populate in_degrees");

        fs::write(
            repo.join("src/lib.rs"),
            "pub fn target_fn() {}\npub fn new_caller() { target_fn(); }\n",
        )
        .unwrap();
        let start = Instant::now();
        loop {
            let out = run();
            let after = total().expect("in_degrees repopulated after traverse");
            if out.contains("new_caller") && after > before {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_millis(1500),
                "in_degrees not invalidated after edit (before={before}, after={after}):\n{out}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn index_lock_try_acquire_and_release_works_cross_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_dir = tmp.path().join("cache_lock");
        let first = IndexLock::try_acquire(&lock_dir).expect("first lock must succeed");
        assert!(lock_dir.join("index.lock").exists());
        assert!(!lock_dir.join("graph.db").exists());
        assert!(
            IndexLock::try_acquire(&lock_dir).is_none(),
            "concurrent try_acquire must fail while held"
        );
        drop(first);
        let second = IndexLock::try_acquire(&lock_dir).expect("lock must succeed after drop");
        drop(second);
    }

    #[test]
    fn dir_watcher_ignores_skipped_dirs_and_detects_source_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo_watch_filter");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("target")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn v1() {}\n").unwrap();

        let watcher = DirWatcher::watch_tree(&repo, 256).expect("watcher must initialize");
        // Write inside ignored `target/` must NOT mark watcher dirty
        fs::write(repo.join("target/generated.rs"), "pub fn ignored() {}\n").unwrap();
        std::thread::sleep(Duration::from_millis(120));
        assert!(
            !watcher.poll_dirty().0,
            "writes in skipped dir `target/` should not mark watcher dirty"
        );

        // Write inside `src/` MUST mark watcher dirty well below 500ms
        fs::write(repo.join("src/lib.rs"), "pub fn v2() {}\n").unwrap();
        let start = Instant::now();
        let mut saw_dirty = false;
        while start.elapsed() < Duration::from_millis(500) {
            if watcher.poll_dirty().0 {
                saw_dirty = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            saw_dirty,
            "native debounced watcher failed to report edit in src/lib.rs"
        );
    }

    #[test]
    fn annotate_cached_immediately_invalidates_overview_cache_on_same_connection() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_ann"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn core_api() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let ov1 = sess
            .overview_cached(Some(&repo), 20, true, 1500, false)
            .unwrap();
        assert!(!ov1.contains("Core API module"));

        sess.annotate_cached(
            Some(&repo),
            "dir:src",
            "Core API module for testing",
            &["api".into()],
            &[],
        )
        .unwrap();
        let ov2 = sess
            .overview_cached(Some(&repo), 20, true, 1500, false)
            .unwrap();
        assert!(
            ov2.contains("Core API module"),
            "cached overview was stale:\n{ov2}"
        );
        assert!(ov2.contains("notes: 1 active, 0 stale"), "got:\n{ov2}");

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn hook_injects_session_start_cue_for_multi_workspace_and_stays_silent_on_post_tool_use() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo_a, repo_b, plain, cache, data) = (
            tmp.path().join("repo_a"),
            tmp.path().join("repo_b"),
            tmp.path().join("plain_notes"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo_a.join(".git")).unwrap();
        fs::create_dir_all(repo_a.join("packages/sub")).unwrap();
        fs::write(repo_a.join("packages/sub/mod.rs"), "pub fn alpha() {}\n").unwrap();
        fs::create_dir_all(repo_b.join("src")).unwrap();
        fs::write(
            repo_b.join("Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(repo_b.join("src/lib.rs"), "pub fn beta() {}\n").unwrap();
        fs::create_dir_all(&plain).unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        // SessionStart on non-code folder -> strictly {}
        let plain_in = serde_json::json!({ "hookEventName": "SessionStart", "workspacePaths": [plain.to_str().unwrap()] }).to_string();
        assert_eq!(run_hook_from_stdin(&plain_in).unwrap(), "{}");

        // SessionStart on git subdir + second workspace -> injects status for BOTH
        let start_in = serde_json::json!({
            "hookEventName": "SessionStart",
            "workspacePaths": [repo_a.join("packages/sub").to_str().unwrap(), repo_b.to_str().unwrap()]
        }).to_string();
        let out = run_hook_from_stdin(&start_in).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let msg = v["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .unwrap();
        assert!(
            msg.contains("repo_a") && msg.contains("repo_b") && msg.contains("project_root="),
            "got:\n{msg}"
        );

        // PostToolUse -> refreshes silently and returns {}
        fs::write(repo_b.join("src/lib.rs"), "pub fn beta_v2() {}\n").unwrap();
        let post_in = serde_json::json!({
            "hookEventName": "PostToolUse",
            "workspacePaths": [repo_b.to_str().unwrap()]
        })
        .to_string();
        assert_eq!(run_hook_from_stdin(&post_in).unwrap(), "{}");
        let srch = run_search(Some(&repo_b), "beta_v2", None, None, 5, 1000, false).unwrap();
        assert!(srch.contains("beta_v2"));

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn hook_stays_silent_on_empty_git_repo_session_start() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let (empty_repo, cache, data) = (
            tmp.path().join("empty_repo"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(empty_repo.join(".git")).unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let start_in = serde_json::json!({
            "hookEventName": "SessionStart",
            "workspacePaths": [empty_repo.to_str().unwrap()]
        })
        .to_string();
        let out = run_hook_from_stdin(&start_in).unwrap();

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }

        assert_eq!(out, "{}");
    }

    #[test]
    fn hook_returns_immediately_when_index_lock_is_held() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_lock"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"lk\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn locked_fn() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let id = resolve_project_identity(&repo).unwrap();
        let paths = resolve_project_paths(&id).unwrap();
        let held = IndexLock::try_acquire(&paths.worktree_cache_dir).unwrap();
        assert!(IndexLock::try_acquire(&paths.worktree_cache_dir).is_none());

        let t0 = Instant::now();
        let post_in = serde_json::json!({ "hookEventName": "PostToolUse", "workspacePaths": [repo.to_str().unwrap()] }).to_string();
        assert_eq!(run_hook_from_stdin(&post_in).unwrap(), "{}");
        let start_in = serde_json::json!({ "hookEventName": "SessionStart", "workspacePaths": [repo.to_str().unwrap()] }).to_string();
        let out = run_hook_from_stdin(&start_in).unwrap();
        assert!(
            out.contains("in progress"),
            "expected in-progress notice, got: {out}"
        );
        assert!(t0.elapsed() < Duration::from_secs(1));
        drop(held);

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn session_cache_retains_warm_caches_when_watcher_exceeded_on_noop() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_nowatch"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn alpha() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let _ = sess
            .overview_cached(Some(&repo), 20, true, 1500, false)
            .unwrap();
        // Simulate >8192 dirs (watcher_exceeded) and expired scan window
        {
            let repo_arc = {
                let map = sess.repos.lock().unwrap();
                Arc::clone(&map.values().next().unwrap().repo)
            };
            let mut r = repo_arc.lock().unwrap();
            r.watcher = None;
            r.watcher_exceeded = true;
            r.last_fs_scan = Instant::now() - Duration::from_secs(10);
            assert!(r.cached_overview.is_some());
        }
        // Zero-change scan must NOT wipe cached_overview
        let _ = sess
            .overview_cached(Some(&repo), 20, true, 1500, false)
            .unwrap();
        {
            let repo_arc = {
                let map = sess.repos.lock().unwrap();
                Arc::clone(&map.values().next().unwrap().repo)
            };
            let r = repo_arc.lock().unwrap();
            assert!(r.cached_overview.is_some());
        }

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn search_on_kind_callable_never_leaks_file_nodes() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_kind"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src/sub")).unwrap();
        fs::write(
            repo.join("src/sub/render.rs"),
            "pub fn render_widget() {}\n",
        )
        .unwrap();
        fs::write(repo.join("src/other.rs"), "pub fn other_fn() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let (_, paths, mut store, _) = open_and_refresh(Some(&repo)).unwrap();
        let out = search_on(
            &paths,
            &mut store,
            "render",
            Some("src/sub"),
            Some("callable"),
            10,
            1500,
            true,
        )
        .unwrap();
        let hits: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert!(!hits.is_empty());
        assert!(
            hits.iter()
                .all(|h| h["kind"] == "callable"
                    && h["path"].as_str().unwrap().starts_with("src/sub"))
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn search_on_never_downloads_when_model_missing_even_with_embeddings_on() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_zero_egress"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn zero_egress_target() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
            std::env::remove_var("SKELLYCODE_MODEL_ID");
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
        }

        let (_, paths, mut store, _) = open_and_refresh(Some(&repo)).unwrap();
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\n",
        )
        .unwrap();

        // 1. With embeddings = "auto" and no cached model, runs pure BM25 with zero nag.
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"auto\"\n",
        )
        .unwrap();
        let out_auto = search_on(
            &paths,
            &mut store,
            "zero_egress_target",
            None,
            None,
            10,
            1500,
            false,
        )
        .unwrap();
        assert!(
            out_auto.contains("zero_egress_target"),
            "expected BM25 hit, got:\n{out_auto}"
        );
        assert!(
            !out_auto.contains("skellycode models prefetch"),
            "unexpected hint in auto mode when uncached:\n{out_auto}"
        );

        // 1b. With embeddings = "on" and no explicit embeddings_model, resolves built-in SkellyEmbed,
        // never downloads, and emits the default prefetch hint.
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\n",
        )
        .unwrap();
        let out_default = search_on(
            &paths,
            &mut store,
            "zero_egress_target",
            None,
            None,
            10,
            1500,
            false,
        )
        .unwrap();
        assert!(
            out_default.contains("zero_egress_target"),
            "expected BM25 hit, got:\n{out_default}"
        );
        assert!(
            out_default.contains("skellycode models prefetch`"),
            "expected built-in prefetch hint when embeddings=on:\n{out_default}"
        );

        // 2. config.toml embeddings_model activates zero-egress lookup and emits hint.
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\nembeddings_model = \"org/config-embed\"\n",
        )
        .unwrap();
        let out_cfg = search_on(
            &paths,
            &mut store,
            "zero_egress_target",
            None,
            None,
            10,
            1500,
            false,
        )
        .unwrap();
        assert!(
            out_cfg.contains("zero_egress_target"),
            "expected BM25 hit, got:\n{out_cfg}"
        );
        assert!(
            out_cfg.contains("custom semantic model 'org/config-embed' not found"),
            "expected config model hint, got:\n{out_cfg}"
        );

        // 3. SKELLYCODE_MODEL_ID overrides config.toml embeddings_model.
        unsafe {
            std::env::set_var("SKELLYCODE_MODEL_ID", "org/custom-embed");
        }
        let out = search_on(
            &paths,
            &mut store,
            "zero_egress_target",
            None,
            None,
            10,
            1500,
            false,
        )
        .unwrap();
        assert!(
            out.contains("zero_egress_target"),
            "expected BM25 hit, got:\n{out}"
        );
        assert!(
            out.contains("custom semantic model 'org/custom-embed' not found"),
            "expected prefetch hint, got:\n{out}"
        );

        // 4. SKELLYCODE_EMBEDDINGS overrides config.toml embeddings policy.
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"auto\"\nembeddings_model = \"org/config-embed\"\n",
        )
        .unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_EMBEDDINGS", "on");
        }
        let out_env_on = search_on(
            &paths,
            &mut store,
            "zero_egress_target",
            None,
            None,
            10,
            1500,
            false,
        )
        .unwrap();
        assert!(
            out_env_on.contains("custom semantic model 'org/custom-embed' not found"),
            "expected SKELLYCODE_EMBEDDINGS=on to activate:\n{out_env_on}"
        );

        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\nembeddings_model = \"org/config-embed\"\n",
        )
        .unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_EMBEDDINGS", "off");
        }
        let out_env_off = search_on(
            &paths,
            &mut store,
            "zero_egress_target",
            None,
            None,
            10,
            1500,
            false,
        )
        .unwrap();
        assert!(
            !out_env_off.contains("info:"),
            "expected SKELLYCODE_EMBEDDINGS=off to suppress:\n{out_env_off}"
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
            std::env::remove_var("SKELLYCODE_MODEL_ID");
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn search_on_auto_activates_cached_model_on_tier1_and_off_disables_it() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_auto_tier1"),
            tmp.path().join("cache"),
            tmp.path().join("data"),
        );
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("src/foliage.rs"),
            "pub fn foliage_render_pass() {}\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/vehicle.rs"),
            "pub fn vehicle_physics_step() {}\n",
        )
        .unwrap();

        // Build a tiny synthetic local model in cache (loaded via unpinned local directory check)
        let model_dir = cache.join("models/org_tier1-synth");
        fs::create_dir_all(&model_dir).unwrap();
        let tok = serde_json::json!({
            "model": {
                "type": "WordPiece",
                "continuing_subword_prefix": "##",
                "vocab": {"[UNK]": 0, "grass": 1, "foliage": 2, "vehicle": 3}
            }
        });
        let rows: [[f32; 4]; 4] = [
            [0.0, 0.0, 0.0, 1.0],
            [0.95, 0.30, 0.0, 0.0],
            [0.92, 0.38, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
        ];
        let tensor: Vec<u8> = rows
            .into_iter()
            .flatten()
            .flat_map(f32::to_le_bytes)
            .collect();
        let hdr = serde_json::json!({
            "embeddings": {"dtype": "F32", "shape": [4, 4], "data_offsets": [0, tensor.len()]}
        })
        .to_string();
        let mut st = (hdr.len() as u64).to_le_bytes().to_vec();
        st.extend_from_slice(hdr.as_bytes());
        st.extend_from_slice(&tensor);
        fs::write(model_dir.join("tokenizer.json"), tok.to_string()).unwrap();
        fs::write(model_dir.join("model.safetensors"), &st).unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
            std::env::set_var("SKELLYCODE_MODEL_ID", "org/tier1-synth");
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
        }

        let (_, paths, mut store, _) = open_and_refresh(Some(&repo)).unwrap();
        fs::create_dir_all(&paths.data_dir).unwrap();

        // With embeddings = "off", semantic-only query "grass" does NOT match foliage.rs
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"off\"\n",
        )
        .unwrap();
        let out_off = search_on(&paths, &mut store, "grass", None, None, 10, 1500, false).unwrap();
        assert!(
            !out_off.contains("foliage.rs"),
            "embeddings=off must not run semantic search, got:\n{out_off}"
        );
        assert!(!paths.worktree_cache_dir.join("vectors.q8").exists());

        // With embeddings = "auto" and cached model, Tier 1 activates hybrid RRF automatically
        fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"auto\"\n",
        )
        .unwrap();
        let out_auto = search_on(&paths, &mut store, "grass", None, None, 10, 1500, false).unwrap();
        assert!(
            out_auto.contains("foliage.rs"),
            "expected cached model to activate in auto mode on Tier 1, got:\n{out_auto}"
        );
        assert!(
            paths.worktree_cache_dir.join("vectors.q8").is_file(),
            "expected vectors.q8 sidecar to be created"
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
            std::env::remove_var("SKELLYCODE_MODEL_ID");
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn session_cache_search_and_traverse_cached_invalidate_config_and_handle_missing() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let cache_root = dir.path().join("cache");
        let data_root = dir.path().join("data");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(
            repo.join("src/lib.rs"),
            "pub fn helper_target() -> i32 { 42 }\npub fn caller_entry() -> i32 { helper_target() }\n",
        )
        .unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_root);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data_root);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
        }

        let cache = RepoSessionCache::default();
        let search_out = cache
            .search_cached(Some(&repo), "caller_entry", None, None, 10, 1500, false)
            .unwrap();
        assert!(
            search_out.contains("caller_entry"),
            "expected search_cached hit, got:\n{search_out}"
        );

        // Traverse happy path + failure/not-found case
        let trav_ok = cache
            .traverse_cached(Some(&repo), "caller_entry", "out", None, 2, 20, 1500, false)
            .unwrap();
        assert!(
            trav_ok.contains("helper_target"),
            "expected traverse_cached to find callee, got:\n{trav_ok}"
        );
        let trav_missing = cache
            .traverse_cached(
                Some(&repo),
                "nonexistent_symbol_xyz",
                "both",
                None,
                2,
                20,
                1500,
                false,
            )
            .unwrap();
        assert!(
            trav_missing.contains("not found") || trav_missing.contains("No entity"),
            "expected clean not-found response for unknown entity, got:\n{trav_missing}"
        );

        // External config.toml edit must invalidate cached_config immediately on next search_cached
        let identity = resolve_project_identity(&repo).unwrap();
        let paths = resolve_project_paths(&identity).unwrap();
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::write(
            paths.data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\nembeddings_model = \"nonexistent-test-model\"\n",
        )
        .unwrap();
        let after_cfg = cache
            .search_cached(Some(&repo), "caller_entry", None, None, 10, 1500, false)
            .unwrap();
        assert!(
            after_cfg.contains("nonexistent-test-model"),
            "expected cached_config to reload after external config.toml change, got:\n{after_cfg}"
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
            std::env::remove_var("SKELLYCODE_OFFLINE");
        }
    }

    #[test]
    fn session_cache_per_repo_locks_allow_concurrent_queries_across_repos_and_handle_errors() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let repo_a = dir.path().join("repo_a");
        let repo_b = dir.path().join("repo_b");
        let cache_root = dir.path().join("cache");
        let data_root = dir.path().join("data");
        std::fs::create_dir_all(repo_a.join("src")).unwrap();
        std::fs::create_dir_all(repo_b.join("src")).unwrap();
        std::fs::write(repo_a.join("src/lib.rs"), "pub fn alpha_service() {}\n").unwrap();
        std::fs::write(repo_b.join("src/lib.rs"), "pub fn beta_service() {}\n").unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_root);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data_root);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
        }

        let cache = Arc::new(RepoSessionCache::default());
        // Warm repo_a
        let a_init = cache
            .search_cached(Some(&repo_a), "alpha_service", None, None, 5, 1500, false)
            .unwrap();
        assert!(a_init.contains("alpha_service"));

        // Hold repo_a's lock deterministically via channels while querying repo_b (cold open) and an invalid path
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let cache_t = Arc::clone(&cache);
        let repo_a_t = repo_a.clone();
        let holder = std::thread::spawn(move || {
            cache_t
                .with_repo(Some(&repo_a_t), |_id, _paths, _store| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        });

        // Wait until holder definitely owns repo_a's per-repo lock
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("holder thread should enter repo_a");

        // Querying repo_b MUST succeed without blocking on repo_a's lock
        let b_out = cache
            .search_cached(Some(&repo_b), "beta_service", None, None, 5, 1500, false)
            .unwrap();
        assert!(
            b_out.contains("beta_service"),
            "expected repo_b search to complete while repo_a is locked, got:\n{b_out}"
        );

        // Failure case while repo_a is held: invalid/nonexistent root fails cleanly without blocking or poisoning
        let missing = dir.path().join("does_not_exist_repo");
        assert!(
            cache
                .search_cached(Some(&missing), "anything", None, None, 5, 1500, false)
                .is_err(),
            "expected nonexistent repo root to return Err"
        );

        // Release repo_a and verify holder finishes cleanly
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        // Both repos remain cached and usable
        assert_eq!(cache.repos.lock().unwrap().len(), 2);

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
            std::env::remove_var("SKELLYCODE_OFFLINE");
        }
    }

    #[test]
    fn session_cache_concurrent_cold_open_same_repo_deduplicates_cleanly() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo_race");
        let cache_root = dir.path().join("cache");
        let data_root = dir.path().join("data");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/lib.rs"), "pub fn raced_symbol() {}\n").unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_root);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data_root);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
        }

        let cache = Arc::new(RepoSessionCache::default());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let c = Arc::clone(&cache);
            let b = Arc::clone(&barrier);
            let r = repo.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                c.search_cached(Some(&r), "raced_symbol", None, None, 5, 1500, false)
                    .unwrap()
            }));
        }
        for h in handles {
            let out = h.join().unwrap();
            assert!(out.contains("raced_symbol"), "got:\n{out}");
        }
        assert_eq!(cache.repos.lock().unwrap().len(), 1);

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
            std::env::remove_var("SKELLYCODE_OFFLINE");
        }
    }

    #[test]
    fn manual_profile_cache_never_attaches_watcher_or_reindexes_on_db_change_or_elapsed_time() {
        let _guard = ENV_LOCK.lock().unwrap();
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-ops-profile-tmp");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(dunce::canonicalize(&base).unwrap()).unwrap();
        let anchor = tmp.path().join("anchor_os");
        let cfg = tmp.path().join("config");
        let cache = tmp.path().join("cache");
        let data = tmp.path().join("data");
        fs::create_dir_all(&anchor).unwrap();
        fs::write(anchor.join("demo.service"), "[Unit]\nDescription=Hi\n").unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_CONFIG_DIR", &cfg);
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let dev = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(&anchor).unwrap().dev()
            }
            #[cfg(not(unix))]
            {
                1u64
            }
        };
        let prof = skellycode_core::validate_profile_doc(
            "opstest",
            skellycode_core::OsProfile {
                version: 1,
                anchor: Some(anchor.to_string_lossy().into_owned()),
                preset: None,
                refresh: skellycode_core::RefreshPolicy::default(),
                limits: skellycode_core::ProfileLimits::default(),
                roots: vec![skellycode_core::ProfileRoot {
                    path: anchor.to_string_lossy().into_owned(),
                    exclude: Vec::new(),
                    optional: false,
                }],
            },
            &tmp.path().join("home"),
            |_| Ok((dev, skellycode_core::FsClass::Local, "ext4".into())),
            |p| p.is_dir(),
        )
        .unwrap();

        let id = profile_identity(&prof.name);
        let paths = resolve_project_paths(&id).unwrap();
        let cache_sess = RepoSessionCache::with_profiles(vec![prof.clone()]);

        // Unindexed manual profile returns actionable error (never indexes silently)
        let err = cache_sess
            .overview_cached(Some(&anchor), 30, false, 1500, false)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("skellycode index --profile opstest"),
            "got: {err}"
        );

        // Explicitly index once
        {
            let mut store = SkellyStore::open(&paths.db_path).unwrap();
            refresh_profile_locked(&prof, &id, &paths, &mut store).unwrap();
            assert_eq!(
                store.get_meta("profile_index_runs").unwrap().as_deref(),
                Some("1")
            );
        }

        // Open via MCP anchor routing: no watcher, manual mode
        let ov = cache_sess
            .overview_cached(Some(&anchor), 30, false, 1500, false)
            .unwrap();
        assert!(
            ov.contains("profile: opstest | refresh=manual"),
            "got:\n{ov}"
        );

        {
            let map = cache_sess.repos.lock().unwrap();
            let slot = map.values().next().unwrap();
            let mut repo = slot.repo.lock().unwrap();
            assert!(repo.watcher.is_none());
            assert_eq!(repo.refresh, RefreshMode::Manual);
            // Simulate > 2s elapsed + external DB write
            repo.last_fs_scan = Instant::now() - Duration::from_secs(30);
            let ext = SkellyStore::open(&paths.db_path).unwrap();
            let mut ext_mut = ext;
            ext_mut.set_meta("external_touch", "1").unwrap();
            drop(ext_mut);
            RepoSessionCache::ensure_fresh(&mut repo).unwrap();
            assert_eq!(
                repo.store
                    .get_meta("profile_index_runs")
                    .unwrap()
                    .as_deref(),
                Some("1"),
                "manual mode must NEVER reindex on elapsed time or external DB write"
            );
        }

        // Switching TTL -> manual on disk must be honored immediately without reindexing.
        #[cfg(target_os = "linux")]
        {
            let anchor2 = tmp.path().join("anchor_ttl");
            fs::create_dir_all(&anchor2).unwrap();
            fs::write(anchor2.join("ttl.service"), "[Unit]\nDescription=TTL\n").unwrap();
            let ttl_toml = format!(
                "version = 1\nanchor = \"{}\"\n\n[refresh]\nmode = \"ttl\"\nttl_secs = 60\n\n[[root]]\npath = \"{}\"\n",
                anchor2.display(),
                anchor2.display()
            );
            let prof_path = skellycode_core::profile_path("ttlswitch").unwrap();
            skellycode_core::atomic_write_private(&prof_path, ttl_toml.as_bytes()).unwrap();
            let ttl_prof = load_profile("ttlswitch").unwrap();
            let ttl_id = profile_identity(&ttl_prof.name);
            let ttl_paths = resolve_project_paths(&ttl_id).unwrap();
            let mut st = SkellyStore::open(&ttl_paths.db_path).unwrap();
            refresh_profile_locked(&ttl_prof, &ttl_id, &ttl_paths, &mut st).unwrap();
            st.set_meta(
                "profile_indexed_at",
                &(Utc::now() - chrono::Duration::seconds(3600)).to_rfc3339(),
            )
            .unwrap();
            let runs_before = st.get_meta("profile_index_runs").unwrap().unwrap();
            let manual_toml =
                ttl_toml.replace("mode = \"ttl\"\nttl_secs = 60", "mode = \"manual\"");
            skellycode_core::atomic_write_private(&prof_path, manual_toml.as_bytes()).unwrap();

            let mut repo = CachedRepo {
                identity: ttl_id,
                paths: ttl_paths.clone(),
                store: st,
                profile: Some(ttl_prof),
                refresh: RefreshMode::Ttl(Duration::from_secs(60)),
                watcher: None,
                watcher_exceeded: false,
                last_fs_scan: Instant::now(),
                last_data_ver: 0,
                last_ann_sig: String::new(),
                cached_config: load_effective_config(&ttl_paths),
                transient_graph: None,
                in_degrees: None,
                cached_overview: None,
            };
            RepoSessionCache::ensure_fresh(&mut repo).unwrap();
            assert_eq!(repo.refresh, RefreshMode::Manual);
            assert_eq!(
                repo.store
                    .get_meta("profile_index_runs")
                    .unwrap()
                    .as_deref(),
                Some(runs_before.as_str())
            );
        }

        unsafe {
            std::env::remove_var("SKELLYCODE_CONFIG_DIR");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }
}

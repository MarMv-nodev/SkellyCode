use anyhow::{Context, Result};
use notify_debouncer_mini::{
    DebounceEventResult, DebouncedEventBatch, Debouncer, new_debouncer,
    notify::{RecommendedWatcher, RecursiveMode},
};
use serde::{Deserialize, Serialize};
use skellycode_core::{
    EdgeKind, LocalEmbedder, NodeKind, OverviewReport, PersistenceMode, ProjectConfig,
    ProjectIdentity, ProjectPaths, ScaleTier, SkellyStore, TraverseDirection, VfsMode,
    annotations_fingerprint, create_dir_all_private, default_local_model_id, detect_active_mode,
    format_overview_compact, format_search_compact, format_traverse_compact,
    frame_untrusted_output, harden_file_mode_private, is_code_workspace, load_effective_config,
    load_merged_annotations, redact_sensitive, resolve_embeddings_policy, resolve_local_model_id,
    resolve_project_identity, resolve_project_paths, rrf_fuse_hits, sanitize_inline_untrusted,
    should_activate_embeddings, switch_persistence_mode, write_annotation,
};
use skellycode_graph::{
    TransientGraph, find_bridge, find_bridge_with_graph, format_bridge_compact,
    run_transient_analytics,
};
#[cfg(feature = "scip")]
use skellycode_parse::ingest_scip_file;
use skellycode_parse::{IndexStats, index_repository};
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

fn refresh_opened_locked(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
) -> Result<IndexStats> {
    let stats = index_repository(identity, paths, store)?;
    if stats.updated_files > 0 || stats.removed_files > 0 {
        let analytics_ready = store.get_meta("analytics_version")?.is_some();
        let changed_n = stats.updated_files + stats.removed_files;
        if !analytics_ready || stats.total_files <= 5_000 || changed_n >= 25 {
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
    Ok(stats)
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

struct CachedRepo {
    identity: ProjectIdentity,
    paths: ProjectPaths,
    store: SkellyStore,
    watcher: Option<DirWatcher>,
    watcher_exceeded: bool,
    last_fs_scan: Instant,
    last_data_ver: i64,
    last_ann_sig: String,
    cached_config: ProjectConfig,
    cached_file_count: usize,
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
/// Separates the short-lived map lock from per-repository locks so concurrent MCP calls across
/// different repositories never block one another.
#[derive(Default)]
pub struct RepoSessionCache {
    repos: Mutex<HashMap<PathBuf, RepoSlot>>,
}

impl RepoSessionCache {
    fn get_or_open_repo(&self, root: Option<&Path>) -> Result<(Arc<Mutex<CachedRepo>>, bool)> {
        let raw_key = resolve_root(root)?;
        let canon_input = dunce::canonicalize(&raw_key).unwrap_or(raw_key);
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
        refresh_opened_locked(&identity, &paths, &mut store)?;
        let last_data_ver = store.data_version().unwrap_or(0);
        let last_ann_sig = annotations_fingerprint(&paths);
        let cached_config = load_effective_config(&paths);
        let cached_file_count = store.file_count().unwrap_or(0);
        let now = Instant::now();
        let opened = Arc::new(Mutex::new(CachedRepo {
            identity,
            paths,
            store,
            watcher,
            watcher_exceeded,
            last_fs_scan: now,
            last_data_ver,
            last_ann_sig,
            cached_config,
            cached_file_count,
            transient_graph: None,
            in_degrees: None,
            cached_overview: None,
        }));

        let (existing_opt, evicted_opt) = {
            let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get_mut(&wt_key) {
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
                    wt_key,
                    RepoSlot {
                        repo: Arc::clone(&opened),
                        last_used: now,
                    },
                );
                (None, evicted)
            }
        };
        // Drop any evicted or duplicate handles outside the map lock.
        drop(evicted_opt);
        if let Some(existing) = existing_opt {
            drop(opened);
            return Ok((existing, false));
        }
        Ok((opened, true))
    }

    fn ensure_fresh(repo: &mut CachedRepo) -> Result<()> {
        let watch_limit = default_watch_limit();
        let (fs_dirty, needs_rewatch) = match repo.watcher.as_ref() {
            Some(w) => w.poll_dirty(),
            None => (repo.last_fs_scan.elapsed() >= Duration::from_secs(2), false),
        };
        let cur_dv = repo.store.data_version().unwrap_or(0);
        let cur_ann = annotations_fingerprint(&repo.paths);
        let db_or_ann_changed = cur_dv != repo.last_data_ver || cur_ann != repo.last_ann_sig;
        if fs_dirty || db_or_ann_changed {
            if needs_rewatch && !repo.watcher_exceeded {
                repo.watcher =
                    DirWatcher::watch_tree(&repo.identity.worktree_root, watch_limit).ok();
                if repo.watcher.is_none() {
                    repo.watcher_exceeded = true;
                }
            }
            let _lock = IndexLock::acquire_blocking(&repo.paths.worktree_cache_dir);
            let stats = refresh_opened_locked(&repo.identity, &repo.paths, &mut repo.store)?;
            repo.last_fs_scan = Instant::now();
            if stats.updated_files > 0 || stats.removed_files > 0 || db_or_ann_changed {
                repo.transient_graph = None;
                repo.in_degrees = None;
                repo.cached_overview = None;
                repo.cached_file_count = repo.store.file_count().unwrap_or(repo.cached_file_count);
            }
            repo.last_data_ver = repo.store.data_version().unwrap_or(0);
            repo.last_ann_sig = annotations_fingerprint(&repo.paths);
            repo.cached_config = load_effective_config(&repo.paths);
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
                repo.cached_file_count = repo.store.file_count().unwrap_or(repo.cached_file_count);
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
            let res = annotate_on(
                &repo.identity,
                &repo.paths,
                &mut repo.store,
                target_id,
                summary,
                tags,
                invariants,
            )?;
            // Explicit invalidation: SQLite PRAGMA data_version does not increment on same-connection writes.
            repo.transient_graph = None;
            repo.in_degrees = None;
            repo.cached_overview = None;
            repo.last_data_ver = repo.store.data_version().unwrap_or(repo.last_data_ver);
            repo.last_ann_sig = annotations_fingerprint(&repo.paths);
            repo.cached_config = load_effective_config(&repo.paths);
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
                let rep = repo.store.overview(
                    &repo.identity,
                    detect_active_mode(&repo.paths).as_str(),
                    max_dirs,
                    outlines,
                )?;
                repo.cached_overview = Some((key, rep));
            }
            let rep = &repo.cached_overview.as_ref().unwrap().1;
            fmt_or_json(rep, json, || format_overview_compact(rep, token_budget))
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
            search_on_with_context(
                &mut repo.store,
                &repo.cached_config,
                repo.cached_file_count,
                query,
                scope,
                kind,
                limit,
                token_budget,
                json,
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
    paths: &ProjectPaths,
    store: &SkellyStore,
    max_dirs: usize,
    outlines: bool,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let report = store.overview(id, detect_active_mode(paths).as_str(), max_dirs, outlines)?;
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
    let file_count = store.file_count()?;
    search_on_with_context(
        store,
        &cfg,
        file_count,
        query,
        scope,
        kind,
        limit,
        token_budget,
        json,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_on_with_context(
    store: &mut SkellyStore,
    cfg: &ProjectConfig,
    file_count: usize,
    query: &str,
    scope: Option<&str>,
    kind: Option<&str>,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let kind_parsed = kind.and_then(NodeKind::parse);
    let bm25 = store.search(query, scope, kind_parsed, limit)?;
    let tier = ScaleTier::from_file_count(file_count);
    let allow_file_vectors = kind_parsed.is_none() || kind_parsed == Some(NodeKind::File);
    let mut missing_model_notice: Option<String> = None;
    let embeddings_policy = resolve_embeddings_policy(&cfg.embeddings);
    let policy_disabled = !should_activate_embeddings(tier, &embeddings_policy, true);
    let hits = if allow_file_vectors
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
                if should_activate_embeddings(tier, &embeddings_policy, false) {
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
            let cmd = if default_local_model_id().as_deref() == Some(model_id.as_str()) {
                "skellycode models prefetch".to_string()
            } else {
                format!("skellycode models prefetch --model {model_id}")
            };
            out.push_str(&format!(
                "info: configured semantic model '{model_id}' not cached (BM25 only; run `{cmd}` for offline hybrid RRF)\n"
            ));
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
    store.sync_annotations(&load_merged_annotations(paths))?;
    store.set_meta("ann_sig", &annotations_fingerprint(paths))?;
    Ok(format!(
        "ANNOTATED {} [layer={}, lamport={}, hash={}]\nfile: {}\nsummary: {}",
        ann.target_id,
        ann.source_layer,
        ann.lamport,
        ann.content_hash,
        saved.display(),
        ann.summary
    ))
}

#[cfg(feature = "scip")]
pub fn run_ingest_scip(root: Option<&Path>, scip_file: &Path) -> Result<String> {
    let (id, paths, mut store, _) = open_and_refresh(root)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let stats = ingest_scip_file(scip_file, &mut store)?;
    let _ = run_transient_analytics(&mut store);
    Ok(format!(
        "INGESTED SCIP {} -> {} | docs={} | symbols={} | external={} | nodes_added={} | exact_scip_edges={} in {}ms",
        scip_file.display(),
        id.project_id,
        stats.documents,
        stats.symbols_mapped,
        stats.external_symbols,
        stats.nodes_added,
        stats.edges_upserted,
        stats.elapsed_ms
    ))
}

pub fn run_index(root: Option<&Path>) -> Result<String> {
    let (id, paths, _, s) = open_and_refresh(root)?;
    let mut msg = format!(
        "INDEXED {} ({}) | mode={} | {} files ({} updated, {} removed, {} cached) in {}ms\ndb: {}",
        id.project_id,
        id.identity_source,
        detect_active_mode(&paths).as_str(),
        s.total_files,
        s.updated_files,
        s.removed_files,
        s.skipped_unchanged,
        s.elapsed_ms,
        paths.db_path.display()
    );
    if let Some(ref w) = paths.fs_relocated_warning {
        msg.push_str(&format!("\nWARN: {w}"));
    }
    Ok(msg)
}

pub fn run_overview(
    root: Option<&Path>,
    max_dirs: usize,
    outlines: bool,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    overview_on(&id, &paths, &store, max_dirs, outlines, token_budget, json)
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

pub fn run_search_federated(
    workspace: &Path,
    query: &str,
    scope: Option<&str>,
    kind: Option<&str>,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let ws = skellycode_core::FederatedWorkspace::open(workspace)?;
    let nk = kind.and_then(NodeKind::parse);
    let hits = ws.federated_search(query, scope, nk, limit)?;
    fmt_or_json(&hits, json, || {
        format_search_compact(query, &hits, token_budget)
    })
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

#[allow(clippy::too_many_arguments)]
pub fn run_traverse_federated(
    workspace: &Path,
    entity: &str,
    direction: &str,
    edge_kinds: Option<&[String]>,
    max_hops: u32,
    limit: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let ws = skellycode_core::FederatedWorkspace::open(workspace)?;
    let dir = TraverseDirection::parse(direction);
    let eks: Option<Vec<EdgeKind>> = edge_kinds
        .map(|ks| {
            ks.iter()
                .filter_map(|s| EdgeKind::parse(s))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let Some(report) = ws.federated_traverse(entity, dir, eks.as_deref(), max_hops, limit)? else {
        return Ok(format!(
            "TRAVERSE: entity '{entity}' not found in federated workspace.\n"
        ));
    };
    fmt_or_json(&report, json, || {
        format_traverse_compact(&report, token_budget)
    })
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

pub fn run_bridge_federated(
    workspace: &Path,
    from_queries: &[String],
    to_queries: &[String],
    max_hops: usize,
    max_paths: usize,
    token_budget: usize,
    json: bool,
) -> Result<String> {
    let ws = skellycode_core::FederatedWorkspace::open(workspace)?;
    let report = skellycode_graph::find_bridge_federated(
        &ws,
        from_queries,
        to_queries,
        max_hops,
        max_paths,
    )?;
    fmt_or_json(&report, json, || {
        format_bridge_compact(&report, token_budget)
    })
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

pub fn run_mode(root: Option<&Path>, target_mode: PersistenceMode) -> Result<String> {
    let id = resolve_project_identity(&resolve_root(root)?)?;
    switch_persistence_mode(&id, &resolve_project_paths(&id)?, target_mode)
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

fn exceeds_cold_file_limit(root: &Path, limit: usize) -> bool {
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
                if count > limit {
                    return true;
                }
            }
        }
    }
    false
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

        if needs_cold && exceeds_cold_file_limit(&identity.worktree_root, 600) {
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
                    "workspace={safe_root} status=indexing_background_large_repo (project_root=\"{safe_root}\")"
                ));
            }
            continue;
        }

        if let Ok(mut store) = SkellyStore::open(&paths.db_path)
            && refresh_opened_locked(&identity, &paths, &mut store).is_ok()
            && is_session_start
            && let Ok(ov) = store.overview(&identity, detect_active_mode(&paths).as_str(), 0, false)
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
mod tests {
    use super::*;
    use std::{fs, sync::Mutex};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn visual_auto_update_is_off_by_default_and_works_when_enabled() {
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

        fs::create_dir_all(&paths.solo_data_dir).unwrap();
        fs::write(
            paths.solo_data_dir.join("config.toml"),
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
        fs::create_dir_all(&paths.solo_data_dir).unwrap();
        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\n",
        )
        .unwrap();

        // 1. With embeddings = "auto" and no cached model, runs pure BM25 with zero nag.
        fs::write(
            paths.solo_data_dir.join("config.toml"),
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
            paths.solo_data_dir.join("config.toml"),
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
            paths.solo_data_dir.join("config.toml"),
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
            out_cfg.contains("skellycode models prefetch --model org/config-embed"),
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
            out.contains("skellycode models prefetch --model org/custom-embed"),
            "expected prefetch hint, got:\n{out}"
        );

        // 4. SKELLYCODE_EMBEDDINGS overrides config.toml embeddings policy.
        fs::write(
            paths.solo_data_dir.join("config.toml"),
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
            out_env_on.contains("skellycode models prefetch --model org/custom-embed"),
            "expected SKELLYCODE_EMBEDDINGS=on to activate:\n{out_env_on}"
        );

        fs::write(
            paths.solo_data_dir.join("config.toml"),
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
            !out_env_off.contains("skellycode models prefetch"),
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
    fn search_on_auto_activates_cached_model_on_tier0_and_off_disables_it() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (
            tmp.path().join("proj_auto_tier0"),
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

        // Build a tiny synthetic verified model in cache
        let model_dir = cache.join("models/org_tier0-synth");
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
        let tok_sha =
            skellycode_core::sha256_file_streaming(&model_dir.join("tokenizer.json")).unwrap();
        let st_sha =
            skellycode_core::sha256_file_streaming(&model_dir.join("model.safetensors")).unwrap();
        let manifest_path = tmp.path().join("manifest.json");
        let manifest = serde_json::json!([{
            "model_id": "org/tier0-synth",
            "download_base_url": "https://example.invalid/releases/v0",
            "artifacts": [
                {"filename": "tokenizer.json", "sha256": tok_sha, "size_bytes": tok.to_string().len()},
                {"filename": "model.safetensors", "sha256": st_sha, "size_bytes": st.len()}
            ]
        }]);
        fs::write(&manifest_path, manifest.to_string()).unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
            std::env::set_var("SKELLYCODE_MODEL_ID", "org/tier0-synth");
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &manifest_path);
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
        }

        let (_, paths, mut store, _) = open_and_refresh(Some(&repo)).unwrap();
        fs::create_dir_all(&paths.solo_data_dir).unwrap();

        // With embeddings = "off", semantic-only query "grass" does NOT match foliage.rs
        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"off\"\n",
        )
        .unwrap();
        let out_off = search_on(&paths, &mut store, "grass", None, None, 10, 1500, false).unwrap();
        assert!(
            !out_off.contains("foliage.rs"),
            "embeddings=off must not run semantic search, got:\n{out_off}"
        );
        assert!(!paths.worktree_cache_dir.join("vectors.q8").exists());

        // With embeddings = "auto" and cached model, Tier 0 activates hybrid RRF automatically
        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"auto\"\n",
        )
        .unwrap();
        let out_auto = search_on(&paths, &mut store, "grass", None, None, 10, 1500, false).unwrap();
        assert!(
            out_auto.contains("foliage.rs"),
            "expected cached model to activate in auto mode on Tier 0, got:\n{out_auto}"
        );
        assert!(
            paths.worktree_cache_dir.join("vectors.q8").is_file(),
            "expected vectors.q8 sidecar to be created"
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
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
        std::fs::create_dir_all(&paths.solo_data_dir).unwrap();
        std::fs::write(
            paths.solo_data_dir.join("config.toml"),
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
}

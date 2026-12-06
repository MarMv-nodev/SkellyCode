use crate::http_mcp::{build_allowed_hosts, extract_host_name, extract_origin_host, generate_csprng_token};
use anyhow::{Context, Result, bail};
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use constant_time_eq::constant_time_eq;
use skellycode_core::{
    SkellyStore, EdgeKind, LocalEmbedder, NodeKind, OverviewReport, PersistenceMode,
    ProjectIdentity, ProjectPaths, ScaleTier, TraverseDirection, VfsMode, annotations_fingerprint,
    atomic_write_private, create_dir_all_private, detect_active_mode,
    format_overview_compact, format_search_compact, format_traverse_compact,
    frame_untrusted_output, harden_file_mode_private, is_code_workspace, load_effective_config,
    load_merged_annotations, notes::atomic_write, redact_sensitive, resolve_embeddings_policy,
    resolve_local_model_id, resolve_project_identity, resolve_project_paths, rrf_fuse_hits,
    sanitize_inline_untrusted, should_activate_embeddings, switch_persistence_mode,
    write_annotation,
};
use skellycode_graph::{
    TransientGraph, find_bridge, find_bridge_with_graph, format_bridge_compact,
    run_transient_analytics,
};
use skellycode_parse::{IndexStats, index_repository, ingest_scip_file};
use skellycode_view::{build_viewer_payload, render_html, render_mermaid, viewer_csp_http_header};
use notify_debouncer_mini::{
    DebounceEventResult, DebouncedEventBatch, Debouncer, new_debouncer,
    notify::{RecommendedWatcher, RecursiveMode},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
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
        let f = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&p).ok()?;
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
    ".git", "target", "node_modules", ".venv", "__pycache__", ".skellycode",
    "vendor", "thirdparty", "third_party",
];

fn default_watch_limit() -> usize {
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
        && let Ok(max_w) = raw.trim().parse::<usize>()
    {
        return (max_w / 8).clamp(2048, 8192);
    }
    4096
}

fn fmt_or_json<T: Serialize>(val: &T, json: bool, compact: impl FnOnce() -> String) -> Result<String> {
    let raw = if json { serde_json::to_string_pretty(val)? } else { compact() };
    Ok(redact_sensitive(&raw))
}

pub fn resolve_root(root: Option<&Path>) -> Result<PathBuf> {
    match root {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().context("failed to determine current working directory"),
    }
}

fn refresh_opened_locked(identity: &ProjectIdentity, paths: &ProjectPaths, store: &mut SkellyStore) -> Result<IndexStats> {
    let stats = index_repository(identity, paths, store)?;
    if stats.updated_files > 0 || stats.removed_files > 0 {
        let analytics_ready = store.get_meta("analytics_version")?.is_some();
        let changed_n = stats.updated_files + stats.removed_files;
        if !analytics_ready || stats.total_files <= 5_000 || changed_n >= 25 {
            run_transient_analytics(store).context("failed to refresh transient graph analytics")?;
        } else {
            let dirty = store.get_meta("analytics_dirty_edits")?
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0)
                + changed_n;
            if dirty >= 25 {
                run_transient_analytics(store).context("failed to refresh transient graph analytics")?;
            } else {
                store.set_meta("analytics_dirty_edits", &dirty.to_string())?;
            }
        }
        if load_effective_config(paths).visual.auto_update {
            let payload = build_viewer_payload(store, identity, detect_active_mode(paths).as_str(), 600)?;
            atomic_write_private(&paths.worktree_cache_dir.join("view.html"), render_html(&payload)?.as_bytes())?;
        }
    }
    Ok(stats)
}

pub fn open_and_refresh(root: Option<&Path>) -> Result<(ProjectIdentity, ProjectPaths, SkellyStore, IndexStats)> {
    let identity = resolve_project_identity(&resolve_root(root)?)?;
    let paths = resolve_project_paths(&identity)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let mut store = SkellyStore::open(&paths.db_path)?;
    let stats = refresh_opened_locked(&identity, &paths, &mut store)?;
    Ok((identity, paths, store, stats))
}

pub fn watcher_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    { "inotify" }
    #[cfg(target_os = "macos")]
    { "FSEvents" }
    #[cfg(windows)]
    { "ReadDirectoryChangesW" }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    { "notify" }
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
        .map_err(|e| format!("failed to initialize {} watcher: {e}", watcher_backend_name()))?;

        #[cfg(target_os = "linux")]
        {
            let mut stack = vec![root.to_path_buf()];
            let mut count = 0usize;
            while let Some(dir) = stack.pop() {
                if count >= max_dirs {
                    return Err(format!("non-ignored directory count exceeds inotify budget ({max_dirs})"));
                }
                debouncer
                    .watcher()
                    .watch(&dir, RecursiveMode::NonRecursive)
                    .map_err(|e| format!("inotify watch failed at {}: {e}", dir.display()))?;
                count += 1;
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                for e in rd.flatten() {
                    if !e.file_type().is_ok_and(|t| t.is_dir()) { continue; }
                    let name = e.file_name();
                    if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) { continue; }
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

        Ok(Self { _debouncer: debouncer, dirty, needs_rewatch })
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
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) { continue; }
                let name = e.file_name();
                if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) { continue; }
                stack.push(e.path());
            }
        }
        (true, format!("native {backend} ({count} dirs, budget={limit})"))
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

struct CachedRepo {
    identity: ProjectIdentity,
    paths: ProjectPaths,
    store: SkellyStore,
    watcher: Option<DirWatcher>,
    watcher_exceeded: bool,
    last_fs_scan: Instant,
    last_data_ver: i64,
    last_ann_sig: String,
    transient_graph: Option<TransientGraph>,
    cached_overview: Option<((usize, bool), OverviewReport)>,
}

/// Persistent warm session cache for long-lived MCP servers:
/// keeps SQLite WAL, mmap, prepared statements, lazy `TransientGraph`, and `OverviewReport` hot,
/// using kernel `inotify` (1 µs poll) to invalidate immediately with 0 ms staleness on any edit.
#[derive(Default)]
pub struct RepoSessionCache {
    repos: Mutex<HashMap<PathBuf, CachedRepo>>,
}

impl RepoSessionCache {
    fn lock_and_ensure<'a>(
        map: &'a mut HashMap<PathBuf, CachedRepo>, root: Option<&Path>,
    ) -> Result<&'a mut CachedRepo> {
        let key = resolve_root(root)?;
        let first_open = !map.contains_key(&key);
        let watch_limit = default_watch_limit();
        if first_open {
            let identity = resolve_project_identity(&key)?;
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
            map.insert(key.clone(), CachedRepo {
                identity, paths, store, watcher, watcher_exceeded, last_fs_scan: Instant::now(),
                last_data_ver, last_ann_sig, transient_graph: None, cached_overview: None,
            });
        }
        let repo = map.get_mut(&key).unwrap();
        if !first_open {
            let (fs_dirty, needs_rewatch) = match repo.watcher.as_ref() {
                Some(w) => w.poll_dirty(),
                None => (repo.last_fs_scan.elapsed() >= Duration::from_secs(2), false),
            };
            let cur_dv = repo.store.data_version().unwrap_or(0);
            let cur_ann = annotations_fingerprint(&repo.paths);
            let db_or_ann_changed = cur_dv != repo.last_data_ver || cur_ann != repo.last_ann_sig;
            if fs_dirty || db_or_ann_changed {
                if needs_rewatch && !repo.watcher_exceeded {
                    repo.watcher = DirWatcher::watch_tree(&repo.identity.worktree_root, watch_limit).ok();
                    if repo.watcher.is_none() { repo.watcher_exceeded = true; }
                }
                let _lock = IndexLock::acquire_blocking(&repo.paths.worktree_cache_dir);
                let stats = refresh_opened_locked(&repo.identity, &repo.paths, &mut repo.store)?;
                repo.last_fs_scan = Instant::now();
                if stats.updated_files > 0 || stats.removed_files > 0 || db_or_ann_changed {
                    repo.transient_graph = None;
                    repo.cached_overview = None;
                }
                repo.last_data_ver = repo.store.data_version().unwrap_or(0);
                repo.last_ann_sig = annotations_fingerprint(&repo.paths);
            }
        }
        Ok(repo)
    }

    pub fn with_repo<T>(
        &self, root: Option<&Path>,
        f: impl FnOnce(&ProjectIdentity, &ProjectPaths, &mut SkellyStore) -> Result<T>,
    ) -> Result<T> {
        let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = Self::lock_and_ensure(&mut map, root)?;
        let res = f(&repo.identity, &repo.paths, &mut repo.store);
        let new_dv = repo.store.data_version().unwrap_or(repo.last_data_ver);
        let new_ann = annotations_fingerprint(&repo.paths);
        if new_dv != repo.last_data_ver || new_ann != repo.last_ann_sig {
            repo.transient_graph = None;
            repo.cached_overview = None;
            repo.last_data_ver = new_dv;
            repo.last_ann_sig = new_ann;
        }
        res
    }

    pub fn annotate_cached(&self, root: Option<&Path>, target_id: &str, summary: &str, tags: &[String], invariants: &[String]) -> Result<String> {
        let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = Self::lock_and_ensure(&mut map, root)?;
        let res = annotate_on(&repo.identity, &repo.paths, &mut repo.store, target_id, summary, tags, invariants)?;
        // Explicit invalidation: SQLite PRAGMA data_version does not increment on same-connection writes.
        repo.transient_graph = None;
        repo.cached_overview = None;
        repo.last_data_ver = repo.store.data_version().unwrap_or(repo.last_data_ver);
        repo.last_ann_sig = annotations_fingerprint(&repo.paths);
        Ok(res)
    }

    pub fn overview_cached(&self, root: Option<&Path>, max_dirs: usize, outlines: bool, token_budget: usize, json: bool) -> Result<String> {
        let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = Self::lock_and_ensure(&mut map, root)?;
        let key = (max_dirs, outlines);
        if repo.cached_overview.as_ref().is_none_or(|(k, _)| *k != key) {
            let rep = repo.store.overview(&repo.identity, detect_active_mode(&repo.paths).as_str(), max_dirs, outlines)?;
            repo.cached_overview = Some((key, rep));
        }
        let rep = &repo.cached_overview.as_ref().unwrap().1;
        fmt_or_json(rep, json, || format_overview_compact(rep, token_budget))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn bridge_cached(&self, root: Option<&Path>, from_q: &[String], to_q: &[String], max_hops: usize, max_paths: usize, token_budget: usize, json: bool) -> Result<String> {
        let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = Self::lock_and_ensure(&mut map, root)?;
        if repo.transient_graph.is_none() {
            repo.transient_graph = Some(TransientGraph::load_from_store(&repo.store)?);
        }
        let tg = repo.transient_graph.as_ref().unwrap();
        let report = find_bridge_with_graph(&repo.store, tg, from_q, to_q, max_hops, max_paths)?;
        fmt_or_json(&report, json, || format_bridge_compact(&report, token_budget))
    }
}

pub fn overview_on(id: &ProjectIdentity, paths: &ProjectPaths, store: &SkellyStore, max_dirs: usize, outlines: bool, token_budget: usize, json: bool) -> Result<String> {
    let report = store.overview(id, detect_active_mode(paths).as_str(), max_dirs, outlines)?;
    fmt_or_json(&report, json, || format_overview_compact(&report, token_budget))
}

#[allow(clippy::too_many_arguments)]
pub fn search_on(paths: &ProjectPaths, store: &mut SkellyStore, query: &str, scope: Option<&str>, kind: Option<&str>, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let kind_parsed = kind.and_then(NodeKind::parse);
    let bm25 = store.search(query, scope, kind_parsed, limit)?;
    let cfg = load_effective_config(paths);
    let tier = ScaleTier::from_file_count(store.file_count()?);
    let allow_file_vectors = kind_parsed.is_none() || kind_parsed == Some(NodeKind::File);
    let mut missing_model_notice: Option<String> = None;
    let embeddings_policy = resolve_embeddings_policy(&cfg.embeddings);
    let hits = if allow_file_vectors
        && should_activate_embeddings(tier, &embeddings_policy)
        && let Some(model_id) = resolve_local_model_id(cfg.embeddings_model.as_deref())
    {
        match LocalEmbedder::load_cached_only_cached(&model_id)? {
            Some(emb) => {
                store.sync_semantic_card_embeddings(emb.as_ref())?;
                let wants_tests = query.to_ascii_lowercase().contains("test");
                match emb.embed_batch(&[query.to_string()]).first() {
                    Some(q_vec) => {
                        let vec_ranked = store.vector_search(q_vec, &emb.model_id, scope, wants_tests, limit * 2)?;
                        rrf_fuse_hits(bm25, &vec_ranked, |id| store.lookup_node_as_hit(id).ok().flatten(), limit)
                    }
                    None => bm25,
                }
            }
            None => {
                missing_model_notice = Some(model_id);
                bm25
            }
        }
    } else {
        bm25
    };
    fmt_or_json(&hits, json, || {
        let mut out = format_search_compact(query, &hits, token_budget);
        if let Some(ref model_id) = missing_model_notice {
            out.push_str(&format!(
                "info: configured semantic model '{model_id}' not cached (BM25 only; run `skellycode models prefetch --model {model_id}` for offline hybrid RRF)\n"
            ));
        }
        out
    })
}

#[allow(clippy::too_many_arguments)]
pub fn traverse_on(store: &SkellyStore, entity: &str, direction: &str, edge_kinds: Option<&[String]>, max_hops: u32, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let parsed: Option<Vec<EdgeKind>> = edge_kinds.map(|ks| ks.iter().filter_map(|k| EdgeKind::parse(k)).collect());
    let slice = parsed.as_deref().filter(|s| !s.is_empty());
    let Some(report) = store.traverse(entity, TraverseDirection::parse(direction), slice, max_hops, limit)? else {
        return Ok(format!("TRAVERSE: entity not found matching \"{entity}\"\n"));
    };
    fmt_or_json(&report, json, || format_traverse_compact(&report, token_budget))
}

pub fn bridge_on(store: &SkellyStore, from_queries: &[String], to_queries: &[String], max_hops: usize, max_paths: usize, token_budget: usize, json: bool) -> Result<String> {
    let report = find_bridge(store, from_queries, to_queries, max_hops, max_paths)?;
    fmt_or_json(&report, json, || format_bridge_compact(&report, token_budget))
}

pub fn annotate_on(id: &ProjectIdentity, paths: &ProjectPaths, store: &mut SkellyStore, target_id: &str, summary: &str, tags: &[String], invariants: &[String]) -> Result<String> {
    let resolved = store.resolve_entity_id(target_id)?.map(|(x, _, _)| x).unwrap_or_else(|| target_id.to_string());
    let hash = store.current_content_hash(&resolved)?;
    let (ann, saved) = write_annotation(id, paths, &resolved, summary, tags, invariants, &hash)?;
    store.sync_annotations(&load_merged_annotations(paths))?;
    store.set_meta("ann_sig", &annotations_fingerprint(paths))?;
    Ok(format!(
        "ANNOTATED {} [layer={}, lamport={}, hash={}]\nfile: {}\nsummary: {}",
        ann.target_id, ann.source_layer, ann.lamport, ann.content_hash, saved.display(), ann.summary
    ))
}

pub fn view_on(id: &ProjectIdentity, paths: &ProjectPaths, store: &SkellyStore, format: &str, out_path: Option<&Path>, max_files: usize, max_nodes: usize) -> Result<String> {
    let mode = detect_active_mode(paths).as_str();
    match format.to_ascii_lowercase().as_str() {
        "compact" | "text" | "ascii" => {
            let text = format_overview_compact(&store.overview(id, mode, max_nodes, false)?, 1500);
            if let Some(p) = out_path {
                atomic_write(p, text.as_bytes())?;
                return Ok(format!("VIEW [compact] written to {}", p.display()));
            }
            Ok(text)
        }
        "mermaid" => {
            let diagram = render_mermaid(&build_viewer_payload(store, id, mode, max_files)?, max_nodes);
            if let Some(p) = out_path {
                atomic_write(p, diagram.as_bytes())?;
                return Ok(format!("VIEW [mermaid] written to {} ({} bytes)", p.display(), diagram.len()));
            }
            Ok(diagram)
        }
        "html" => {
            let payload = build_viewer_payload(store, id, mode, max_files)?;
            let html = render_html(&payload)?;
            let dest = out_path.map(PathBuf::from).unwrap_or_else(|| paths.worktree_cache_dir.join("view.html"));
            atomic_write_private(&dest, html.as_bytes())?;
            Ok(format!(
                "VIEW [html] generated offline viewer ({} KB, {} nodes, {} edges)\nfile: {}\nopen: file://{}",
                html.len() / 1024, payload.nodes.len(), payload.edges.len(), dest.display(), dest.display()
            ))
        }
        other => bail!("unsupported view format '{other}'; expected: html, mermaid, compact"),
    }
}

pub fn run_snapshot_export(root: Option<&Path>, out: &Path) -> Result<String> {
    let (id, _, store, _) = open_and_refresh(root)?;
    let info = store.export_snapshot(out)?;
    Ok(format!(
        "SNAPSHOT EXPORTED {} -> {}\nfiles={} | nodes={} | size={:.2} MB\nsha256={}",
        id.project_id, info.path.display(), info.file_count, info.node_count,
        info.size_bytes as f64 / (1024.0 * 1024.0), info.sha256
    ))
}

pub fn run_snapshot_import(root: Option<&Path>, file: &Path, sha256: Option<&str>) -> Result<String> {
    let id = resolve_project_identity(&resolve_root(root)?)?;
    let paths = resolve_project_paths(&id)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let info = SkellyStore::import_snapshot(file, &paths.worktree_cache_dir, sha256)?;
    Ok(format!(
        "SNAPSHOT IMPORTED {} (overlay attached)\nbase={} | files={} | nodes={} | size={:.2} MB\nsha256={}",
        id.project_id, info.path.display(), info.file_count, info.node_count,
        info.size_bytes as f64 / (1024.0 * 1024.0), info.sha256
    ))
}

pub fn run_snapshot_status(root: Option<&Path>) -> Result<String> {
    let id = resolve_project_identity(&resolve_root(root)?)?;
    let paths = resolve_project_paths(&id)?;
    if !paths.db_path.exists() {
        return Ok(format!("SNAPSHOT STATUS {} | no local graph.db yet", id.project_id));
    }
    let store = SkellyStore::open(&paths.db_path)?;
    match store.base_snapshot_path() {
        Some(base) => Ok(format!(
            "SNAPSHOT OVERLAY ACTIVE | project={} | base={} | total_files={}",
            id.project_id, base.display(), store.file_count()?
        )),
        None => Ok(format!(
            "SNAPSHOT OVERLAY INACTIVE | project={} | local_files={}",
            id.project_id, store.file_count()?
        )),
    }
}

pub fn run_ingest_scip(root: Option<&Path>, scip_file: &Path) -> Result<String> {
    let (id, paths, mut store, _) = open_and_refresh(root)?;
    let _lock = IndexLock::acquire_blocking(&paths.worktree_cache_dir);
    let stats = ingest_scip_file(scip_file, &mut store)?;
    let _ = run_transient_analytics(&mut store);
    Ok(format!(
        "INGESTED SCIP {} -> {} | docs={} | symbols={} | external={} | nodes_added={} | exact_scip_edges={} in {}ms",
        scip_file.display(), id.project_id, stats.documents, stats.symbols_mapped,
        stats.external_symbols, stats.nodes_added, stats.edges_upserted, stats.elapsed_ms
    ))
}

pub fn run_index(root: Option<&Path>) -> Result<String> {
    let (id, paths, _, s) = open_and_refresh(root)?;
    let mut msg = format!(
        "INDEXED {} ({}) | mode={} | {} files ({} updated, {} removed, {} cached) in {}ms\ndb: {}",
        id.project_id, id.identity_source, detect_active_mode(&paths).as_str(),
        s.total_files, s.updated_files, s.removed_files, s.skipped_unchanged, s.elapsed_ms,
        paths.db_path.display()
    );
    if let Some(ref w) = paths.fs_relocated_warning { msg.push_str(&format!("\nWARN: {w}")); }
    Ok(msg)
}

pub fn run_overview(root: Option<&Path>, max_dirs: usize, outlines: bool, token_budget: usize, json: bool) -> Result<String> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    overview_on(&id, &paths, &store, max_dirs, outlines, token_budget, json)
}

pub fn run_search(root: Option<&Path>, query: &str, scope: Option<&str>, kind: Option<&str>, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let (_, paths, mut store, _) = open_and_refresh(root)?;
    search_on(&paths, &mut store, query, scope, kind, limit, token_budget, json)
}

pub fn run_search_federated(workspace: &Path, query: &str, scope: Option<&str>, kind: Option<&str>, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let ws = skellycode_core::FederatedWorkspace::open(workspace)?;
    let nk = kind.and_then(NodeKind::parse);
    let hits = ws.federated_search(query, scope, nk, limit)?;
    if json { Ok(serde_json::to_string_pretty(&hits)?) } else { Ok(format_search_compact(query, &hits, token_budget)) }
}

#[allow(clippy::too_many_arguments)]
pub fn run_traverse(root: Option<&Path>, entity: &str, direction: &str, edge_kinds: Option<&[String]>, max_hops: u32, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    traverse_on(&store, entity, direction, edge_kinds, max_hops, limit, token_budget, json)
}

#[allow(clippy::too_many_arguments)]
pub fn run_traverse_federated(workspace: &Path, entity: &str, direction: &str, edge_kinds: Option<&[String]>, max_hops: u32, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let ws = skellycode_core::FederatedWorkspace::open(workspace)?;
    let dir = TraverseDirection::parse(direction);
    let eks: Option<Vec<EdgeKind>> = edge_kinds.map(|ks| ks.iter().filter_map(|s| EdgeKind::parse(s)).collect());
    let Some(report) = ws.federated_traverse(entity, dir, eks.as_deref(), max_hops, limit)? else {
        return Ok(format!("TRAVERSE: entity '{entity}' not found in federated workspace.\n"));
    };
    if json { Ok(serde_json::to_string_pretty(&report)?) } else { Ok(format_traverse_compact(&report, token_budget)) }
}

pub fn run_bridge(root: Option<&Path>, from_queries: &[String], to_queries: &[String], max_hops: usize, max_paths: usize, token_budget: usize, json: bool) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    bridge_on(&store, from_queries, to_queries, max_hops, max_paths, token_budget, json)
}

pub fn run_bridge_federated(workspace: &Path, from_queries: &[String], to_queries: &[String], max_hops: usize, max_paths: usize, token_budget: usize, json: bool) -> Result<String> {
    let ws = skellycode_core::FederatedWorkspace::open(workspace)?;
    let report = skellycode_graph::find_bridge_federated(&ws, from_queries, to_queries, max_hops, max_paths)?;
    if json { Ok(serde_json::to_string_pretty(&report)?) } else { Ok(format_bridge_compact(&report, token_budget)) }
}

pub fn run_annotate(root: Option<&Path>, target_id: &str, summary: &str, tags: &[String], invariants: &[String]) -> Result<String> {
    let (id, paths, mut store, _) = open_and_refresh(root)?;
    annotate_on(&id, &paths, &mut store, target_id, summary, tags, invariants)
}

pub fn run_mode(root: Option<&Path>, target_mode: PersistenceMode) -> Result<String> {
    let id = resolve_project_identity(&resolve_root(root)?)?;
    switch_persistence_mode(&id, &resolve_project_paths(&id)?, target_mode)
}

pub fn run_view(root: Option<&Path>, format: &str, out_path: Option<&Path>, max_files: usize, max_nodes: usize) -> Result<String> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    view_on(&id, &paths, &store, format, out_path, max_files, max_nodes)
}

#[derive(Clone)]
struct ViewSecState {
    allowed_hosts: Arc<std::collections::HashSet<String>>,
    cap_token: Arc<String>,
    csp_header: HeaderValue,
}

#[derive(Deserialize)]
struct ViewTokenQuery {
    token: Option<String>,
}

async fn view_security_middleware(State(st): State<ViewSecState>, req: Request, next: Next) -> Response {
    if extract_host_name(req.headers(), req.uri()).is_none_or(|h| !st.allowed_hosts.contains(&h)) {
        return (StatusCode::FORBIDDEN, "Forbidden: untrusted or missing Host header").into_response();
    }
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let ok = origin.to_str().ok().and_then(extract_origin_host).is_some_and(|h| st.allowed_hosts.contains(&h));
        if !ok {
            return (StatusCode::FORBIDDEN, "Forbidden: untrusted Origin header").into_response();
        }
    }
    next.run(req).await
}

pub fn build_view_http_router(
    html: Arc<String>, allowed_hosts: std::collections::HashSet<String>, cap_token: Arc<String>,
) -> Result<Router> {
    let csp_header = HeaderValue::from_str(&viewer_csp_http_header()?)
        .context("invalid viewer CSP header")?;
    let sec = ViewSecState { allowed_hosts: Arc::new(allowed_hosts), cap_token, csp_header };
    let sec_route = sec.clone();
    let h = Arc::clone(&html);
    Ok(Router::new()
        .route("/", get(move |Query(q): Query<ViewTokenQuery>, headers: axum::http::HeaderMap| {
            let body = (*h).clone();
            let st = sec_route.clone();
            async move {
                let supplied = q.token.as_deref().map(str::trim).filter(|s| !s.is_empty()).or_else(|| {
                    headers.get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
                        .map(str::trim)
                });
                let ok = supplied.is_some_and(|tok| constant_time_eq(tok.as_bytes(), st.cap_token.as_bytes()));
                if !ok {
                    return (StatusCode::UNAUTHORIZED, "Unauthorized: valid viewer capability token required").into_response();
                }
                ([
                    (header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    (header::CONTENT_SECURITY_POLICY, st.csp_header),
                    (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
                    (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
                    (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
                ], body).into_response()
            }
        }))
        .route("/health", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(sec, view_security_middleware)))
}

pub async fn serve_view_http(root: Option<&Path>, port: u16, max_files: usize, allow_hosts: Vec<String>, token: Option<String>) -> Result<()> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    let payload = build_viewer_payload(&store, &id, detect_active_mode(&paths).as_str(), max_files)?;
    let html = Arc::new(render_html(&payload)?);
    let cap_token = token.filter(|s| !s.trim().is_empty()).unwrap_or_else(generate_csprng_token);
    let allowed = build_allowed_hosts("127.0.0.1", &allow_hosts);
    let app = build_view_http_router(html, allowed, Arc::new(cap_token.clone()))?;

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await.with_context(|| format!("failed to bind viewer server on http://{addr}"))?;
    let actual = listener.local_addr()?;
    eprintln!("SkellyCode viewer serving {} ({} nodes, {} edges) at http://{actual}/?token={cap_token}", payload.root_name, payload.nodes.len(), payload.edges.len());
    eprintln!("For phone access over Tailscale: tailscale serve --bg {}", actual.port());
    eprintln!("Press Ctrl+C to stop.");
    axum::serve(listener, app)
        .with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; })
        .await?;
    Ok(())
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
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let name = e.file_name();
                if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) { continue; }
                stack.push(e.path());
            } else if ft.is_file() {
                count += 1;
                if count > limit { return true; }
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
        parsed.workspace_paths.into_iter().map(PathBuf::from).collect()
    } else if let Some(cwd) = parsed.cwd {
        vec![PathBuf::from(cwd)]
    } else {
        Vec::new()
    };

    let mut seen_roots = std::collections::HashSet::new();
    let mut notices = Vec::new();
    for dir in candidates {
        if !is_code_workspace(&dir) { continue; }
        let Ok(identity) = resolve_project_identity(&dir) else { continue };
        if !seen_roots.insert(identity.worktree_root.clone()) { continue; }
        let Ok(paths) = resolve_project_paths(&identity) else { continue };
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
                let shown: Vec<String> = ov.stale_annotations.iter().take(3).map(|s| sanitize_inline_untrusted(s)).collect();
                let extra = if stale_cnt > shown.len() { format!(", +{} more", stale_cnt - shown.len()) } else { String::new() };
                format!("; {active_cnt} active, {stale_cnt} stale notes ({}{extra})", shown.join(", "))
            } else if active_cnt > 0 {
                format!("; {active_cnt} active notes")
            } else {
                String::new()
            };
            notices.push(format!(
                "workspace={safe_root} ({} files, {}{notes_part}; project_root=\"{safe_root}\")",
                ov.file_count, ov.scale_tier.as_str()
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
        let (repo, cache, data) = (tmp.path().join("proj"), tmp.path().join("cache"), tmp.path().join("data"));
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let (_, paths, _, _) = open_and_refresh(Some(&repo)).unwrap();
        assert!(!paths.worktree_cache_dir.join("view.html").exists());

        fs::create_dir_all(&paths.solo_data_dir).unwrap();
        fs::write(paths.solo_data_dir.join("config.toml"), "mode = \"solo\"\n[visual]\nauto_update = true\n").unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello_v2() {}\n").unwrap();
        let (_, paths2, _, _) = open_and_refresh(Some(&repo)).unwrap();
        assert!(paths2.worktree_cache_dir.join("view.html").exists());

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn session_cache_detects_edits_creates_and_deletes_immediately() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (tmp.path().join("proj_watch"), tmp.path().join("cache"), tmp.path().join("data"));
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn alpha_orig() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let r1 = sess.with_repo(Some(&repo), |_, p, s| search_on(p, s, "alpha_orig", None, None, 5, 1000, false)).unwrap();
        assert!(r1.contains("alpha_orig"));

        // Helper: wait up to 450ms (well below the 2000ms fallback scan) for the 50ms debounced OS watcher.
        let wait_until = |needle: &str, query: &str| {
            let start = Instant::now();
            loop {
                let out = sess.with_repo(Some(&repo), |_, p, s| search_on(p, s, query, None, None, 5, 1000, false)).unwrap();
                if out.contains(needle) { return out; }
                assert!(start.elapsed() < Duration::from_millis(600), "debounced watcher did not observe '{needle}' in time; last:\n{out}");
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
    fn index_lock_try_acquire_and_release_works_cross_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_dir = tmp.path().join("cache_lock");
        let first = IndexLock::try_acquire(&lock_dir).expect("first lock must succeed");
        assert!(lock_dir.join("index.lock").exists());
        assert!(!lock_dir.join("graph.db").exists());
        assert!(IndexLock::try_acquire(&lock_dir).is_none(), "concurrent try_acquire must fail while held");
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
        assert!(!watcher.poll_dirty().0, "writes in skipped dir `target/` should not mark watcher dirty");

        // Write inside `src/` MUST mark watcher dirty well below 500ms
        fs::write(repo.join("src/lib.rs"), "pub fn v2() {}\n").unwrap();
        let start = Instant::now();
        let mut saw_dirty = false;
        while start.elapsed() < Duration::from_millis(500) {
            if watcher.poll_dirty().0 { saw_dirty = true; break; }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(saw_dirty, "native debounced watcher failed to report edit in src/lib.rs");
    }

    #[test]
    fn annotate_cached_immediately_invalidates_overview_cache_on_same_connection() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (tmp.path().join("proj_ann"), tmp.path().join("cache"), tmp.path().join("data"));
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn core_api() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let ov1 = sess.overview_cached(Some(&repo), 20, true, 1500, false).unwrap();
        assert!(!ov1.contains("Core API module"));

        sess.annotate_cached(Some(&repo), "dir:src", "Core API module for testing", &["api".into()], &[]).unwrap();
        let ov2 = sess.overview_cached(Some(&repo), 20, true, 1500, false).unwrap();
        assert!(ov2.contains("Core API module"), "cached overview was stale:\n{ov2}");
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
            tmp.path().join("repo_a"), tmp.path().join("repo_b"), tmp.path().join("plain_notes"),
            tmp.path().join("cache"), tmp.path().join("data"),
        );
        fs::create_dir_all(repo_a.join(".git")).unwrap();
        fs::create_dir_all(repo_a.join("packages/sub")).unwrap();
        fs::write(repo_a.join("packages/sub/mod.rs"), "pub fn alpha() {}\n").unwrap();
        fs::create_dir_all(repo_b.join("src")).unwrap();
        fs::write(repo_b.join("Cargo.toml"), "[package]\nname = \"b\"\nversion = \"0.1.0\"\n").unwrap();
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
        let msg = v["injectSteps"][0]["systemMessage"]["systemMessage"].as_str().unwrap();
        assert!(msg.contains("repo_a") && msg.contains("repo_b") && msg.contains("project_root="), "got:\n{msg}");

        // PostToolUse -> refreshes silently and returns {}
        fs::write(repo_b.join("src/lib.rs"), "pub fn beta_v2() {}\n").unwrap();
        let post_in = serde_json::json!({
            "hookEventName": "PostToolUse",
            "workspacePaths": [repo_b.to_str().unwrap()]
        }).to_string();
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
        }).to_string();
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
        let (repo, cache, data) = (tmp.path().join("proj_lock"), tmp.path().join("cache"), tmp.path().join("data"));
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("Cargo.toml"), "[package]\nname = \"lk\"\nversion = \"0.1.0\"\n").unwrap();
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
        assert!(out.contains("in progress"), "expected in-progress notice, got: {out}");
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
        let (repo, cache, data) = (tmp.path().join("proj_nowatch"), tmp.path().join("cache"), tmp.path().join("data"));
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn alpha() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let _ = sess.overview_cached(Some(&repo), 20, true, 1500, false).unwrap();
        // Simulate >8192 dirs (watcher_exceeded) and expired scan window
        {
            let mut map = sess.repos.lock().unwrap();
            let r = map.values_mut().next().unwrap();
            r.watcher = None;
            r.watcher_exceeded = true;
            r.last_fs_scan = Instant::now() - Duration::from_secs(10);
            assert!(r.cached_overview.is_some());
        }
        // Zero-change scan must NOT wipe cached_overview
        let _ = sess.overview_cached(Some(&repo), 20, true, 1500, false).unwrap();
        {
            let map = sess.repos.lock().unwrap();
            let r = map.values().next().unwrap();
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
        let (repo, cache, data) = (tmp.path().join("proj_kind"), tmp.path().join("cache"), tmp.path().join("data"));
        fs::create_dir_all(repo.join("src/sub")).unwrap();
        fs::write(repo.join("src/sub/render.rs"), "pub fn render_widget() {}\n").unwrap();
        fs::write(repo.join("src/other.rs"), "pub fn other_fn() {}\n").unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache);
            std::env::set_var("SKELLYCODE_DATA_DIR", &data);
        }

        let (_, paths, mut store, _) = open_and_refresh(Some(&repo)).unwrap();
        let out = search_on(&paths, &mut store, "render", Some("src/sub"), Some("callable"), 10, 1500, true).unwrap();
        let hits: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert!(!hits.is_empty());
        assert!(hits.iter().all(|h| h["kind"] == "callable" && h["path"].as_str().unwrap().starts_with("src/sub")));

        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[test]
    fn search_on_never_downloads_when_model_missing_even_with_embeddings_on() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache, data) = (tmp.path().join("proj_zero_egress"), tmp.path().join("cache"), tmp.path().join("data"));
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
        fs::write(paths.solo_data_dir.join("config.toml"), "mode = \"solo\"\nembeddings = \"on\"\n").unwrap();

        // 1. With no model configured (default clean slot), runs pure BM25 with zero nag.
        let out_default = search_on(&paths, &mut store, "zero_egress_target", None, None, 10, 1500, false).unwrap();
        assert!(out_default.contains("zero_egress_target"), "expected BM25 hit, got:\n{out_default}");
        assert!(!out_default.contains("skellycode models prefetch"), "unexpected hint when no model configured:\n{out_default}");

        // 2. config.toml embeddings_model activates zero-egress lookup and emits hint.
        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\nembeddings_model = \"org/config-embed\"\n",
        )
        .unwrap();
        let out_cfg = search_on(&paths, &mut store, "zero_egress_target", None, None, 10, 1500, false).unwrap();
        assert!(out_cfg.contains("zero_egress_target"), "expected BM25 hit, got:\n{out_cfg}");
        assert!(out_cfg.contains("skellycode models prefetch --model org/config-embed"), "expected config model hint, got:\n{out_cfg}");

        // 3. SKELLYCODE_MODEL_ID overrides config.toml embeddings_model.
        unsafe { std::env::set_var("SKELLYCODE_MODEL_ID", "org/custom-embed"); }
        let out = search_on(&paths, &mut store, "zero_egress_target", None, None, 10, 1500, false).unwrap();
        assert!(out.contains("zero_egress_target"), "expected BM25 hit, got:\n{out}");
        assert!(out.contains("skellycode models prefetch --model org/custom-embed"), "expected prefetch hint, got:\n{out}");

        // 4. SKELLYCODE_EMBEDDINGS overrides config.toml embeddings policy.
        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"auto\"\nembeddings_model = \"org/config-embed\"\n",
        )
        .unwrap();
        unsafe { std::env::set_var("SKELLYCODE_EMBEDDINGS", "on"); }
        let out_env_on = search_on(&paths, &mut store, "zero_egress_target", None, None, 10, 1500, false).unwrap();
        assert!(out_env_on.contains("skellycode models prefetch --model org/custom-embed"), "expected SKELLYCODE_EMBEDDINGS=on to activate:\n{out_env_on}");

        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\nembeddings = \"on\"\nembeddings_model = \"org/config-embed\"\n",
        )
        .unwrap();
        unsafe { std::env::set_var("SKELLYCODE_EMBEDDINGS", "off"); }
        let out_env_off = search_on(&paths, &mut store, "zero_egress_target", None, None, 10, 1500, false).unwrap();
        assert!(!out_env_off.contains("skellycode models prefetch"), "expected SKELLYCODE_EMBEDDINGS=off to suppress:\n{out_env_off}");

        unsafe {
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
            std::env::remove_var("SKELLYCODE_MODEL_ID");
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_DATA_DIR");
        }
    }

    #[tokio::test]
    async fn view_serve_enforces_host_origin_capability_token_and_csp_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let allowed = build_allowed_hosts("127.0.0.1", &[]);
        let cap = "cap-token-xyz-987654321".to_string();
        let app = build_view_http_router(Arc::new("<html>ok</html>".into()), allowed, Arc::new(cap.clone())).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let send = |req: String| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(Duration::from_millis(400), s.read_to_end(&mut buf)).await;
            String::from_utf8_lossy(&buf).to_string()
        };

        // Bad Host -> 403
        let r_host = send(format!("GET /?token={cap} HTTP/1.1\r\nHost: evil.attacker.com\r\nConnection: close\r\n\r\n")).await;
        assert!(r_host.starts_with("HTTP/1.1 403"), "got:\n{r_host}");

        // Bad Origin -> 403
        let r_orig = send(format!("GET /?token={cap} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.com\r\nConnection: close\r\n\r\n", addr.port())).await;
        assert!(r_orig.starts_with("HTTP/1.1 403"), "got:\n{r_orig}");

        // Missing token -> 401
        let r_no_tok = send(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", addr.port())).await;
        assert!(r_no_tok.starts_with("HTTP/1.1 401"), "got:\n{r_no_tok}");

        // Valid capability token -> 200 with strict CSP + Referrer-Policy + X-Frame-Options
        let r_ok = send(format!("GET /?token={cap} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", addr.port())).await;
        let low = r_ok.to_ascii_lowercase();
        assert!(r_ok.starts_with("HTTP/1.1 200"), "got:\n{r_ok}");
        assert!(low.contains("content-security-policy:") && low.contains("frame-ancestors 'none'"));
        assert!(low.contains("referrer-policy: no-referrer") && low.contains("x-content-type-options: nosniff"));
        handle.abort();
    }
}

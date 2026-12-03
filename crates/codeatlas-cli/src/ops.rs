use anyhow::{Context, Result, bail};
use axum::{Router, http::{HeaderValue, header}, response::IntoResponse, routing::get};
use codeatlas_core::{
    AtlasStore, DEFAULT_LOCAL_MODEL, EdgeKind, LocalEmbedder, NodeKind, OverviewReport,
    PersistenceMode, ProjectIdentity, ProjectPaths, ScaleTier, TraverseDirection,
    annotations_fingerprint, detect_active_mode, format_overview_compact, format_search_compact,
    format_traverse_compact, is_code_workspace, load_effective_config, load_merged_annotations,
    notes::atomic_write, resolve_project_identity, resolve_project_paths, rrf_fuse_hits,
    should_activate_embeddings, switch_persistence_mode, write_annotation,
};
use codeatlas_graph::{
    TransientGraph, find_bridge, find_bridge_with_graph, format_bridge_compact,
    run_transient_analytics,
};
use codeatlas_parse::{IndexStats, index_repository};
use codeatlas_view::{build_viewer_payload, render_html, render_mermaid};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::SocketAddr, path::{Path, PathBuf}, sync::{Arc, Mutex}};

fn fmt_or_json<T: Serialize>(val: &T, json: bool, compact: impl FnOnce() -> String) -> Result<String> {
    if json { Ok(serde_json::to_string_pretty(val)?) } else { Ok(compact()) }
}

pub fn resolve_root(root: Option<&Path>) -> Result<PathBuf> {
    match root {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().context("failed to determine current working directory"),
    }
}

fn refresh_opened(identity: &ProjectIdentity, paths: &ProjectPaths, store: &mut AtlasStore) -> Result<IndexStats> {
    let stats = index_repository(identity, paths, store)?;
    if stats.updated_files > 0 || stats.removed_files > 0 {
        run_transient_analytics(store).context("failed to refresh transient graph analytics")?;
        if load_effective_config(paths).visual.auto_update {
            let payload = build_viewer_payload(store, identity, detect_active_mode(paths).as_str(), 600)?;
            atomic_write(&paths.worktree_cache_dir.join("view.html"), render_html(&payload)?.as_bytes())?;
        }
    }
    Ok(stats)
}

pub fn open_and_refresh(root: Option<&Path>) -> Result<(ProjectIdentity, ProjectPaths, AtlasStore, IndexStats)> {
    let identity = resolve_project_identity(&resolve_root(root)?)?;
    let paths = resolve_project_paths(&identity)?;
    let mut store = AtlasStore::open(&paths.db_path)?;
    let stats = refresh_opened(&identity, &paths, &mut store)?;
    Ok((identity, paths, store, stats))
}

/// Zero-polling kernel `inotify` dirty detector on Linux (graceful fallback if >2048 dirs or non-Linux).
#[cfg(target_os = "linux")]
struct DirWatcher {
    fd: i32,
}

#[cfg(target_os = "linux")]
impl DirWatcher {
    fn watch_tree(root: &Path, max_dirs: usize) -> Option<Self> {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 { return None; }
        let mask = libc::IN_CLOSE_WRITE | libc::IN_MODIFY | libc::IN_CREATE | libc::IN_DELETE
            | libc::IN_MOVED_FROM | libc::IN_MOVED_TO | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
        let mut stack = vec![root.to_path_buf()];
        let mut count = 0usize;
        while let Some(dir) = stack.pop() {
            if count >= max_dirs { unsafe { libc::close(fd); } return None; }
            let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else { continue };
            if unsafe { libc::inotify_add_watch(fd, cpath.as_ptr(), mask) } < 0 {
                unsafe { libc::close(fd); }
                return None;
            }
            count += 1;
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) { continue; }
                let name = e.file_name();
                if matches!(name.to_string_lossy().as_ref(), ".git" | "target" | "node_modules" | ".venv" | "__pycache__" | ".codeatlas") { continue; }
                stack.push(e.path());
            }
        }
        Some(Self { fd })
    }

    /// Returns `true` if any kernel filesystem event occurred since the last check (drains all events).
    fn poll_dirty(&self) -> bool {
        let mut buf = [0u8; 4096];
        let mut dirty = false;
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 { dirty = true; } else { break; }
        }
        dirty
    }
}

#[cfg(target_os = "linux")]
impl Drop for DirWatcher {
    fn drop(&mut self) { unsafe { libc::close(self.fd); } }
}

#[cfg(not(target_os = "linux"))]
struct DirWatcher;
#[cfg(not(target_os = "linux"))]
impl DirWatcher {
    fn watch_tree(_root: &Path, _max_dirs: usize) -> Option<Self> { None }
    fn poll_dirty(&self) -> bool { true }
}

struct CachedRepo {
    identity: ProjectIdentity,
    paths: ProjectPaths,
    store: AtlasStore,
    watcher: Option<DirWatcher>,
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
        if first_open {
            let identity = resolve_project_identity(&key)?;
            let paths = resolve_project_paths(&identity)?;
            let mut store = AtlasStore::open(&paths.db_path)?;
            refresh_opened(&identity, &paths, &mut store)?;
            let watcher = DirWatcher::watch_tree(&identity.worktree_root, 2048);
            let last_data_ver = store.data_version().unwrap_or(0);
            let last_ann_sig = annotations_fingerprint(&paths);
            map.insert(key.clone(), CachedRepo {
                identity, paths, store, watcher, last_data_ver, last_ann_sig,
                transient_graph: None, cached_overview: None,
            });
        }
        let repo = map.get_mut(&key).unwrap();
        if !first_open {
            let fs_dirty = repo.watcher.as_ref().map_or(true, DirWatcher::poll_dirty);
            let cur_dv = repo.store.data_version().unwrap_or(0);
            let cur_ann = annotations_fingerprint(&repo.paths);
            if fs_dirty || cur_dv != repo.last_data_ver || cur_ann != repo.last_ann_sig {
                refresh_opened(&repo.identity, &repo.paths, &mut repo.store)?;
                if fs_dirty { repo.watcher = DirWatcher::watch_tree(&repo.identity.worktree_root, 2048); }
                repo.transient_graph = None;
                repo.cached_overview = None;
                repo.last_data_ver = repo.store.data_version().unwrap_or(0);
                repo.last_ann_sig = cur_ann;
            }
        }
        Ok(repo)
    }

    pub fn with_repo<T>(
        &self, root: Option<&Path>,
        f: impl FnOnce(&ProjectIdentity, &ProjectPaths, &mut AtlasStore) -> Result<T>,
    ) -> Result<T> {
        let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = Self::lock_and_ensure(&mut map, root)?;
        let res = f(&repo.identity, &repo.paths, &mut repo.store);
        let new_dv = repo.store.data_version().unwrap_or(repo.last_data_ver);
        if new_dv != repo.last_data_ver {
            repo.transient_graph = None;
            repo.cached_overview = None;
            repo.last_data_ver = new_dv;
        }
        res
    }

    pub fn overview_cached(&self, root: Option<&Path>, max_dirs: usize, outlines: bool, token_budget: usize, json: bool) -> Result<String> {
        let mut map = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = Self::lock_and_ensure(&mut map, root)?;
        let key = (max_dirs, outlines);
        if !repo.cached_overview.as_ref().is_some_and(|(k, _)| *k == key) {
            let rep = repo.store.overview(&repo.identity, detect_active_mode(&repo.paths).as_str(), max_dirs, outlines)?;
            repo.cached_overview = Some((key, rep));
        }
        let rep = &repo.cached_overview.as_ref().unwrap().1;
        fmt_or_json(rep, json, || format_overview_compact(rep, token_budget))
    }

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

pub fn overview_on(id: &ProjectIdentity, paths: &ProjectPaths, store: &AtlasStore, max_dirs: usize, outlines: bool, token_budget: usize, json: bool) -> Result<String> {
    let report = store.overview(id, detect_active_mode(paths).as_str(), max_dirs, outlines)?;
    fmt_or_json(&report, json, || format_overview_compact(&report, token_budget))
}

pub fn search_on(paths: &ProjectPaths, store: &mut AtlasStore, query: &str, scope: Option<&str>, kind: Option<&str>, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let bm25 = store.search(query, scope, kind.and_then(NodeKind::parse), limit)?;
    let cfg = load_effective_config(paths);
    let tier = ScaleTier::from_file_count(store.file_count()?);
    let hits = if should_activate_embeddings(tier, &cfg.embeddings) {
        let emb = LocalEmbedder::load_or_download(DEFAULT_LOCAL_MODEL)?;
        store.sync_semantic_card_embeddings(&emb)?;
        match emb.embed_batch(&[query.to_string()]).first() {
            Some(q_vec) => {
                let vec_ranked = store.vector_search(q_vec, &emb.model_id, limit * 2)?;
                rrf_fuse_hits(bm25, &vec_ranked, |id| store.lookup_node_as_hit(id).ok().flatten(), limit)
            }
            None => bm25,
        }
    } else {
        bm25
    };
    fmt_or_json(&hits, json, || format_search_compact(query, &hits, token_budget))
}

pub fn traverse_on(store: &AtlasStore, entity: &str, direction: &str, edge_kinds: Option<&[String]>, max_hops: u32, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let parsed: Option<Vec<EdgeKind>> = edge_kinds.map(|ks| ks.iter().filter_map(|k| EdgeKind::parse(k)).collect());
    let slice = parsed.as_deref().filter(|s| !s.is_empty());
    let Some(report) = store.traverse(entity, TraverseDirection::parse(direction), slice, max_hops, limit)? else {
        return Ok(format!("TRAVERSE: entity not found matching \"{entity}\"\n"));
    };
    fmt_or_json(&report, json, || format_traverse_compact(&report, token_budget))
}

pub fn bridge_on(store: &AtlasStore, from_queries: &[String], to_queries: &[String], max_hops: usize, max_paths: usize, token_budget: usize, json: bool) -> Result<String> {
    let report = find_bridge(store, from_queries, to_queries, max_hops, max_paths)?;
    fmt_or_json(&report, json, || format_bridge_compact(&report, token_budget))
}

pub fn annotate_on(id: &ProjectIdentity, paths: &ProjectPaths, store: &mut AtlasStore, target_id: &str, summary: &str, tags: &[String], invariants: &[String]) -> Result<String> {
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

pub fn view_on(id: &ProjectIdentity, paths: &ProjectPaths, store: &AtlasStore, format: &str, out_path: Option<&Path>, max_files: usize, max_nodes: usize) -> Result<String> {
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
            atomic_write(&dest, html.as_bytes())?;
            Ok(format!(
                "VIEW [html] generated offline viewer ({} KB, {} nodes, {} edges)\nfile: {}\nopen: file://{}",
                html.len() / 1024, payload.nodes.len(), payload.edges.len(), dest.display(), dest.display()
            ))
        }
        other => bail!("unsupported view format '{other}'; expected: html, mermaid, compact"),
    }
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

pub fn run_traverse(root: Option<&Path>, entity: &str, direction: &str, edge_kinds: Option<&[String]>, max_hops: u32, limit: usize, token_budget: usize, json: bool) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    traverse_on(&store, entity, direction, edge_kinds, max_hops, limit, token_budget, json)
}

pub fn run_bridge(root: Option<&Path>, from_queries: &[String], to_queries: &[String], max_hops: usize, max_paths: usize, token_budget: usize, json: bool) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    bridge_on(&store, from_queries, to_queries, max_hops, max_paths, token_budget, json)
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

pub async fn serve_view_http(root: Option<&Path>, port: u16, max_files: usize) -> Result<()> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    let payload = build_viewer_payload(&store, &id, detect_active_mode(&paths).as_str(), max_files)?;
    let html = Arc::new(render_html(&payload)?);
    let h = Arc::clone(&html);
    let app = Router::new()
        .route("/", get(move || {
            let body = (*h).clone();
            async move {
                ([
                    (header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ], body).into_response()
            }
        }))
        .route("/health", get(|| async { "ok" }));

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await.with_context(|| format!("failed to bind viewer server on http://{addr}"))?;
    let actual = listener.local_addr()?;
    eprintln!("CodeAtlas viewer serving {} ({} nodes, {} edges) at http://{actual}/", payload.root_name, payload.nodes.len(), payload.edges.len());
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
    workspace_paths: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
}

/// Silent lifecycle hook handler (`SessionStart` / `PostToolUse`). Best-effort only here.
pub fn run_hook_from_stdin(stdin_payload: &str) -> Result<String> {
    if let Ok(parsed) = serde_json::from_str::<AntigravityHookInput>(stdin_payload)
        && let Some(dir) = parsed.workspace_paths.first().map(PathBuf::from).or_else(|| parsed.cwd.map(PathBuf::from))
        && is_code_workspace(&dir)
    {
        let _ = open_and_refresh(Some(&dir));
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
            std::env::set_var("CODEATLAS_CACHE_DIR", &cache);
            std::env::set_var("CODEATLAS_DATA_DIR", &data);
        }

        let (_, paths, _, _) = open_and_refresh(Some(&repo)).unwrap();
        assert!(!paths.worktree_cache_dir.join("view.html").exists());

        fs::create_dir_all(&paths.solo_data_dir).unwrap();
        fs::write(paths.solo_data_dir.join("config.toml"), "mode = \"solo\"\n[visual]\nauto_update = true\n").unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello_v2() {}\n").unwrap();
        let (_, paths2, _, _) = open_and_refresh(Some(&repo)).unwrap();
        assert!(paths2.worktree_cache_dir.join("view.html").exists());

        unsafe {
            std::env::remove_var("CODEATLAS_CACHE_DIR");
            std::env::remove_var("CODEATLAS_DATA_DIR");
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
            std::env::set_var("CODEATLAS_CACHE_DIR", &cache);
            std::env::set_var("CODEATLAS_DATA_DIR", &data);
        }

        let sess = RepoSessionCache::default();
        let r1 = sess.with_repo(Some(&repo), |_, p, s| search_on(p, s, "alpha_orig", None, None, 5, 1000, false)).unwrap();
        assert!(r1.contains("alpha_orig"));

        // Edit file in-place -> must be immediately visible on next cached call
        fs::write(repo.join("src/lib.rs"), "pub fn beta_updated() {}\n").unwrap();
        let r2 = sess.with_repo(Some(&repo), |_, p, s| search_on(p, s, "beta_updated", None, None, 5, 1000, false)).unwrap();
        assert!(r2.contains("beta_updated"));

        // Create file in new subdir -> must be immediately visible
        fs::create_dir_all(repo.join("src/sub")).unwrap();
        fs::write(repo.join("src/sub/extra.rs"), "pub fn gamma_new() {}\n").unwrap();
        let r3 = sess.with_repo(Some(&repo), |_, p, s| search_on(p, s, "gamma_new", None, None, 5, 1000, false)).unwrap();
        assert!(r3.contains("gamma_new"));

        // Delete file -> must disappear immediately
        fs::remove_file(repo.join("src/sub/extra.rs")).unwrap();
        let r4 = sess.with_repo(Some(&repo), |_, p, s| search_on(p, s, "gamma_new", None, None, 5, 1000, false)).unwrap();
        assert!(r4.contains("(0 hits)"));

        unsafe {
            std::env::remove_var("CODEATLAS_CACHE_DIR");
            std::env::remove_var("CODEATLAS_DATA_DIR");
        }
    }
}

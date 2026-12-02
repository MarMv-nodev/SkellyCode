use anyhow::{Context, Result, bail};
use axum::{Router, http::{HeaderValue, header}, response::IntoResponse, routing::get};
use codeatlas_core::{
    AtlasStore, DEFAULT_LOCAL_MODEL, EdgeKind, LocalEmbedder, NodeKind, PersistenceMode,
    ProjectIdentity, ProjectPaths, ScaleTier, TraverseDirection, detect_active_mode,
    format_overview_compact, format_search_compact, format_traverse_compact, is_code_workspace,
    load_effective_config, load_merged_annotations, notes::atomic_write, resolve_project_identity,
    resolve_project_paths, rrf_fuse_hits, should_activate_embeddings, switch_persistence_mode,
    write_annotation,
};
use codeatlas_graph::{find_bridge, format_bridge_compact, run_transient_analytics};
use codeatlas_parse::{IndexStats, index_repository};
use codeatlas_view::{build_viewer_payload, render_html, render_mermaid};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::{Path, PathBuf}, sync::Arc};

fn fmt_or_json<T: Serialize>(val: &T, json: bool, compact: impl FnOnce() -> String) -> Result<String> {
    if json { Ok(serde_json::to_string_pretty(val)?) } else { Ok(compact()) }
}

pub fn resolve_root(root: Option<&Path>) -> Result<PathBuf> {
    match root {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().context("failed to determine current working directory"),
    }
}

pub fn open_and_refresh(root: Option<&Path>) -> Result<(ProjectIdentity, ProjectPaths, AtlasStore, IndexStats)> {
    let identity = resolve_project_identity(&resolve_root(root)?)?;
    let paths = resolve_project_paths(&identity)?;
    let mut store = AtlasStore::open(&paths.db_path)?;
    let stats = index_repository(&identity, &paths, &mut store)?;
    if stats.updated_files > 0 || stats.removed_files > 0 {
        run_transient_analytics(&mut store).context("failed to refresh transient graph analytics")?;
        if load_effective_config(&paths).visual.auto_update {
            let payload = build_viewer_payload(&store, &identity, detect_active_mode(&paths).as_str(), 600)?;
            atomic_write(&paths.worktree_cache_dir.join("view.html"), render_html(&payload)?.as_bytes())?;
        }
    }
    Ok((identity, paths, store, stats))
}

pub fn run_index(root: Option<&Path>) -> Result<String> {
    let (id, paths, _, s) = open_and_refresh(root)?;
    let mut msg = format!(
        "INDEXED {} ({}) | mode={} | {} files ({} updated, {} removed, {} cached) in {}ms\ndb: {}",
        id.project_id, id.identity_source, detect_active_mode(&paths).as_str(),
        s.total_files, s.updated_files, s.removed_files, s.skipped_unchanged, s.elapsed_ms,
        paths.db_path.display()
    );
    if let Some(ref w) = paths.fs_relocated_warning {
        msg.push_str(&format!("\nWARN: {w}"));
    }
    Ok(msg)
}

pub fn run_overview(root: Option<&Path>, max_dirs: usize, outlines: bool, token_budget: usize, json: bool) -> Result<String> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    let report = store.overview(&id, detect_active_mode(&paths).as_str(), max_dirs, outlines)?;
    fmt_or_json(&report, json, || format_overview_compact(&report, token_budget))
}

pub fn run_search(
    root: Option<&Path>, query: &str, scope: Option<&str>, kind: Option<&str>,
    limit: usize, token_budget: usize, json: bool,
) -> Result<String> {
    let (_, paths, mut store, _) = open_and_refresh(root)?;
    let bm25 = store.search(query, scope, kind.and_then(NodeKind::parse), limit)?;
    let cfg = load_effective_config(&paths);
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

pub fn run_traverse(
    root: Option<&Path>, entity: &str, direction: &str, edge_kinds: Option<&[String]>,
    max_hops: u32, limit: usize, token_budget: usize, json: bool,
) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    let parsed: Option<Vec<EdgeKind>> = edge_kinds.map(|ks| ks.iter().filter_map(|k| EdgeKind::parse(k)).collect());
    let slice = parsed.as_deref().filter(|s| !s.is_empty());
    let Some(report) = store.traverse(entity, TraverseDirection::parse(direction), slice, max_hops, limit)? else {
        return Ok(format!("TRAVERSE: entity not found matching \"{entity}\"\n"));
    };
    fmt_or_json(&report, json, || format_traverse_compact(&report, token_budget))
}

pub fn run_bridge(
    root: Option<&Path>, from_queries: &[String], to_queries: &[String],
    max_hops: usize, max_paths: usize, token_budget: usize, json: bool,
) -> Result<String> {
    let (_, _, store, _) = open_and_refresh(root)?;
    let report = find_bridge(&store, from_queries, to_queries, max_hops, max_paths)?;
    fmt_or_json(&report, json, || format_bridge_compact(&report, token_budget))
}

pub fn run_annotate(
    root: Option<&Path>, target_id: &str, summary: &str, tags: &[String], invariants: &[String],
) -> Result<String> {
    let (id, paths, mut store, _) = open_and_refresh(root)?;
    let resolved = store.resolve_entity_id(target_id)?.map(|(x, _, _)| x).unwrap_or_else(|| target_id.to_string());
    let hash = store.current_content_hash(&resolved)?;
    let (ann, saved) = write_annotation(&id, &paths, &resolved, summary, tags, invariants, &hash)?;
    store.sync_annotations(&load_merged_annotations(&paths))?;
    Ok(format!(
        "ANNOTATED {} [layer={}, lamport={}, hash={}]\nfile: {}\nsummary: {}",
        ann.target_id, ann.source_layer, ann.lamport, ann.content_hash, saved.display(), ann.summary
    ))
}

pub fn run_mode(root: Option<&Path>, target_mode: PersistenceMode) -> Result<String> {
    let id = resolve_project_identity(&resolve_root(root)?)?;
    switch_persistence_mode(&id, &resolve_project_paths(&id)?, target_mode)
}

pub fn run_view(
    root: Option<&Path>, format: &str, out_path: Option<&Path>, max_files: usize, max_nodes: usize,
) -> Result<String> {
    let (id, paths, store, _) = open_and_refresh(root)?;
    let mode = detect_active_mode(&paths).as_str();
    match format.to_ascii_lowercase().as_str() {
        "compact" | "text" | "ascii" => {
            let text = format_overview_compact(&store.overview(&id, mode, max_nodes, false)?, 1500);
            if let Some(p) = out_path {
                atomic_write(p, text.as_bytes())?;
                return Ok(format!("VIEW [compact] written to {}", p.display()));
            }
            Ok(text)
        }
        "mermaid" => {
            let diagram = render_mermaid(&build_viewer_payload(&store, &id, mode, max_files)?, max_nodes);
            if let Some(p) = out_path {
                atomic_write(p, diagram.as_bytes())?;
                return Ok(format!("VIEW [mermaid] written to {} ({} bytes)", p.display(), diagram.len()));
            }
            Ok(diagram)
        }
        "html" => {
            let payload = build_viewer_payload(&store, &id, mode, max_files)?;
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
}

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    http::{HeaderValue, header},
    response::IntoResponse,
    routing::get,
};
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
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn resolve_root(root: Option<&Path>) -> Result<PathBuf> {
    match root {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().context("failed to determine current working directory"),
    }
}

pub fn open_and_refresh(
    root: Option<&Path>,
) -> Result<(ProjectIdentity, ProjectPaths, AtlasStore, IndexStats)> {
    let target = resolve_root(root)?;
    let identity = resolve_project_identity(&target)?;
    let paths = resolve_project_paths(&identity)?;
    let mut store = AtlasStore::open(&paths.db_path)?;
    let stats = index_repository(&identity, &paths, &mut store)?;
    if stats.updated_files > 0 || stats.removed_files > 0 {
        run_transient_analytics(&mut store)
            .context("failed to refresh transient graph analytics")?;
        let cfg = load_effective_config(&paths);
        if cfg.visual.auto_update {
            let mode = detect_active_mode(&paths);
            let payload = build_viewer_payload(&store, &identity, mode.as_str(), 600)?;
            let html = render_html(&payload)?;
            let default_html_path = paths.worktree_cache_dir.join("view.html");
            atomic_write(&default_html_path, html.as_bytes())?;
        }
    }
    Ok((identity, paths, store, stats))
}

pub fn run_index(root: Option<&Path>) -> Result<String> {
    let (identity, paths, _store, stats) = open_and_refresh(root)?;
    let mode = detect_active_mode(&paths);
    let mut msg = format!(
        "INDEXED {} ({}) | mode={} | {} files ({} updated, {} removed, {} cached) in {}ms\ndb: {}",
        identity.project_id,
        identity.identity_source,
        mode.as_str(),
        stats.total_files,
        stats.updated_files,
        stats.removed_files,
        stats.skipped_unchanged,
        stats.elapsed_ms,
        paths.db_path.display()
    );
    if let Some(ref warn) = paths.fs_relocated_warning {
        msg.push_str(&format!("\nWARN: {warn}"));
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
    let (identity, paths, store, _stats) = open_and_refresh(root)?;
    let mode = detect_active_mode(&paths);
    let report = store.overview(&identity, mode.as_str(), max_dirs, outlines)?;
    if json {
        Ok(serde_json::to_string_pretty(&report)?)
    } else {
        Ok(format_overview_compact(&report, token_budget))
    }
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
    let (_identity, paths, mut store, _stats) = open_and_refresh(root)?;
    let parsed_kind = kind.and_then(NodeKind::parse);
    let bm25_hits = store.search(query, scope, parsed_kind, limit)?;

    // Lazy Tier 2 hybrid RRF: 0 MB downloaded on Tier 0/1 unless `embeddings = "on"`.
    let cfg = load_effective_config(&paths);
    let tier = ScaleTier::from_file_count(store.file_count()?);
    let hits = if should_activate_embeddings(tier, &cfg.embeddings) {
        let embedder = LocalEmbedder::load_or_download(DEFAULT_LOCAL_MODEL)?;
        store.sync_semantic_card_embeddings(&embedder)?;
        let q_vecs = embedder.embed_batch(&[query.to_string()]);
        if let Some(q_vec) = q_vecs.first() {
            let vec_ranked = store.vector_search(q_vec, &embedder.model_id, limit * 2)?;
            rrf_fuse_hits(
                bm25_hits,
                &vec_ranked,
                |id| store.lookup_node_as_hit(id).ok().flatten(),
                limit,
            )
        } else {
            bm25_hits
        }
    } else {
        bm25_hits
    };

    if json {
        Ok(serde_json::to_string_pretty(&hits)?)
    } else {
        Ok(format_search_compact(query, &hits, token_budget))
    }
}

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
    let (_identity, _paths, store, _stats) = open_and_refresh(root)?;
    let dir = TraverseDirection::parse(direction);
    let parsed_edges: Option<Vec<EdgeKind>> = edge_kinds.map(|ks| {
        ks.iter()
            .filter_map(|k| EdgeKind::parse(k))
            .collect::<Vec<_>>()
    });
    let edge_slice = parsed_edges
        .as_deref()
        .filter(|s| !s.is_empty());

    let Some(report) = store.traverse(entity, dir, edge_slice, max_hops, limit)? else {
        return Ok(format!("TRAVERSE: entity not found matching \"{entity}\"\n"));
    };
    if json {
        Ok(serde_json::to_string_pretty(&report)?)
    } else {
        Ok(format_traverse_compact(&report, token_budget))
    }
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
    let (_identity, _paths, store, _stats) = open_and_refresh(root)?;
    let report = find_bridge(&store, from_queries, to_queries, max_hops, max_paths)?;
    if json {
        Ok(serde_json::to_string_pretty(&report)?)
    } else {
        Ok(format_bridge_compact(&report, token_budget))
    }
}

pub fn run_annotate(
    root: Option<&Path>,
    target_id: &str,
    summary: &str,
    tags: &[String],
    invariants: &[String],
) -> Result<String> {
    let (identity, paths, mut store, _stats) = open_and_refresh(root)?;
    let resolved_id = store
        .resolve_entity_id(target_id)?
        .map(|(id, _, _)| id)
        .unwrap_or_else(|| target_id.to_string());
    let content_hash = store.current_content_hash(&resolved_id)?;
    let (ann, saved_path) = write_annotation(
        &identity,
        &paths,
        &resolved_id,
        summary,
        tags,
        invariants,
        &content_hash,
    )?;
    let merged = load_merged_annotations(&paths);
    store.sync_annotations(&merged)?;
    Ok(format!(
        "ANNOTATED {} [layer={}, lamport={}, hash={}]\nfile: {}\nsummary: {}",
        ann.target_id,
        ann.source_layer,
        ann.lamport,
        ann.content_hash,
        saved_path.display(),
        ann.summary
    ))
}

pub fn run_mode(root: Option<&Path>, target_mode: PersistenceMode) -> Result<String> {
    let target = resolve_root(root)?;
    let identity = resolve_project_identity(&target)?;
    let paths = resolve_project_paths(&identity)?;
    switch_persistence_mode(&identity, &paths, target_mode)
}

/// Generates an on-demand visual output (`html`, `mermaid`, or `compact`).
/// By default HTML writes to `<worktree_cache_dir>/view.html` (zero repo clutter)
/// unless `--out <path>` is explicitly passed.
pub fn run_view(
    root: Option<&Path>,
    format: &str,
    out_path: Option<&Path>,
    max_files: usize,
    max_nodes: usize,
) -> Result<String> {
    let (identity, paths, store, _stats) = open_and_refresh(root)?;
    let mode = detect_active_mode(&paths);

    match format.to_ascii_lowercase().as_str() {
        "compact" | "text" | "ascii" => {
            let report = store.overview(&identity, mode.as_str(), max_nodes, false)?;
            let text = format_overview_compact(&report, 1500);
            if let Some(p) = out_path {
                atomic_write(p, text.as_bytes())?;
                return Ok(format!("VIEW [compact] written to {}", p.display()));
            }
            Ok(text)
        }
        "mermaid" => {
            let payload = build_viewer_payload(&store, &identity, mode.as_str(), max_files)?;
            let diagram = render_mermaid(&payload, max_nodes);
            if let Some(p) = out_path {
                atomic_write(p, diagram.as_bytes())?;
                return Ok(format!(
                    "VIEW [mermaid] written to {} ({} bytes)",
                    p.display(),
                    diagram.len()
                ));
            }
            Ok(diagram)
        }
        "html" => {
            let payload = build_viewer_payload(&store, &identity, mode.as_str(), max_files)?;
            let html = render_html(&payload)?;
            let dest = out_path
                .map(PathBuf::from)
                .unwrap_or_else(|| paths.worktree_cache_dir.join("view.html"));
            atomic_write(&dest, html.as_bytes())?;
            Ok(format!(
                "VIEW [html] generated offline viewer ({} KB, {} nodes, {} edges)\nfile: {}\nopen: file://{}",
                html.len() / 1024,
                payload.nodes.len(),
                payload.edges.len(),
                dest.display(),
                dest.display()
            ))
        }
        other => bail!("unsupported view format '{other}'; expected: html, mermaid, compact"),
    }
}

/// Serves the self-contained mobile-touch viewer strictly on `127.0.0.1:<port>`
/// (safe for local browser, IDE/Codespaces port-forwarding, or `tailscale serve --bg <port>`).
pub async fn serve_view_http(root: Option<&Path>, port: u16, max_files: usize) -> Result<()> {
    let (identity, paths, store, _stats) = open_and_refresh(root)?;
    let mode = detect_active_mode(&paths);
    let payload = build_viewer_payload(&store, &identity, mode.as_str(), max_files)?;
    let html = Arc::new(render_html(&payload)?);

    let html_clone = Arc::clone(&html);
    let app = Router::new()
        .route(
            "/",
            get(move || {
                let body = (*html_clone).clone();
                async move {
                    (
                        [
                            (
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("text/html; charset=utf-8"),
                            ),
                            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                        ],
                        body,
                    )
                        .into_response()
                }
            }),
        )
        .route("/health", get(|| async { "ok" }));

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind viewer server on http://{addr}"))?;
    let actual_addr = listener.local_addr()?;

    eprintln!(
        "CodeAtlas viewer serving {} ({} nodes, {} edges) at http://{actual_addr}/",
        payload.root_name,
        payload.nodes.len(),
        payload.edges.len()
    );
    eprintln!(
        "For phone access over Tailscale: tailscale serve --bg {}",
        actual_addr.port()
    );
    eprintln!("Press Ctrl+C to stop.");

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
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

/// Silent lifecycle hook handler for Antigravity (`SessionStart` / `PostToolUse`).
/// Does nothing in general non-code conversations and returns `{}` cleanly.
pub fn run_hook_from_stdin(stdin_payload: &str) -> Result<String> {
    let parsed: AntigravityHookInput = match serde_json::from_str(stdin_payload) {
        Ok(v) => v,
        Err(_) => return Ok("{}".to_string()),
    };

    let candidate = parsed
        .workspace_paths
        .first()
        .map(PathBuf::from)
        .or_else(|| parsed.cwd.map(PathBuf::from));

    let Some(dir) = candidate else {
        return Ok("{}".to_string());
    };

    if !is_code_workspace(&dir) {
        return Ok("{}".to_string());
    }

    // Best-effort silent incremental refresh; never fail the agent loop.
    let _ = open_and_refresh(Some(&dir));
    Ok("{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn visual_auto_update_is_off_by_default_and_works_when_enabled() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("proj");
        let cache = tmp.path().join("cache");
        let data = tmp.path().join("data");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();

        unsafe {
            std::env::set_var("CODEATLAS_CACHE_DIR", &cache);
            std::env::set_var("CODEATLAS_DATA_DIR", &data);
        }

        // Default: auto_update = false -> NO view.html generated
        let (_id, paths, _store, _stats) = open_and_refresh(Some(&repo)).unwrap();
        assert!(!paths.worktree_cache_dir.join("view.html").exists());

        // Opt in: visual.auto_update = true -> editing file regenerates view.html automatically
        fs::create_dir_all(&paths.solo_data_dir).unwrap();
        fs::write(
            paths.solo_data_dir.join("config.toml"),
            "mode = \"solo\"\n[visual]\nauto_update = true\n",
        )
        .unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn hello_v2() {}\n").unwrap();
        let (_id2, paths2, _store2, _stats2) = open_and_refresh(Some(&repo)).unwrap();
        assert!(paths2.worktree_cache_dir.join("view.html").exists());

        unsafe {
            std::env::remove_var("CODEATLAS_CACHE_DIR");
            std::env::remove_var("CODEATLAS_DATA_DIR");
        }
    }
}

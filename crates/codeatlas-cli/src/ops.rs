use anyhow::{Context, Result};
use codeatlas_core::{
    AtlasStore, EdgeKind, NodeKind, PersistenceMode, ProjectIdentity, ProjectPaths,
    TraverseDirection, detect_active_mode, format_overview_compact, format_search_compact,
    format_traverse_compact, is_code_workspace, load_merged_annotations, resolve_project_identity,
    resolve_project_paths, switch_persistence_mode, write_annotation,
};
use codeatlas_graph::{find_bridge, format_bridge_compact, run_transient_analytics};
use codeatlas_parse::{IndexStats, index_repository};
use serde::Deserialize;
use std::path::{Path, PathBuf};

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
    let (_identity, _paths, store, _stats) = open_and_refresh(root)?;
    let parsed_kind = kind.and_then(NodeKind::parse);
    let hits = store.search(query, scope, parsed_kind, limit)?;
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

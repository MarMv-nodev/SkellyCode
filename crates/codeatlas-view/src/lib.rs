//! On-demand compact, vertical Mermaid, and self-contained offline HTML viewers.

use anyhow::{Context, Result};
use codeatlas_core::{AtlasStore, ProjectIdentity, ScaleTier};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

pub const MAX_MERMAID_NODES: usize = 25;
pub const MAX_MERMAID_EDGES: usize = 60;
pub const MAX_MERMAID_BYTES: usize = 10_000;

static VIEWER_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/viewer.bundle.js.gz"));
static VIEWER_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/viewer.bundle.css.gz"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewerNode {
    pub id: String,
    pub parent: Option<String>,
    pub label: String,
    pub kind: String,
    pub path: String,
    pub subsystem: String,
    pub rank_score: f64,
    pub symbols: Vec<String>,
    pub annotation: Option<String>,
    pub tags: Vec<String>,
    pub invariants: Vec<String>,
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewerEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: String,
    pub confidence: String,
    pub weight: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewerPayload {
    pub project_id: String,
    pub root_name: String,
    pub scale_tier: String,
    pub persistence_mode: String,
    pub file_count: usize,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub nodes: Vec<ViewerNode>,
    pub edges: Vec<ViewerEdge>,
}

fn gunzip_to_string(bytes: &[u8]) -> Result<String> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = String::new();
    decoder
        .read_to_string(&mut out)
        .context("failed to decompress embedded viewer asset")?;
    Ok(out)
}

/// Builds a bounded hierarchical payload (`Subsystem -> File` + shared `DataChannels`,
/// with symbols attached as side-panel metadata) so Cytoscape stays responsive on any repo scale.
pub fn build_viewer_payload(
    store: &AtlasStore,
    identity: &ProjectIdentity,
    persistence_mode: &str,
    max_files: usize,
) -> Result<ViewerPayload> {
    let (raw_nodes, raw_edges) = store.export_graph_snapshot()?;
    let annotations = store.load_indexed_annotations()?;
    let file_count = store.file_count()?;
    let scale_tier = ScaleTier::from_file_count(file_count);

    // Map symbol IDs -> enclosing file ID, and attach symbol outlines to files
    let mut symbol_to_file: HashMap<String, String> = HashMap::new();
    let mut file_symbols: HashMap<String, Vec<String>> = HashMap::new();
    let mut file_nodes = Vec::new();
    let mut channel_nodes = Vec::new();

    for n in &raw_nodes {
        match n.kind.as_str() {
            "file" => file_nodes.push(n),
            "data_channel" if n.id.starts_with("chan:event:") || n.id.starts_with("chan:shader:") || n.id.starts_with("chan:env:") => {
                channel_nodes.push(n);
            }
            "type" | "callable" => {
                let fid = format!("file:{}", n.path);
                symbol_to_file.insert(n.id.clone(), fid.clone());
                let entry = file_symbols.entry(fid).or_default();
                if entry.len() < 24 {
                    let display = if !n.signature.is_empty() && n.signature.len() <= 72 {
                        n.signature.clone()
                    } else {
                        format!("{}: {}", n.kind, n.name)
                    };
                    entry.push(display);
                }
            }
            _ => {}
        }
    }

    // Prioritize highest-rank files when capping massive repos
    file_nodes.sort_by(|a, b| {
        b.rank_score
            .partial_cmp(&a.rank_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    file_nodes.truncate(max_files.max(1));

    let mut nodes_out: Vec<ViewerNode> = Vec::new();
    let mut subsystem_rank: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    let mut included_ids: HashSet<String> = HashSet::new();

    for f in &file_nodes {
        let sub = if f.subsystem.is_empty() {
            "root".to_string()
        } else {
            f.subsystem.clone()
        };
        let entry = subsystem_rank.entry(sub.clone()).or_insert((0.0, 0));
        entry.0 = entry.0.max(f.rank_score);
        entry.1 += 1;
    }

    // Emit Subsystem compound parent nodes
    for (sub, (rank, count)) in &subsystem_rank {
        let sub_id = format!("sub:{sub}");
        let ann = annotations
            .get(&sub_id)
            .or_else(|| annotations.get(&format!("dir:{sub}")))
            .or_else(|| annotations.get(&format!("dir:{sub}/src")))
            .or_else(|| annotations.get(sub));

        included_ids.insert(sub_id.clone());
        nodes_out.push(ViewerNode {
            id: sub_id,
            parent: None,
            label: sub.clone(),
            kind: "subsystem".to_string(),
            path: format!("{sub} ({count} files)"),
            subsystem: sub.clone(),
            rank_score: *rank,
            symbols: Vec::new(),
            annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(),
            invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.map(|a| a.stale).unwrap_or(false),
        });
    }

    // Emit File child nodes attached to their Subsystem parent
    for f in &file_nodes {
        let sub = if f.subsystem.is_empty() {
            "root".to_string()
        } else {
            f.subsystem.clone()
        };
        let parent_id = format!("sub:{sub}");
        let ann = annotations.get(&f.id).or_else(|| annotations.get(&f.path));

        included_ids.insert(f.id.clone());
        nodes_out.push(ViewerNode {
            id: f.id.clone(),
            parent: Some(parent_id),
            label: f.name.clone(),
            kind: "file".to_string(),
            path: f.path.clone(),
            subsystem: sub,
            rank_score: f.rank_score,
            symbols: file_symbols.remove(&f.id).unwrap_or_default(),
            annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(),
            invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.map(|a| a.stale).unwrap_or(false),
        });
    }

    // Emit shared architectural DataChannels (events/shaders/env) capped cleanly
    channel_nodes.truncate(60);
    for ch in channel_nodes {
        let ann = annotations.get(&ch.id);
        included_ids.insert(ch.id.clone());
        nodes_out.push(ViewerNode {
            id: ch.id.clone(),
            parent: None,
            label: ch.name.clone(),
            kind: "data_channel".to_string(),
            path: ch.path.clone(),
            subsystem: ch.subsystem.clone(),
            rank_score: ch.rank_score,
            symbols: Vec::new(),
            annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(),
            invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.map(|a| a.stale).unwrap_or(false),
        });
    }

    // Lift symbol-level edges up to file/channel endpoints and aggregate duplicates
    let mut agg_edges: BTreeMap<(String, String, String), (String, usize)> = BTreeMap::new();
    for e in &raw_edges {
        if e.kind == "contains" {
            continue;
        }
        let src = if included_ids.contains(&e.src_id) {
            e.src_id.clone()
        } else if let Some(f) = symbol_to_file.get(&e.src_id) {
            if included_ids.contains(f) {
                f.clone()
            } else {
                continue;
            }
        } else {
            continue;
        };

        let dst = if included_ids.contains(&e.dst_id) {
            e.dst_id.clone()
        } else if let Some(f) = symbol_to_file.get(&e.dst_id) {
            if included_ids.contains(f) {
                f.clone()
            } else {
                continue;
            }
        } else {
            continue;
        };

        if src == dst {
            continue;
        }
        let key = (src, dst, e.kind.clone());
        let entry = agg_edges.entry(key).or_insert((e.confidence.clone(), 0));
        entry.1 += 1;
    }

    let edges_out: Vec<ViewerEdge> = agg_edges
        .into_iter()
        .enumerate()
        .map(|(idx, ((source, target, kind), (confidence, weight)))| ViewerEdge {
            id: format!("ve_{idx}"),
            source,
            target,
            kind,
            confidence,
            weight,
        })
        .collect();

    let root_name = identity
        .worktree_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&identity.project_id)
        .to_string();

    Ok(ViewerPayload {
        project_id: identity.project_id.clone(),
        root_name,
        scale_tier: scale_tier.as_str().to_string(),
        persistence_mode: persistence_mode.to_string(),
        file_count,
        total_nodes: raw_nodes.len(),
        total_edges: raw_edges.len(),
        nodes: nodes_out,
        edges: edges_out,
    })
}

fn sanitize_mermaid_label(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '"' | '\'' | '`' | '<' | '>' | '[' | ']' | '{' | '}' | '(' | ')' | '|' | ';' => ' ',
            '\n' | '\r' => ' ',
            other => other,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(44)
        .collect()
}

/// Renders an executive vertical Mermaid `flowchart TD` diagram strictly capped to
/// `<= MAX_MERMAID_NODES`, `<= MAX_MERMAID_EDGES`, and `<= MAX_MERMAID_BYTES`,
/// safe for both GitHub README rendering and portrait mobile screens.
pub fn render_mermaid(payload: &ViewerPayload, max_nodes: usize) -> String {
    let node_cap = max_nodes.clamp(1, MAX_MERMAID_NODES);

    // Select top-ranked subsystems first, plus cross-subsystem DataChannels (connecting >= 2 subsystems)
    let mut node_to_sub_pre: HashMap<&str, &str> = HashMap::new();
    for n in &payload.nodes {
        if let Some(ref p) = n.parent {
            node_to_sub_pre.insert(n.id.as_str(), p.as_str());
        } else {
            node_to_sub_pre.insert(n.id.as_str(), n.id.as_str());
        }
    }
    let mut channel_subsystems: HashMap<&str, HashSet<&str>> = HashMap::new();
    for e in &payload.edges {
        if e.source.starts_with("chan:") {
            if let Some(&sub) = node_to_sub_pre.get(e.target.as_str()) {
                if sub.starts_with("sub:") {
                    channel_subsystems.entry(e.source.as_str()).or_default().insert(sub);
                }
            }
        }
        if e.target.starts_with("chan:") {
            if let Some(&sub) = node_to_sub_pre.get(e.source.as_str()) {
                if sub.starts_with("sub:") {
                    channel_subsystems.entry(e.target.as_str()).or_default().insert(sub);
                }
            }
        }
    }

    let mut top_nodes: Vec<&ViewerNode> = payload
        .nodes
        .iter()
        .filter(|n| {
            n.kind == "subsystem"
                || (n.kind == "data_channel"
                    && channel_subsystems
                        .get(n.id.as_str())
                        .map(|s| s.len() >= 2)
                        .unwrap_or(false))
        })
        .collect();
    top_nodes.sort_by(|a, b| {
        let a_is_sub = a.kind == "subsystem";
        let b_is_sub = b.kind == "subsystem";
        b_is_sub
            .cmp(&a_is_sub)
            .then_with(|| {
                b.rank_score
                    .partial_cmp(&a.rank_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    let omitted_nodes = top_nodes.len().saturating_sub(node_cap);
    top_nodes.truncate(node_cap);

    // Map every file/node ID to its owning subsystem/channel Mermaid ID
    let mut node_to_sub: HashMap<&str, &str> = HashMap::new();
    for n in &payload.nodes {
        if let Some(ref p) = n.parent {
            node_to_sub.insert(n.id.as_str(), p.as_str());
        } else {
            node_to_sub.insert(n.id.as_str(), n.id.as_str());
        }
    }

    let mut id_to_alias: HashMap<&str, String> = HashMap::new();
    let mut out = String::from("flowchart TD\n");

    for (idx, n) in top_nodes.iter().enumerate() {
        let alias = format!("N{idx}");
        id_to_alias.insert(n.id.as_str(), alias.clone());
        let label = sanitize_mermaid_label(&n.label);
        let line = if n.kind == "data_channel" {
            format!("  {alias}{{\"{label}\"}}\n")
        } else {
            format!("  {alias}[\"{label}\"]\n")
        };
        if out.len() + line.len() < MAX_MERMAID_BYTES - 256 {
            out.push_str(&line);
        }
    }

    // Aggregate inter-subsystem edges
    let mut agg: BTreeMap<(String, String), usize> = BTreeMap::new();
    for e in &payload.edges {
        let Some(&src_sub) = node_to_sub.get(e.source.as_str()) else {
            continue;
        };
        let Some(&dst_sub) = node_to_sub.get(e.target.as_str()) else {
            continue;
        };
        if src_sub == dst_sub {
            continue;
        }
        let (Some(sa), Some(da)) = (id_to_alias.get(src_sub), id_to_alias.get(dst_sub)) else {
            continue;
        };
        *agg.entry((sa.clone(), da.clone())).or_insert(0) += e.weight.max(1);
    }

    let mut ranked_edges: Vec<((String, String), usize)> = agg.into_iter().collect();
    ranked_edges.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut emitted_edges = 0usize;
    for ((src, dst), weight) in ranked_edges {
        if emitted_edges >= MAX_MERMAID_EDGES {
            break;
        }
        let line = if weight > 1 {
            format!("  {src} -->|\"{weight} refs\"| {dst}\n")
        } else {
            format!("  {src} --> {dst}\n")
        };
        if out.len() + line.len() > MAX_MERMAID_BYTES - 128 {
            break;
        }
        out.push_str(&line);
        emitted_edges += 1;
    }

    if omitted_nodes > 0 {
        let comment = format!("  %% +{omitted_nodes} lower-rank subsystems omitted to stay readable\n");
        if out.len() + comment.len() <= MAX_MERMAID_BYTES {
            out.push_str(&comment);
        }
    }

    out
}

/// Escapes serialized JSON so embedding inside `<script type="application/json">`
/// cannot be broken or exploited via `</script>`, HTML tags, or JS line separators.
fn escape_json_for_script_tag(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 32);
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn escape_html_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Renders a standalone, 100% offline, mobile-touch HTML viewer embedding the gzip-decompressed
/// Cytoscape+Dagre bundle and XSS-safe JSON payload.
pub fn render_html(payload: &ViewerPayload) -> Result<String> {
    let js = gunzip_to_string(VIEWER_JS_GZ)?;
    let css = gunzip_to_string(VIEWER_CSS_GZ)?;
    let raw_json = serde_json::to_string(payload)?;
    let safe_json = escape_json_for_script_tag(&raw_json);
    let title = escape_html_text(&payload.root_name);

    Ok(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<link rel="icon" href="data:,">
<title>CodeAtlas — {title}</title>
<style>{css}</style>
</head>
<body>
<div class="topbar">
  <div class="brand">
    <span id="proj-title">{title}</span>
    <span class="pill" id="proj-meta"></span>
  </div>
  <div class="search-wrap">
    <input id="search-input" type="search" placeholder="Search files, symbols, notes (Ctrl+K)..." autocomplete="off">
    <div id="search-results"></div>
  </div>
  <div class="controls">
    <button class="btn" id="btn-collapse" title="Collapse to subsystems">Subsystems</button>
    <button class="btn" id="btn-expand" title="Expand files">Files</button>
    <button class="btn" id="btn-fit" title="Fit to screen">Fit</button>
    <button class="btn active" data-filter="all">All</button>
    <button class="btn" data-filter="imports">Imports</button>
    <button class="btn" data-filter="calls">Calls</button>
    <button class="btn" data-filter="channels">Channels</button>
  </div>
</div>
<div id="cy"></div>
<aside id="inspector" aria-label="Node Inspector"></aside>
<div class="hint-bar">Tap node to inspect · Double-tap subsystem to expand/collapse · Pinch/scroll to zoom</div>
<script id="codeatlas-data" type="application/json">{safe_json}</script>
<script>{js}</script>
</body>
</html>
"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeatlas_core::{
        Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord, SemanticAnnotation,
        resolve_project_identity,
    };

    fn make_test_store(
        subsystems: usize,
        files_per_sub: usize,
    ) -> (tempfile::TempDir, AtlasStore, ProjectIdentity) {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&db).unwrap();

        let mut files = Vec::new();
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        for s in 0..subsystems {
            let sub = if s == 0 {
                "sub(0)[special]\"quote\"".to_string()
            } else {
                format!("sub_{s:02}")
            };
            for f in 0..files_per_sub {
                let path = format!("{sub}/file_{f}.rs");
                let fid = format!("file:{path}");
                let sym_id = format!("sym:{path}#fn_{f}");
                files.push(FileRecord {
                    path: path.clone(),
                    language: "rust".into(),
                    content_hash: format!("h_{s}_{f}"),
                    size_bytes: 100,
                    line_count: 10,
                    mtime_secs: 0,
                });
                nodes.push(NodeRecord {
                    id: fid.clone(),
                    kind: NodeKind::File,
                    name: format!("file_{f}.rs"),
                    path: path.clone(),
                    language: "rust".into(),
                    start_line: 1,
                    end_line: 10,
                    signature: String::new(),
                    doc: String::new(),
                    content_hash: format!("h_{s}_{f}"),
                    rank_score: 1.0 / (1.0 + s as f64),
                    subsystem: sub.clone(),
                });
                nodes.push(NodeRecord {
                    id: sym_id.clone(),
                    kind: NodeKind::Callable,
                    name: format!("fn_{f}"),
                    path: path.clone(),
                    language: "rust".into(),
                    start_line: 2,
                    end_line: 8,
                    signature: format!("pub fn fn_{f}()"),
                    doc: String::new(),
                    content_hash: format!("h_{s}_{f}"),
                    rank_score: 0.5,
                    subsystem: sub.clone(),
                });
                edges.push(EdgeRecord {
                    src_id: fid.clone(),
                    dst_id: sym_id,
                    kind: EdgeKind::Contains,
                    confidence: Confidence::ResolvedAst,
                    metadata: String::new(),
                });
                if s + 1 < subsystems && f == 0 {
                    let next_sub = format!("sub_{:02}", s + 1);
                    let dst_fid = format!("file:{next_sub}/file_0.rs");
                    edges.push(EdgeRecord {
                        src_id: fid,
                        dst_id: dst_fid,
                        kind: EdgeKind::Imports,
                        confidence: Confidence::ResolvedAst,
                        metadata: String::new(),
                    });
                }
            }
        }

        store
            .apply_incremental_update(&id, &[], &files, &nodes, &edges)
            .unwrap();

        let ann = SemanticAnnotation {
            target_id: "file:sub_01/file_0.rs".into(),
            source_layer: "solo".into(),
            summary: "Handles grass </script><script>alert(1)</script> safely".into(),
            tags: vec!["pasto".into()],
            invariants: vec!["must not break html".into()],
            content_hash: "h_1_0".into(),
            lamport: 1,
            machine_id: "m1".into(),
            updated_at: "2026-11-29T00:00:00Z".into(),
            stale: false,
        };
        store.sync_annotations(&[ann]).unwrap();

        (tmp, store, id)
    }

    #[test]
    fn mermaid_enforces_vertical_td_caps_and_sanitizes_labels() {
        let (_tmp, store, id) = make_test_store(40, 2);
        let payload = build_viewer_payload(&store, &id, "solo", 500).unwrap();
        let mermaid = render_mermaid(&payload, 35);

        assert!(mermaid.starts_with("flowchart TD\n"));
        assert!(
            mermaid.len() <= MAX_MERMAID_BYTES,
            "mermaid exceeded byte cap: {}",
            mermaid.len()
        );
        let node_lines = mermaid
            .lines()
            .filter(|l| l.trim_start().starts_with("N") && l.contains("[\""))
            .count();
        assert!(
            node_lines <= MAX_MERMAID_NODES,
            "node_lines={node_lines} > {MAX_MERMAID_NODES}"
        );
        let edge_lines = mermaid.lines().filter(|l| l.contains("-->")).count();
        assert!(
            edge_lines <= MAX_MERMAID_EDGES,
            "edge_lines={edge_lines} > {MAX_MERMAID_EDGES}"
        );
        assert!(!mermaid.contains("quote\"\""));
    }

    #[test]
    fn viewer_payload_builds_hierarchy_and_attaches_annotations() {
        let (_tmp, store, id) = make_test_store(3, 2);
        let payload = build_viewer_payload(&store, &id, "solo", 100).unwrap();

        assert!(payload.nodes.iter().any(|n| n.kind == "subsystem"));
        assert!(
            payload
                .nodes
                .iter()
                .any(|n| n.kind == "file" && n.parent.is_some())
        );
        let annotated = payload
            .nodes
            .iter()
            .find(|n| n.id == "file:sub_01/file_0.rs")
            .expect("file node present");
        assert!(
            annotated
                .annotation
                .as_deref()
                .unwrap_or("")
                .contains("Handles grass")
        );
        assert_eq!(annotated.tags, vec!["pasto"]);
        assert!(!annotated.symbols.is_empty());
        assert!(!payload.edges.is_empty());
    }

    #[test]
    fn render_html_escapes_script_injection_and_is_mobile_touch_ready() {
        let (_tmp, store, id) = make_test_store(3, 2);
        let payload = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        let html = render_html(&payload).unwrap();

        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("100dvh"));
        assert!(html.contains("touch-action:none") || html.contains("touch-action: none"));
        assert!(!html.contains("</script><script>alert(1)</script>"));
        assert!(html.contains("\\u003c/script\\u003e"));
    }
}

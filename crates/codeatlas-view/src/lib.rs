//! On-demand compact, vertical Mermaid, and self-contained offline HTML viewers.

use anyhow::{Context, Result};
use codeatlas_core::{AtlasStore, ProjectIdentity, ScaleTier};
use flate2::read::GzDecoder;
use petgraph::algo::kosaraju_scc;
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read;

pub const MAX_MERMAID_NODES: usize = 25;
pub const MAX_MERMAID_EDGES: usize = 60;
pub const MAX_MERMAID_BYTES: usize = 10_000;

static VIEWER_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/viewer.bundle.js.gz"));
static VIEWER_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/viewer.bundle.css.gz"));
static ELK_WORKER_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/elk-worker.min.js.gz"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewerNode {
    pub id: String,
    pub parent: Option<String>,
    pub label: String,
    pub kind: String,
    pub path: String,
    pub subsystem: String,
    pub language: String,
    pub subtitle: String,
    pub role: String,
    pub connectivity_status: String,
    pub connectivity_note: String,
    pub in_dock: bool,
    pub file_count: usize,
    pub in_degree: usize,
    pub out_degree: usize,
    pub internal_edges: usize,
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
    pub layer: String,
    pub confidence: String,
    pub weight: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub layer: String,
    pub primary_kind: String,
    pub weight: usize,
    pub reverse_weight: usize,
    pub bidirectional: bool,
    pub in_cycle: bool,
    pub transitive: bool,
    pub kinds_breakdown: Vec<(String, usize)>,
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
    pub auto_promote_files: bool,
    pub shared_hubs: Vec<String>,
    pub nodes: Vec<ViewerNode>,
    pub edges: Vec<ViewerEdge>,
    pub overview_edges: Vec<OverviewEdge>,
}

fn gunzip_to_string(bytes: &[u8]) -> Result<String> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = String::new();
    decoder
        .read_to_string(&mut out)
        .context("failed to decompress embedded viewer asset")?;
    Ok(out)
}

fn edge_layer(kind: &str) -> &'static str {
    match kind {
        "imports" | "implements" | "extends" | "configures" => "backbone",
        "emits" | "subscribes" | "reads_writes" => "channel",
        _ => "detail",
    }
}

fn is_backbone_kind(kind: &str) -> bool {
    edge_layer(kind) == "backbone"
}

fn pretty_lang(lang: &str) -> &'static str {
    match lang {
        "rust" => "Rust",
        "python" => "Python",
        "javascript" => "JS",
        "typescript" => "TS",
        "tsx" => "TSX",
        "c" => "C",
        "cpp" => "C++",
        "csharp" => "C#",
        "go" => "Go",
        "java" => "Java",
        "ruby" => "Ruby",
        "php" => "PHP",
        "bash" => "Bash",
        "shader" => "Shader",
        "cargo_toml" => "Cargo",
        "package_json" => "npm",
        "markdown" => "Docs",
        "json" => "JSON",
        "yaml" => "YAML",
        "toml" => "TOML",
        "dockerfile" => "Docker",
        "channel" => "Channel",
        _ => "Code",
    }
}

fn is_code_language(lang: &str) -> bool {
    matches!(
        lang,
        "rust"
            | "python"
            | "javascript"
            | "typescript"
            | "tsx"
            | "c"
            | "cpp"
            | "csharp"
            | "go"
            | "java"
            | "ruby"
            | "php"
            | "shader"
    )
}

fn has_alternate_scc_path(adj: &[HashSet<usize>], start: usize, target: usize) -> bool {
    let mut queue = VecDeque::new();
    let mut visited = vec![false; adj.len()];
    visited[start] = true;
    for &nbr in &adj[start] {
        if nbr != target && !visited[nbr] {
            visited[nbr] = true;
            queue.push_back(nbr);
        }
    }
    while let Some(curr) = queue.pop_front() {
        if curr == target {
            return true;
        }
        for &nbr in &adj[curr] {
            if !visited[nbr] {
                visited[nbr] = true;
                queue.push_back(nbr);
            }
        }
    }
    false
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

fn classify_subsystem_role(
    sub_name: &str,
    dominant_lang: &str,
    in_deg: usize,
    out_deg: usize,
    internal_edges: usize,
    has_code_files: bool,
) -> (&'static str, &'static str, String, bool) {
    let lower = sub_name.to_ascii_lowercase();
    let is_docs_dir = lower == "docs"
        || lower == "doc"
        || lower == "skills"
        || lower.starts_with("docs/")
        || lower.starts_with("skills/")
        || (!has_code_files && dominant_lang == "markdown");
    let is_infra_dir = lower == "root"
        || lower.starts_with(".devcontainer")
        || lower.starts_with("devcontainer")
        || lower.starts_with(".github")
        || lower == "scripts"
        || lower == "infra"
        || lower == "deploy"
        || (!has_code_files
            && matches!(
                dominant_lang,
                "cargo_toml" | "package_json" | "json" | "yaml" | "toml" | "dockerfile" | "bash"
            ));
    let is_ui_hint = lower.contains("viewer")
        || lower.contains("frontend")
        || lower.contains("web")
        || lower.ends_with("/ui")
        || lower == "ui"
        || matches!(dominant_lang, "tsx");

    if in_deg == 0 && out_deg == 0 {
        if internal_edges > 0 {
            return (
                "standalone",
                "standalone",
                format!(
                    "Self-contained subsystem ({}, 0 static imports to other subsystems).",
                    plural(internal_edges, "internal connection", "internal connections")
                ),
                true,
            );
        }
        if is_ui_hint && has_code_files {
            return (
                "standalone",
                "standalone",
                "Standalone UI/frontend subsystem — 0 static code imports to backend crates (connects via build/runtime assets)."
                    .to_string(),
                true,
            );
        }
        if is_docs_dir {
            return (
                "docs",
                "docs_assets",
                "Documentation or static skills/assets — outside the static code import graph."
                    .to_string(),
                true,
            );
        }
        if is_infra_dir {
            return (
                "infra",
                "infra_config",
                "Build, packaging, or environment configuration — invoked by tooling rather than code imports."
                    .to_string(),
                true,
            );
        }
        return (
            "unlinked",
            "unlinked",
            "No static imports or calls detected — may be loaded dynamically, an entry script, or standalone code."
                .to_string(),
            true,
        );
    }

    if in_deg == 0 && out_deg > 0 {
        return (
            "entry",
            "entrypoint",
            format!(
                "Entrypoint — depends on {} with no upstream callers.",
                plural(out_deg, "subsystem", "subsystems")
            ),
            false,
        );
    }
    if out_deg == 0 && in_deg >= 2 {
        return (
            "shared",
            "shared_foundation",
            format!(
                "Shared foundation — depended on by {}.",
                plural(in_deg, "subsystem", "subsystems")
            ),
            false,
        );
    }
    if is_ui_hint {
        return (
            "ui",
            "connected",
            format!("UI/frontend subsystem — {in_deg} upstream, {out_deg} downstream."),
            false,
        );
    }
    (
        "core",
        "connected",
        format!(
            "Core subsystem — {}, {}.",
            plural(in_deg, "upstream dependent", "upstream dependents"),
            plural(out_deg, "downstream dependency", "downstream dependencies")
        ),
        false,
    )
}

/// Builds a bounded hierarchical payload (`Subsystem -> File` + cross-subsystem `DataChannels`)
/// enriched with a deterministic 4-stage human projection (`overview_edges`, SCC + transitive
/// reduction, bidirectional merging, role & dock classification) while leaving SQLite untouched.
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
    let mut file_short_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut file_nodes = Vec::new();
    let mut raw_channel_nodes = Vec::new();

    for n in &raw_nodes {
        match n.kind.as_str() {
            "file" => file_nodes.push(n),
            "data_channel"
                if n.id.starts_with("chan:event:")
                    || n.id.starts_with("chan:shader:")
                    || n.id.starts_with("chan:env:") =>
            {
                raw_channel_nodes.push(n);
            }
            "type" | "callable" => {
                let fid = format!("file:{}", n.path);
                symbol_to_file.insert(n.id.clone(), fid.clone());
                let short = n.name.rsplit("::").next().unwrap_or(&n.name).to_string();
                let short_entry = file_short_names.entry(fid.clone()).or_default();
                if short_entry.len() < 4 && !short_entry.contains(&short) {
                    short_entry.push(short);
                }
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

    let mut file_to_sub: HashMap<String, String> = HashMap::with_capacity(file_nodes.len());
    let mut sub_rank_count: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    let mut sub_lang_counts: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut sub_top_syms: HashMap<String, Vec<String>> = HashMap::new();
    let mut included_ids: HashSet<String> = HashSet::new();

    for f in &file_nodes {
        let sub = if f.subsystem.is_empty() {
            "root".to_string()
        } else {
            f.subsystem.clone()
        };
        let sub_id = format!("sub:{sub}");
        file_to_sub.insert(f.id.clone(), sub_id.clone());
        included_ids.insert(f.id.clone());
        included_ids.insert(sub_id.clone());

        let entry = sub_rank_count.entry(sub.clone()).or_insert((0.0, 0));
        entry.0 = entry.0.max(f.rank_score);
        entry.1 += 1;

        *sub_lang_counts
            .entry(sub.clone())
            .or_default()
            .entry(f.language.clone())
            .or_insert(0) += 1;

        if let Some(shorts) = file_short_names.get(&f.id) {
            let syms = sub_top_syms.entry(sub.clone()).or_default();
            for s in shorts {
                if syms.len() < 3 && !syms.contains(s) {
                    syms.push(s.clone());
                }
            }
        }
    }

    // Stage 1: Filter DataChannels strictly to those bridging >= 2 distinct subsystems
    let mut channel_subsystems: HashMap<&str, HashSet<&str>> = HashMap::new();
    for e in &raw_edges {
        if e.kind == "contains" {
            continue;
        }
        let src_f = if included_ids.contains(&e.src_id) {
            Some(e.src_id.as_str())
        } else {
            symbol_to_file.get(&e.src_id).map(String::as_str)
        };
        let dst_f = if included_ids.contains(&e.dst_id) {
            Some(e.dst_id.as_str())
        } else {
            symbol_to_file.get(&e.dst_id).map(String::as_str)
        };
        if e.dst_id.starts_with("chan:") {
            if let Some(sf) = src_f {
                if let Some(sub) = file_to_sub.get(sf) {
                    channel_subsystems
                        .entry(e.dst_id.as_str())
                        .or_default()
                        .insert(sub.as_str());
                }
            }
        }
        if e.src_id.starts_with("chan:") {
            if let Some(df) = dst_f {
                if let Some(sub) = file_to_sub.get(df) {
                    channel_subsystems
                        .entry(e.src_id.as_str())
                        .or_default()
                        .insert(sub.as_str());
                }
            }
        }
    }

    let mut kept_channels: Vec<_> = raw_channel_nodes
        .into_iter()
        .filter(|ch| {
            channel_subsystems
                .get(ch.id.as_str())
                .map(|s| s.len() >= 2)
                .unwrap_or(false)
        })
        .collect();
    kept_channels.sort_by(|a, b| a.id.cmp(&b.id));
    kept_channels.truncate(40);
    for ch in &kept_channels {
        included_ids.insert(ch.id.clone());
    }

    // Lift symbol-level edges up to file/kept-channel endpoints and aggregate duplicates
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
        .map(|(idx, ((source, target, kind), (confidence, weight)))| {
            let layer = edge_layer(&kind).to_string();
            ViewerEdge {
                id: format!("ve_{idx}"),
                source,
                target,
                kind,
                layer,
                confidence,
                weight,
            }
        })
        .collect();

    // Stage 2: Lift to subsystem-level pairs, count internal edges, merge multi-kind & bidirectional
    let mut sub_internal_edges: HashMap<String, usize> = HashMap::new();
    let mut pair_kinds: BTreeMap<(String, String), BTreeMap<String, usize>> = BTreeMap::new();
    let mut chan_pairs: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut file_in_deg: HashMap<String, usize> = HashMap::new();
    let mut file_out_deg: HashMap<String, usize> = HashMap::new();

    for e in &edges_out {
        if e.layer == "backbone" {
            *file_out_deg.entry(e.source.clone()).or_insert(0) += 1;
            *file_in_deg.entry(e.target.clone()).or_insert(0) += 1;
        }
        let src_is_chan = e.source.starts_with("chan:");
        let dst_is_chan = e.target.starts_with("chan:");
        if src_is_chan || dst_is_chan {
            let src_end = if src_is_chan {
                e.source.clone()
            } else if let Some(sub) = file_to_sub.get(&e.source) {
                sub.clone()
            } else {
                continue;
            };
            let dst_end = if dst_is_chan {
                e.target.clone()
            } else if let Some(sub) = file_to_sub.get(&e.target) {
                sub.clone()
            } else {
                continue;
            };
            if src_end != dst_end {
                *chan_pairs
                    .entry((src_end, dst_end, e.kind.clone()))
                    .or_insert(0) += e.weight.max(1);
            }
            continue;
        }

        let (Some(src_sub), Some(dst_sub)) = (file_to_sub.get(&e.source), file_to_sub.get(&e.target))
        else {
            continue;
        };
        if src_sub == dst_sub {
            *sub_internal_edges.entry(src_sub.clone()).or_insert(0) += 1;
        } else {
            *pair_kinds
                .entry((src_sub.clone(), dst_sub.clone()))
                .or_default()
                .entry(e.kind.clone())
                .or_insert(0) += e.weight.max(1);
        }
    }

    // Identify directed backbone pairs (any pair with >=1 backbone kind)
    let mut backbone_directed: BTreeMap<(String, String), usize> = BTreeMap::new();
    for ((u, v), kinds) in &pair_kinds {
        let bw: usize = kinds
            .iter()
            .filter(|(k, _)| is_backbone_kind(k))
            .map(|(_, w)| *w)
            .sum();
        if bw > 0 {
            backbone_directed.insert((u.clone(), v.clone()), bw);
        }
    }

    // Stage 3: SCC Condensation + Transitive Reduction on the backbone subsystem graph
    let mut sub_ids: Vec<String> = sub_rank_count.keys().map(|s| format!("sub:{s}")).collect();
    sub_ids.sort();
    let mut g: DiGraph<String, ()> = DiGraph::new();
    let mut sub_to_idx: HashMap<String, NodeIndex> = HashMap::with_capacity(sub_ids.len());
    for sid in &sub_ids {
        let idx = g.add_node(sid.clone());
        sub_to_idx.insert(sid.clone(), idx);
    }
    for (u, v) in backbone_directed.keys() {
        if let (Some(&ui), Some(&vi)) = (sub_to_idx.get(u), sub_to_idx.get(v)) {
            g.add_edge(ui, vi, ());
        }
    }

    let sccs = kosaraju_scc(&g);
    let mut node_to_scc: HashMap<String, usize> = HashMap::with_capacity(sub_ids.len());
    for (scc_id, comp) in sccs.iter().enumerate() {
        for &ni in comp {
            node_to_scc.insert(g[ni].clone(), scc_id);
        }
    }
    let mut scc_adj: Vec<HashSet<usize>> = vec![HashSet::new(); sccs.len()];
    for (u, v) in backbone_directed.keys() {
        if let (Some(&su), Some(&sv)) = (node_to_scc.get(u), node_to_scc.get(v)) {
            if su != sv {
                scc_adj[su].insert(sv);
            }
        }
    }

    // Compute true direct backbone fan-in / fan-out degrees per subsystem
    let mut sub_in_deg: HashMap<String, usize> = HashMap::new();
    let mut sub_out_deg: HashMap<String, usize> = HashMap::new();
    for (u, v) in backbone_directed.keys() {
        *sub_out_deg.entry(u.clone()).or_insert(0) += 1;
        *sub_in_deg.entry(v.clone()).or_insert(0) += 1;
    }

    // Emit merged OverviewEdges (backbone + detail-only + cross-subsystem channels)
    let mut overview_edges: Vec<OverviewEdge> = Vec::new();
    let mut handled_pairs: HashSet<(String, String)> = HashSet::new();

    for ((u, v), &w_uv) in &backbone_directed {
        let canon = if u <= v {
            (u.clone(), v.clone())
        } else {
            (v.clone(), u.clone())
        };
        if !handled_pairs.insert(canon) {
            continue;
        }
        let w_vu = backbone_directed.get(&(v.clone(), u.clone())).copied().unwrap_or(0);
        let (src, dst, weight, rev_weight, bidirectional) = if w_vu > 0 {
            if w_uv > w_vu || (w_uv == w_vu && u <= v) {
                (u.clone(), v.clone(), w_uv, w_vu, true)
            } else {
                (v.clone(), u.clone(), w_vu, w_uv, true)
            }
        } else {
            (u.clone(), v.clone(), w_uv, 0, false)
        };

        let mut breakdown_map: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(km) = pair_kinds.get(&(src.clone(), dst.clone())) {
            for (k, c) in km {
                *breakdown_map.entry(k.clone()).or_insert(0) += *c;
            }
        }
        if bidirectional {
            if let Some(km) = pair_kinds.get(&(dst.clone(), src.clone())) {
                for (k, c) in km {
                    *breakdown_map.entry(k.clone()).or_insert(0) += *c;
                }
            }
        }
        let primary_kind = if breakdown_map.contains_key("imports") {
            "imports"
        } else if breakdown_map.contains_key("implements") {
            "implements"
        } else if breakdown_map.contains_key("extends") {
            "extends"
        } else {
            "configures"
        }
        .to_string();

        let su = node_to_scc.get(&src).copied().unwrap_or(0);
        let sv = node_to_scc.get(&dst).copied().unwrap_or(1);
        let in_cycle = su == sv;
        let transitive = if in_cycle {
            false
        } else {
            has_alternate_scc_path(&scc_adj, su, sv)
        };

        let eid = format!("oe_{}", overview_edges.len());
        overview_edges.push(OverviewEdge {
            id: eid,
            source: src,
            target: dst,
            layer: "backbone".to_string(),
            primary_kind,
            weight,
            reverse_weight: rev_weight,
            bidirectional,
            in_cycle,
            transitive,
            kinds_breakdown: breakdown_map.into_iter().collect(),
        });
    }

    // Detail-only subsystem pairs (calls with no backbone edge between them)
    for ((u, v), km) in &pair_kinds {
        if backbone_directed.contains_key(&(u.clone(), v.clone()))
            || backbone_directed.contains_key(&(v.clone(), u.clone()))
        {
            continue;
        }
        let detail_w: usize = km.values().sum();
        if detail_w == 0 {
            continue;
        }
        let eid = format!("oe_{}", overview_edges.len());
        overview_edges.push(OverviewEdge {
            id: eid,
            source: u.clone(),
            target: v.clone(),
            layer: "detail".to_string(),
            primary_kind: "calls".to_string(),
            weight: detail_w,
            reverse_weight: 0,
            bidirectional: false,
            in_cycle: false,
            transitive: false,
            kinds_breakdown: km.iter().map(|(k, w)| (k.clone(), *w)).collect(),
        });
    }

    // Cross-subsystem channel edges
    for ((src, dst, kind), w) in chan_pairs {
        let eid = format!("oe_{}", overview_edges.len());
        overview_edges.push(OverviewEdge {
            id: eid,
            source: src,
            target: dst,
            layer: "channel".to_string(),
            primary_kind: kind.clone(),
            weight: w,
            reverse_weight: 0,
            bidirectional: false,
            in_cycle: false,
            transitive: false,
            kinds_breakdown: vec![(kind, w)],
        });
    }

    // Stage 4: Role, Connectivity Status, Subtitle, Dock & Shared-Hub classification
    let mut nodes_out: Vec<ViewerNode> = Vec::new();
    let mut connected_subsystems = 0usize;
    let mut shared_hubs: Vec<String> = Vec::new();

    for (sub, (rank, count)) in &sub_rank_count {
        let sub_id = format!("sub:{sub}");
        let in_d = sub_in_deg.get(&sub_id).copied().unwrap_or(0);
        let out_d = sub_out_deg.get(&sub_id).copied().unwrap_or(0);
        let int_e = sub_internal_edges.get(&sub_id).copied().unwrap_or(0);
        if in_d > 0 || out_d > 0 {
            connected_subsystems += 1;
        }

        // Dominant language (prefer code languages over manifests like Cargo.toml/package.json)
        let lang_map = sub_lang_counts.get(sub);
        let has_code_files = lang_map
            .map(|m| m.keys().any(|l| is_code_language(l)))
            .unwrap_or(false);
        let dominant_lang = lang_map
            .and_then(|m| {
                m.iter()
                    .max_by(|(l1, c1), (l2, c2)| {
                        is_code_language(l1)
                            .cmp(&is_code_language(l2))
                            .then_with(|| c1.cmp(c2))
                            .then_with(|| l2.cmp(l1))
                    })
                    .map(|(l, _)| l.clone())
            })
            .unwrap_or_else(|| "code".to_string());

        let (role, status, note, in_dock) =
            classify_subsystem_role(sub, &dominant_lang, in_d, out_d, int_e, has_code_files);

        let ann = annotations
            .get(&sub_id)
            .or_else(|| annotations.get(&format!("dir:{sub}")))
            .or_else(|| annotations.get(&format!("dir:{sub}/src")))
            .or_else(|| annotations.get(sub));

        let subtitle = if let Some(a) = ann {
            a.summary.chars().take(48).collect()
        } else if let Some(syms) = sub_top_syms.get(sub).filter(|v| !v.is_empty()) {
            format!("{} · {}", pretty_lang(&dominant_lang), syms.iter().take(2).cloned().collect::<Vec<_>>().join(", "))
        } else {
            format!("{} · {count} file(s)", pretty_lang(&dominant_lang))
        };

        nodes_out.push(ViewerNode {
            id: sub_id,
            parent: None,
            label: sub.clone(),
            kind: "subsystem".to_string(),
            path: format!("{sub} ({count} files)"),
            subsystem: sub.clone(),
            language: dominant_lang,
            subtitle,
            role: role.to_string(),
            connectivity_status: status.to_string(),
            connectivity_note: note,
            in_dock,
            file_count: *count,
            in_degree: in_d,
            out_degree: out_d,
            internal_edges: int_e,
            rank_score: *rank,
            symbols: Vec::new(),
            annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(),
            invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.map(|a| a.stale).unwrap_or(false),
        });
    }

    // Detect ubiquitous leaf hubs (>= 60% fan-in across >= 5 connected subsystems)
    if connected_subsystems >= 5 {
        for n in &nodes_out {
            if n.kind == "subsystem"
                && !n.in_dock
                && n.out_degree == 0
                && n.in_degree * 100 >= connected_subsystems * 60
            {
                shared_hubs.push(n.id.clone());
            }
        }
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
        let in_d = file_in_deg.get(&f.id).copied().unwrap_or(0);
        let out_d = file_out_deg.get(&f.id).copied().unwrap_or(0);
        let syms_out = file_symbols.remove(&f.id).unwrap_or_default();
        let subtitle = if let Some(a) = ann {
            a.summary.chars().take(48).collect()
        } else if let Some(shorts) = file_short_names.get(&f.id).filter(|v| !v.is_empty()) {
            format!(
                "{} · {}",
                pretty_lang(&f.language),
                shorts.iter().take(2).cloned().collect::<Vec<_>>().join(", ")
            )
        } else {
            pretty_lang(&f.language).to_string()
        };

        nodes_out.push(ViewerNode {
            id: f.id.clone(),
            parent: Some(parent_id),
            label: f.name.clone(),
            kind: "file".to_string(),
            path: f.path.clone(),
            subsystem: sub,
            language: f.language.clone(),
            subtitle,
            role: if is_code_language(&f.language) {
                "core".to_string()
            } else if f.language == "markdown" {
                "docs".to_string()
            } else {
                "infra".to_string()
            },
            connectivity_status: if in_d > 0 || out_d > 0 {
                "connected".to_string()
            } else {
                "unlinked".to_string()
            },
            connectivity_note: if in_d > 0 || out_d > 0 {
                format!("{in_d} incoming, {out_d} outgoing static dependency edges.")
            } else {
                "No direct file-level import edges in this view.".to_string()
            },
            in_dock: false,
            file_count: 1,
            in_degree: in_d,
            out_degree: out_d,
            internal_edges: 0,
            rank_score: f.rank_score,
            symbols: syms_out,
            annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(),
            invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.map(|a| a.stale).unwrap_or(false),
        });
    }

    // Emit only cross-subsystem DataChannels (>= 2 subsystems)
    for ch in kept_channels {
        let ann = annotations.get(&ch.id);
        let touched = channel_subsystems
            .get(ch.id.as_str())
            .map(HashSet::len)
            .unwrap_or(0);
        nodes_out.push(ViewerNode {
            id: ch.id.clone(),
            parent: None,
            label: ch.name.clone(),
            kind: "data_channel".to_string(),
            path: ch.path.clone(),
            subsystem: ch.subsystem.clone(),
            language: "channel".to_string(),
            subtitle: format!("Cross-subsystem · {touched} subsystems"),
            role: "channel".to_string(),
            connectivity_status: "connected".to_string(),
            connectivity_note: format!("Shared channel bridging {touched} distinct subsystems."),
            in_dock: false,
            file_count: 0,
            in_degree: touched,
            out_degree: 0,
            internal_edges: 0,
            rank_score: ch.rank_score,
            symbols: Vec::new(),
            annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(),
            invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.map(|a| a.stale).unwrap_or(false),
        });
    }

    let total_internal: usize = sub_internal_edges.values().sum();
    let auto_promote_files = connected_subsystems <= 1 && total_internal > 0;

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
        auto_promote_files,
        shared_hubs,
        nodes: nodes_out,
        edges: edges_out,
        overview_edges,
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

/// Renders an executive vertical Mermaid `flowchart TD` diagram using the same clean 4-stage
/// backbone projection (excluding dock/non-code nodes and redundant transitive shortcuts),
/// strictly capped to `<= MAX_MERMAID_NODES`, `<= MAX_MERMAID_EDGES`, and `<= MAX_MERMAID_BYTES`.
pub fn render_mermaid(payload: &ViewerPayload, max_nodes: usize) -> String {
    let node_cap = max_nodes.clamp(1, MAX_MERMAID_NODES);

    let dock_count = payload
        .nodes
        .iter()
        .filter(|n| n.kind == "subsystem" && n.in_dock)
        .count();

    let mut top_nodes: Vec<&ViewerNode> = payload
        .nodes
        .iter()
        .filter(|n| (n.kind == "subsystem" && !n.in_dock) || n.kind == "data_channel")
        .collect();
    // If every subsystem is standalone/unlinked (e.g. tiny repo), fall back to showing subsystems
    if top_nodes.is_empty() {
        top_nodes = payload
            .nodes
            .iter()
            .filter(|n| n.kind == "subsystem")
            .collect();
    }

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

    // Use clean backbone edges (preferring non-transitive reduced backbone + cross-subsystem channels)
    let has_non_transitive = payload
        .overview_edges
        .iter()
        .any(|e| e.layer == "backbone" && !e.transitive);
    let mut selected_edges: Vec<&OverviewEdge> = payload
        .overview_edges
        .iter()
        .filter(|e| {
            (e.layer == "backbone" && (!has_non_transitive || !e.transitive))
                || e.layer == "channel"
        })
        .collect();
    selected_edges.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.target.cmp(&b.target))
    });

    let mut emitted_edges = 0usize;
    for e in selected_edges {
        if emitted_edges >= MAX_MERMAID_EDGES {
            break;
        }
        let (Some(sa), Some(da)) = (
            id_to_alias.get(e.source.as_str()),
            id_to_alias.get(e.target.as_str()),
        ) else {
            continue;
        };
        let arrow = if e.bidirectional { "<-->" } else { "-->" };
        let line = if e.bidirectional {
            format!("  {sa} {arrow}|\"{} / {}\"| {da}\n", e.weight, e.reverse_weight)
        } else if e.weight > 1 {
            format!("  {sa} {arrow}|\"{} refs\"| {da}\n", e.weight)
        } else {
            format!("  {sa} {arrow} {da}\n")
        };
        if out.len() + line.len() > MAX_MERMAID_BYTES - 128 {
            break;
        }
        out.push_str(&line);
        emitted_edges += 1;
    }

    if omitted_nodes > 0 {
        let comment =
            format!("  %% +{omitted_nodes} lower-rank subsystems omitted to stay readable\n");
        if out.len() + comment.len() <= MAX_MERMAID_BYTES {
            out.push_str(&comment);
        }
    }
    if dock_count > 0 && !top_nodes.iter().all(|n| n.in_dock) {
        let comment = format!(
            "  %% +{dock_count} standalone/config/docs subsystems omitted from backbone diagram\n"
        );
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

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Renders a standalone, 100% offline, mobile-touch HTML viewer powered by an inline
/// gzip-inflated ELK.js Blob Web Worker and pure SVG architectural card renderer.
pub fn render_html(payload: &ViewerPayload) -> Result<String> {
    let js = gunzip_to_string(VIEWER_JS_GZ)?;
    let css = gunzip_to_string(VIEWER_CSS_GZ)?;
    let worker_b64 = encode_base64(ELK_WORKER_GZ);
    let raw_json = serde_json::to_string(payload)?;
    let safe_json = escape_json_for_script_tag(&raw_json);
    let title = escape_html_text(&payload.root_name);

    Ok(format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<link rel="icon" href="data:,">
<title>CodeAtlas — {title}</title>
<style>{css}</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="brand-dot" aria-hidden="true"></span>
    <span id="proj-title">{title}</span>
    <span class="pill" id="proj-meta"></span>
  </div>
  <div class="search-wrap">
    <input id="search-input" type="search" placeholder="Search subsystems, files, symbols (Ctrl+K)..." autocomplete="off">
    <div id="search-results"></div>
  </div>
  <div class="controls">
    <div class="ctl-group" role="group" aria-label="Granularity">
      <button class="btn active" id="btn-collapse" title="Collapsed subsystem overview">Subsystems</button>
      <button class="btn" id="btn-expand" title="Expand all subsystem files">Files</button>
    </div>
    <div class="ctl-group" role="group" aria-label="Layers">
      <button class="btn" id="btn-transitive" title="Toggle folded transitive dependency shortcuts">Transitive</button>
      <button class="btn" id="btn-calls" title="Toggle fine-grained call edges">Calls</button>
      <button class="btn" id="btn-channels" title="Toggle cross-subsystem event/env/shader channels">Channels</button>
    </div>
    <button class="btn standalone-btn" id="btn-dir" title="Switch layout direction (Top-Bottom / Left-Right)">Flow: TB ↕</button>
    <button class="btn standalone-btn" id="btn-fit" title="Fit diagram to viewport">Fit</button>
    <button class="btn standalone-btn" id="btn-theme" title="Toggle light/dark theme">Light</button>
  </div>
</header>

<main class="stage-wrap">
  <div class="canvas-banner" id="canvas-banner"></div>
  <div id="loading-overlay"><span class="spinner"></span><span>Routing orthogonal architecture layout…</span></div>
  <svg id="canvas-svg" aria-label="CodeAtlas architecture diagram">
    <defs>
      <marker id="arrow-default" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
        <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#64748b"/>
      </marker>
      <marker id="arrow-transitive" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto">
        <path d="M 1 2 L 9 5 L 1 8 z" fill="#475569"/>
      </marker>
      <marker id="arrow-in" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto">
        <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#38bdf8"/>
      </marker>
      <marker id="arrow-out" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto">
        <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#f59e0b"/>
      </marker>
      <marker id="arrow-cycle" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto">
        <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#f472b6"/>
      </marker>
      <marker id="arrow-cycle-start" viewBox="0 0 10 10" refX="1.5" refY="5" markerWidth="7" markerHeight="7" orient="auto">
        <path d="M 9 1.5 L 1 5 L 9 8.5 z" fill="#f472b6"/>
      </marker>
      <marker id="arrow-channel" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
        <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#eab308"/>
      </marker>
    </defs>
    <g id="svg-viewport">
      <g id="svg-compounds"></g>
      <g id="svg-edges"></g>
      <g id="svg-nodes"></g>
    </g>
  </svg>
  <aside id="inspector" aria-label="Node Inspector"></aside>
  <div class="hint-bar">Hover to spotlight · Click to inspect &amp; isolate trail · Double-click subsystem to expand · Scroll/pinch to zoom</div>
  <div class="legend-wrap">
    <div id="legend-popover" role="dialog" aria-label="Diagram Legend">
      <div class="leg-title"><span>Map Legend</span><span style="color:var(--muted);font-weight:400;">Deterministic</span></div>
      <div class="leg-rule"><strong>A → B</strong> means <em>A depends on B</em></div>
      <div class="leg-sec">
        <div class="leg-sec-h">Focus Highlighting</div>
        <div class="leg-row"><span class="leg-swatch" style="background:var(--upstream)"></span>Upstream (who uses this)</div>
        <div class="leg-row"><span class="leg-swatch" style="background:var(--downstream)"></span>Downstream (what this uses)</div>
        <div class="leg-row"><span class="leg-swatch" style="background:var(--cycle)"></span>Mutual cycle (A ⇄ B)</div>
        <div class="leg-row"><span class="leg-swatch" style="border-top:2px dashed var(--edge-transitive);background:transparent;"></span>Transitive shortcut (folded by default)</div>
        <div class="leg-row"><span class="leg-swatch" style="border-top:2px dashed var(--channel);background:transparent;"></span>Cross-subsystem channel</div>
      </div>
      <div class="leg-sec">
        <div class="leg-sec-h">Card Roles</div>
        <div class="leg-row"><span class="leg-dot" style="background:var(--role-entry)"></span>Entrypoint (CLI / App)</div>
        <div class="leg-row"><span class="leg-dot" style="background:var(--role-core)"></span>Core / Service module</div>
        <div class="leg-row"><span class="leg-dot" style="background:var(--role-shared)"></span>Shared Foundation</div>
        <div class="leg-row"><span class="leg-dot" style="background:var(--role-standalone)"></span>Standalone / Docked item</div>
      </div>
    </div>
    <button id="legend-btn" title="Show diagram legend">?</button>
  </div>
</main>

<section id="dock" aria-label="Standalone, Config, and Docs Dock">
  <div class="dock-bar" id="dock-bar">
    <div class="dock-bar-title">
      <span id="dock-title">Standalone, Config &amp; Docs</span>
      <span style="font-weight:400;color:var(--muted);font-size:11px;">(0 static cross-subsystem imports · click any item for explanation)</span>
    </div>
    <span style="font-size:11px;">Toggle ▾</span>
  </div>
  <div class="dock-body" id="dock-body"></div>
</section>

<div id="edge-tooltip" role="tooltip"></div>
<script id="codeatlas-data" type="application/json">{safe_json}</script>
<script id="codeatlas-elk-worker-gz" type="application/octet-stream">{worker_b64}</script>
<script>{js}</script>
</body>
</html>
"##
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

    #[test]
    fn projection_applies_transitive_reduction_preserves_cycles_and_merges_bidirectional() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&db).unwrap();

        let subs = ["sub_a", "sub_b", "sub_c", "sub_d", "sub_e"];
        let mut files = Vec::new();
        let mut nodes = Vec::new();
        for s in subs {
            let path = format!("{s}/lib.rs");
            files.push(FileRecord {
                path: path.clone(),
                language: "rust".into(),
                content_hash: format!("h_{s}"),
                size_bytes: 50,
                line_count: 5,
                mtime_secs: 0,
            });
            nodes.push(NodeRecord {
                id: format!("file:{path}"),
                kind: NodeKind::File,
                name: "lib.rs".into(),
                path,
                language: "rust".into(),
                start_line: 1,
                end_line: 5,
                signature: String::new(),
                doc: String::new(),
                content_hash: format!("h_{s}"),
                rank_score: 0.8,
                subsystem: s.into(),
            });
        }

        let edges = vec![
            // Chain A -> B -> C plus redundant transitive shortcut A -> C
            EdgeRecord {
                src_id: "file:sub_a/lib.rs".into(),
                dst_id: "file:sub_b/lib.rs".into(),
                kind: EdgeKind::Imports,
                confidence: Confidence::ResolvedAst,
                metadata: String::new(),
            },
            // Parallel Calls edge between A -> B should merge into same backbone edge
            EdgeRecord {
                src_id: "file:sub_a/lib.rs".into(),
                dst_id: "file:sub_b/lib.rs".into(),
                kind: EdgeKind::Calls,
                confidence: Confidence::HeuristicName,
                metadata: String::new(),
            },
            EdgeRecord {
                src_id: "file:sub_b/lib.rs".into(),
                dst_id: "file:sub_c/lib.rs".into(),
                kind: EdgeKind::Imports,
                confidence: Confidence::ResolvedAst,
                metadata: String::new(),
            },
            EdgeRecord {
                src_id: "file:sub_a/lib.rs".into(),
                dst_id: "file:sub_c/lib.rs".into(),
                kind: EdgeKind::Imports,
                confidence: Confidence::ResolvedAst,
                metadata: String::new(),
            },
            // Mutual cycle D <-> E (must merge into 1 bidirectional edge, never marked transitive)
            EdgeRecord {
                src_id: "file:sub_d/lib.rs".into(),
                dst_id: "file:sub_e/lib.rs".into(),
                kind: EdgeKind::Imports,
                confidence: Confidence::ResolvedAst,
                metadata: String::new(),
            },
            EdgeRecord {
                src_id: "file:sub_e/lib.rs".into(),
                dst_id: "file:sub_d/lib.rs".into(),
                kind: EdgeKind::Imports,
                confidence: Confidence::ResolvedAst,
                metadata: String::new(),
            },
        ];
        store
            .apply_incremental_update(&id, &[], &files, &nodes, &edges)
            .unwrap();

        let payload = build_viewer_payload(&store, &id, "solo", 100).unwrap();

        let ab = payload
            .overview_edges
            .iter()
            .find(|e| e.source == "sub:sub_a" && e.target == "sub:sub_b" && e.layer == "backbone")
            .expect("A->B backbone edge");
        assert!(!ab.transitive);
        assert!(ab.kinds_breakdown.iter().any(|(k, _)| k == "imports"));
        assert!(ab.kinds_breakdown.iter().any(|(k, _)| k == "calls"));

        let ac = payload
            .overview_edges
            .iter()
            .find(|e| e.source == "sub:sub_a" && e.target == "sub:sub_c" && e.layer == "backbone")
            .expect("A->C transitive edge preserved in payload");
        assert!(ac.transitive, "A->C must be tagged transitive=true");

        let cycle_edges: Vec<&OverviewEdge> = payload
            .overview_edges
            .iter()
            .filter(|e| {
                e.layer == "backbone"
                    && ((e.source == "sub:sub_d" && e.target == "sub:sub_e")
                        || (e.source == "sub:sub_e" && e.target == "sub:sub_d"))
            })
            .collect();
        assert_eq!(cycle_edges.len(), 1, "Mutual D<->E must collapse to 1 edge");
        assert!(cycle_edges[0].bidirectional);
        assert!(cycle_edges[0].in_cycle);
        assert!(!cycle_edges[0].transitive);
    }

    #[test]
    fn projection_filters_single_subsystem_channels_and_classifies_dock_roles() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&db).unwrap();

        let files = vec![
            FileRecord { path: "crates/cli/src/main.rs".into(), language: "rust".into(), content_hash: "1".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: "crates/svc/src/lib.rs".into(), language: "rust".into(), content_hash: "2".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: "crates/core/src/lib.rs".into(), language: "rust".into(), content_hash: "3".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: "viewer/src/a.js".into(), language: "javascript".into(), content_hash: "4".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: "viewer/src/b.js".into(), language: "javascript".into(), content_hash: "5".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: "skills/SKILL.md".into(), language: "markdown".into(), content_hash: "6".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: ".devcontainer/devcontainer.json".into(), language: "json".into(), content_hash: "7".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
        ];
        let nodes = vec![
            NodeRecord { id: "file:crates/cli/src/main.rs".into(), kind: NodeKind::File, name: "main.rs".into(), path: "crates/cli/src/main.rs".into(), language: "rust".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "1".into(), rank_score: 0.9, subsystem: "crates/cli".into() },
            NodeRecord { id: "file:crates/svc/src/lib.rs".into(), kind: NodeKind::File, name: "lib.rs".into(), path: "crates/svc/src/lib.rs".into(), language: "rust".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "2".into(), rank_score: 0.8, subsystem: "crates/svc".into() },
            NodeRecord { id: "file:crates/core/src/lib.rs".into(), kind: NodeKind::File, name: "lib.rs".into(), path: "crates/core/src/lib.rs".into(), language: "rust".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "3".into(), rank_score: 0.95, subsystem: "crates/core".into() },
            NodeRecord { id: "file:viewer/src/a.js".into(), kind: NodeKind::File, name: "a.js".into(), path: "viewer/src/a.js".into(), language: "javascript".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "4".into(), rank_score: 0.5, subsystem: "viewer".into() },
            NodeRecord { id: "file:viewer/src/b.js".into(), kind: NodeKind::File, name: "b.js".into(), path: "viewer/src/b.js".into(), language: "javascript".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "5".into(), rank_score: 0.5, subsystem: "viewer".into() },
            NodeRecord { id: "file:skills/SKILL.md".into(), kind: NodeKind::File, name: "SKILL.md".into(), path: "skills/SKILL.md".into(), language: "markdown".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "6".into(), rank_score: 0.2, subsystem: "skills".into() },
            NodeRecord { id: "file:.devcontainer/devcontainer.json".into(), kind: NodeKind::File, name: "devcontainer.json".into(), path: ".devcontainer/devcontainer.json".into(), language: "json".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "7".into(), rank_score: 0.2, subsystem: ".devcontainer".into() },
            // Single-subsystem channel (must be filtered out)
            NodeRecord { id: "chan:event:click".into(), kind: NodeKind::DataChannel, name: "event:click".into(), path: "channel/event/click".into(), language: "channel".into(), start_line: 1, end_line: 1, signature: String::new(), doc: String::new(), content_hash: String::new(), rank_score: 0.7, subsystem: "channel/event".into() },
            // Cross-subsystem channel (must be kept)
            NodeRecord { id: "chan:event:sync".into(), kind: NodeKind::DataChannel, name: "event:sync".into(), path: "channel/event/sync".into(), language: "channel".into(), start_line: 1, end_line: 1, signature: String::new(), doc: String::new(), content_hash: String::new(), rank_score: 0.7, subsystem: "channel/event".into() },
        ];
        let edges = vec![
            EdgeRecord { src_id: "file:crates/cli/src/main.rs".into(), dst_id: "file:crates/svc/src/lib.rs".into(), kind: EdgeKind::Imports, confidence: Confidence::ResolvedAst, metadata: String::new() },
            EdgeRecord { src_id: "file:crates/cli/src/main.rs".into(), dst_id: "file:crates/core/src/lib.rs".into(), kind: EdgeKind::Imports, confidence: Confidence::ResolvedAst, metadata: String::new() },
            EdgeRecord { src_id: "file:crates/svc/src/lib.rs".into(), dst_id: "file:crates/core/src/lib.rs".into(), kind: EdgeKind::Imports, confidence: Confidence::ResolvedAst, metadata: String::new() },
            // Internal-only edge inside viewer
            EdgeRecord { src_id: "file:viewer/src/a.js".into(), dst_id: "file:viewer/src/b.js".into(), kind: EdgeKind::Imports, confidence: Confidence::ResolvedAst, metadata: String::new() },
            // Local event inside viewer only
            EdgeRecord { src_id: "file:viewer/src/a.js".into(), dst_id: "chan:event:click".into(), kind: EdgeKind::Subscribes, confidence: Confidence::HeuristicName, metadata: String::new() },
            // Cross-subsystem event between cli and svc
            EdgeRecord { src_id: "file:crates/cli/src/main.rs".into(), dst_id: "chan:event:sync".into(), kind: EdgeKind::Emits, confidence: Confidence::HeuristicName, metadata: String::new() },
            EdgeRecord { src_id: "file:crates/svc/src/lib.rs".into(), dst_id: "chan:event:sync".into(), kind: EdgeKind::Subscribes, confidence: Confidence::HeuristicName, metadata: String::new() },
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();

        let payload = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        assert!(!payload.nodes.iter().any(|n| n.id == "chan:event:click"), "Single-subsystem event channel must be filtered out");
        assert!(payload.nodes.iter().any(|n| n.id == "chan:event:sync"), "Cross-subsystem event channel must be kept");

        let find = |id: &str| payload.nodes.iter().find(|n| n.id == id).unwrap();
        assert_eq!(find("sub:crates/cli").role, "entry");
        assert!(!find("sub:crates/cli").in_dock);
        assert_eq!(find("sub:crates/core").role, "shared");
        assert!(!find("sub:crates/core").in_dock);
        assert_eq!(find("sub:viewer").role, "standalone");
        assert!(find("sub:viewer").in_dock);
        assert_eq!(find("sub:viewer").internal_edges, 1);
        assert_eq!(find("sub:skills").role, "docs");
        assert!(find("sub:skills").in_dock);
        assert_eq!(find("sub:.devcontainer").role, "infra");
        assert!(find("sub:.devcontainer").in_dock);

        // Mermaid must exclude dock nodes (.devcontainer, skills, viewer)
        let mermaid = render_mermaid(&payload, 25);
        assert!(!mermaid.contains(".devcontainer"));
        assert!(!mermaid.contains("\"skills\""));
    }

    #[test]
    fn projection_auto_promotes_files_for_single_subsystem_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&db).unwrap();

        let files = vec![
            FileRecord { path: "src/main.rs".into(), language: "rust".into(), content_hash: "1".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
            FileRecord { path: "src/app.rs".into(), language: "rust".into(), content_hash: "2".into(), size_bytes: 10, line_count: 2, mtime_secs: 0 },
        ];
        let nodes = vec![
            NodeRecord { id: "file:src/main.rs".into(), kind: NodeKind::File, name: "main.rs".into(), path: "src/main.rs".into(), language: "rust".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "1".into(), rank_score: 0.9, subsystem: "src".into() },
            NodeRecord { id: "file:src/app.rs".into(), kind: NodeKind::File, name: "app.rs".into(), path: "src/app.rs".into(), language: "rust".into(), start_line: 1, end_line: 2, signature: String::new(), doc: String::new(), content_hash: "2".into(), rank_score: 0.8, subsystem: "src".into() },
        ];
        let edges = vec![
            EdgeRecord { src_id: "file:src/main.rs".into(), dst_id: "file:src/app.rs".into(), kind: EdgeKind::Imports, confidence: Confidence::ResolvedAst, metadata: String::new() },
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();

        let payload = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        assert!(payload.auto_promote_files, "Single-subsystem repo with internal edges should auto-promote files");
    }
}

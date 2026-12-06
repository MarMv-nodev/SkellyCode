//! On-demand compact, vertical Mermaid, and self-contained offline ELK.js + SVG viewers.

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use serde::Serialize;
use skellycode_core::{
    ProjectIdentity, ScaleTier, SkellyStore, base64_encode, is_test_entity, redact_sensitive,
    sanitize_untrusted_text,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::sync::OnceLock;

pub const MAX_MERMAID_NODES: usize = 25;
pub const MAX_MERMAID_EDGES: usize = 60;
pub const MAX_MERMAID_BYTES: usize = 10_000;

static VIEWER_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/viewer.bundle.js.gz"));
static VIEWER_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/viewer.bundle.css.gz"));
static VIEWER_JS_SHA256_B64: &str = include_str!(concat!(env!("OUT_DIR"), "/viewer.bundle.js.sha256"));
static ELK_WORKER_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/elk-worker.min.js.gz"));
static ELK_WORKER_B64: OnceLock<String> = OnceLock::new();
static VIEWER_ASSETS: OnceLock<(String, String)> = OnceLock::new();

fn is_false(b: &bool) -> bool { !*b }

#[derive(Debug, Clone, Serialize)]
pub struct ViewerNode {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub label: String, pub kind: String,
    pub path: String,
    #[serde(skip_serializing)]
    pub subsystem: String,
    pub language: String, pub subtitle: String,
    pub role: String,
    #[serde(skip_serializing)]
    pub connectivity_status: String,
    pub connectivity_note: String,
    #[serde(skip_serializing_if = "is_false")]
    pub in_dock: bool,
    pub file_count: usize, pub in_degree: usize, pub out_degree: usize,
    pub internal_edges: usize,
    #[serde(skip_serializing)]
    pub rank_score: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ViewerEdge {
    pub id: String, pub source: String, pub target: String, pub kind: String,
    pub layer: String,
    #[serde(skip_serializing)]
    pub confidence: String,
    pub weight: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverviewEdge {
    pub id: String, pub source: String, pub target: String, pub layer: String,
    pub primary_kind: String, pub weight: usize, pub reverse_weight: usize,
    #[serde(skip_serializing_if = "is_false")]
    pub bidirectional: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub in_cycle: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub transitive: bool,
    pub kinds_breakdown: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ViewerPayload {
    #[serde(skip_serializing)]
    pub project_id: String,
    #[serde(skip_serializing)]
    pub root_name: String,
    pub scale_tier: String,
    pub persistence_mode: String, pub file_count: usize,
    #[serde(skip_serializing)]
    pub total_nodes: usize,
    #[serde(skip_serializing)]
    pub total_edges: usize,
    pub auto_promote_files: bool,
    #[serde(skip_serializing)]
    pub shared_hubs: Vec<String>,
    pub nodes: Vec<ViewerNode>, pub edges: Vec<ViewerEdge>, pub overview_edges: Vec<OverviewEdge>,
}

/// Compact Tarjan SCC (replaces `petgraph::algo::kosaraju_scc`, dropping `petgraph` from the workspace).
fn tarjan_scc_indices(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [Vec<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }
    fn strongconnect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;
        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap());
            }
        }
        if st.lowlink[v] == st.indices[v].unwrap() {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v { break; }
            }
            st.sccs.push(comp);
        }
    }
    let mut st = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::with_capacity(n),
        sccs: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &mut st);
        }
    }
    st.sccs
}

fn gunzip_to_string(bytes: &[u8]) -> Result<String> {
    let mut out = String::new();
    GzDecoder::new(bytes).read_to_string(&mut out).context("failed to decompress embedded viewer asset")?;
    Ok(out)
}

fn edge_layer(kind: &str) -> &'static str {
    match kind {
        "imports" | "implements" | "extends" | "configures" => "backbone",
        "emits" | "subscribes" | "reads_writes" => "channel",
        _ => "detail",
    }
}

fn pretty_lang(lang: &str) -> &'static str {
    match lang {
        "rust" => "Rust", "python" => "Python", "javascript" => "JS", "typescript" => "TS", "tsx" => "TSX",
        "c" => "C", "cpp" => "C++", "csharp" => "C#", "go" => "Go", "java" => "Java", "ruby" => "Ruby",
        "php" => "PHP", "bash" => "Bash", "shader" => "Shader", "cargo_toml" => "Cargo", "package_json" => "npm",
        "markdown" => "Docs", "json" => "JSON", "yaml" => "YAML", "toml" => "TOML", "dockerfile" => "Docker",
        "channel" => "Channel", _ => "Code",
    }
}

fn is_code_lang(l: &str) -> bool {
    matches!(l, "rust" | "python" | "javascript" | "typescript" | "tsx" | "c" | "cpp" | "csharp" | "go" | "java" | "ruby" | "php" | "shader")
}

fn plural(n: usize, s: &str, p: &str) -> String { format!("{n} {}", if n == 1 { s } else { p }) }

fn has_alternate_scc_path(adj: &[HashSet<usize>], start: usize, target: usize) -> bool {
    let (mut q, mut vis) = (VecDeque::new(), vec![false; adj.len()]);
    vis[start] = true;
    for &nbr in &adj[start] { if nbr != target && !vis[nbr] { vis[nbr] = true; q.push_back(nbr); } }
    while let Some(cur) = q.pop_front() {
        if cur == target { return true; }
        for &nbr in &adj[cur] { if !vis[nbr] { vis[nbr] = true; q.push_back(nbr); } }
    }
    false
}

fn classify_subsystem_role(sub: &str, lang: &str, in_d: usize, out_d: usize, int_e: usize, has_code: bool) -> (&'static str, &'static str, String, bool) {
    let l = sub.to_ascii_lowercase();
    let is_docs = matches!(l.as_str(), "docs" | "doc" | "skills") || l.starts_with("docs/") || l.starts_with("skills/") || (!has_code && lang == "markdown");
    let is_infra = matches!(l.as_str(), "root" | "scripts" | "infra" | "deploy") || [".devcontainer", "devcontainer", ".github"].iter().any(|p| l.starts_with(p))
        || (!has_code && matches!(lang, "cargo_toml" | "package_json" | "json" | "yaml" | "toml" | "dockerfile" | "bash"));
    let is_ui = ["viewer", "frontend", "web"].iter().any(|k| l.contains(k)) || l == "ui" || l.ends_with("/ui") || lang == "tsx";

    if in_d == 0 && out_d == 0 {
        return if int_e > 0 {
            ("standalone", "standalone", format!("Self-contained subsystem ({}, 0 static imports to other subsystems).", plural(int_e, "internal connection", "internal connections")), true)
        } else if is_ui && has_code {
            ("standalone", "standalone", "Standalone UI/frontend subsystem — 0 static code imports to backend crates (connects via build/runtime assets).".into(), true)
        } else if is_docs {
            ("docs", "docs_assets", "Documentation or static skills/assets — outside the static code import graph.".into(), true)
        } else if is_infra {
            ("infra", "infra_config", "Build, packaging, or environment configuration — invoked by tooling rather than code imports.".into(), true)
        } else {
            ("unlinked", "unlinked", "No static imports or calls detected — may be loaded dynamically, an entry script, or standalone code.".into(), true)
        };
    }
    if in_d == 0 && out_d > 0 { ("entry", "entrypoint", format!("Entrypoint — depends on {} with no upstream callers.", plural(out_d, "subsystem", "subsystems")), false) }
    else if out_d == 0 && in_d >= 2 { ("shared", "shared_foundation", format!("Shared foundation — depended on by {}.", plural(in_d, "subsystem", "subsystems")), false) }
    else if is_ui { ("ui", "connected", format!("UI/frontend subsystem — {in_d} upstream, {out_d} downstream."), false) }
    else { ("core", "connected", format!("Core subsystem — {}, {}.", plural(in_d, "upstream dependent", "upstream dependents"), plural(out_d, "downstream dependency", "downstream dependencies")), false) }
}

/// Builds a bounded hierarchical payload enriched with a deterministic 4-stage human projection
/// (cross-subsystem channel filter, multi-kind/bidirectional merging, SCC + transitive reduction,
/// role & dock classification) while leaving SQLite untouched for AI agents.
pub fn build_viewer_payload(store: &SkellyStore, identity: &ProjectIdentity, persistence_mode: &str, max_files: usize) -> Result<ViewerPayload> {
    let (raw_nodes, raw_edges) = store.export_viewer_subgraph(max_files.max(1))?;
    let annotations = store.load_indexed_annotations()?;
    let file_count = store.file_count()?;
    let scale_tier = ScaleTier::from_file_count(file_count);

    let (mut sym_to_file, mut file_syms, mut file_shorts) = (HashMap::new(), HashMap::<String, Vec<String>>::new(), HashMap::<String, Vec<(bool, f64, String)>>::new());
    let (mut file_nodes, mut raw_channels) = (Vec::new(), Vec::new());
    for n in &raw_nodes {
        match n.kind.as_str() {
            "file" => file_nodes.push(n),
            "data_channel" if ["chan:event:", "chan:shader:", "chan:env:"].iter().any(|p| n.id.starts_with(p)) => raw_channels.push(n),
            "type" | "callable" => {
                let fid = format!("file:{}", n.path);
                sym_to_file.insert(n.id.clone(), fid.clone());
                let short = n.name.rsplit("::").next().unwrap_or(&n.name).to_string();
                let is_boilerplate = matches!(short.as_str(), "new" | "default" | "constructor" | "as_ref" | "fmt" | "drop" | "clone" | "from" | "into" | "eq" | "hash" | "main");
                if !is_boilerplate {
                    let se = file_shorts.entry(fid.clone()).or_default();
                    if !se.iter().any(|(_, _, s)| s == &short) {
                        se.push((n.kind == "type", n.rank_score, short));
                    }
                }
                let e = file_syms.entry(fid).or_default();
                if e.len() < 24 { e.push(if !n.signature.is_empty() && n.signature.len() <= 72 { n.signature.clone() } else { format!("{}: {}", n.kind, n.name) }); }
            }
            _ => {}
        }
    }
    let file_shorts: HashMap<String, Vec<String>> = file_shorts.into_iter().map(|(k, mut v)| {
        v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.total_cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));
        (k, v.into_iter().take(4).map(|(_, _, s)| s).collect())
    }).collect();
    file_nodes.sort_by(|a, b| {
        let a_test = a.is_test || is_test_entity(&a.path, "file", "");
        let b_test = b.is_test || is_test_entity(&b.path, "file", "");
        a_test.cmp(&b_test)
            .then_with(|| b.rank_score.total_cmp(&a.rank_score))
            .then_with(|| a.path.cmp(&b.path))
    });
    file_nodes.truncate(max_files.max(1));

    let (mut file_to_sub, mut sub_rank_cnt, mut sub_langs, mut sub_syms, mut included) = (
        HashMap::with_capacity(file_nodes.len()), BTreeMap::<String, (f64, usize)>::new(),
        HashMap::<String, HashMap<String, usize>>::new(), HashMap::<String, Vec<String>>::new(), HashSet::new(),
    );
    for f in &file_nodes {
        let sub = if f.subsystem.is_empty() { "root".into() } else { f.subsystem.clone() };
        let sub_id = format!("sub:{sub}");
        file_to_sub.insert(f.id.clone(), sub_id.clone());
        included.insert(f.id.clone()); included.insert(sub_id);
        let e = sub_rank_cnt.entry(sub.clone()).or_insert((0.0, 0));
        e.0 = e.0.max(f.rank_score); e.1 += 1;
        *sub_langs.entry(sub.clone()).or_default().entry(f.language.clone()).or_default() += 1;
        if let Some(shorts) = file_shorts.get(&f.id) {
            let ss = sub_syms.entry(sub).or_default();
            for s in shorts { if ss.len() < 3 && !ss.contains(s) { ss.push(s.clone()); } }
        }
    }

    // Stage 1: Keep only cross-subsystem DataChannels (>= 2 distinct subsystems)
    let mut chan_subs: HashMap<&str, HashSet<&str>> = HashMap::new();
    let resolve_end = |id: &str, inc: &HashSet<String>| -> Option<String> {
        if inc.contains(id) { Some(id.into()) } else { sym_to_file.get(id).filter(|f| inc.contains(*f)).cloned() }
    };
    for e in raw_edges.iter().filter(|e| e.kind != "contains") {
        if e.dst_id.starts_with("chan:")
            && let Some(sub) = resolve_end(&e.src_id, &included).and_then(|sf| file_to_sub.get(&sf))
        {
            chan_subs.entry(&e.dst_id).or_default().insert(sub.as_str());
        }
        if e.src_id.starts_with("chan:")
            && let Some(sub) = resolve_end(&e.dst_id, &included).and_then(|df| file_to_sub.get(&df))
        {
            chan_subs.entry(&e.src_id).or_default().insert(sub.as_str());
        }
    }
    let mut kept_channels: Vec<_> = raw_channels.into_iter().filter(|c| chan_subs.get(c.id.as_str()).is_some_and(|s| s.len() >= 2)).collect();
    kept_channels.sort_by(|a, b| a.id.cmp(&b.id));
    kept_channels.truncate(40);
    for ch in &kept_channels { included.insert(ch.id.clone()); }

    let test_files: HashSet<String> = file_nodes.iter()
        .filter(|f| f.is_test || is_test_entity(&f.path, "file", ""))
        .map(|f| f.id.clone()).collect();

    let mut agg_edges: BTreeMap<(String, String, String), (String, usize)> = BTreeMap::new();
    for e in raw_edges.iter().filter(|e| e.kind != "contains") {
        let (Some(src), Some(dst)) = (resolve_end(&e.src_id, &included), resolve_end(&e.dst_id, &included)) else { continue };
        if src != dst { agg_edges.entry((src, dst, e.kind.clone())).or_insert((e.confidence.clone(), 0)).1 += 1; }
    }
    let edges_out: Vec<ViewerEdge> = agg_edges.into_iter().enumerate().map(|(i, ((source, target, kind), (confidence, weight)))| {
        let is_dev_or_test = test_files.contains(&source)
            || (kind == "configures" && source.starts_with("file:") && target.starts_with("file:"));
        let layer = if is_dev_or_test && edge_layer(&kind) == "backbone" { "detail" } else { edge_layer(&kind) };
        ViewerEdge { id: format!("ve_{i}"), source, target, layer: layer.into(), kind, confidence, weight }
    }).collect();

    // Stage 2: Lift to subsystem pairs, count internal edges, merge multi-kind & bidirectional
    let (mut sub_internal, mut pair_kinds, mut backbone_dir, mut chan_pairs) = (
        HashMap::<String, usize>::new(),
        BTreeMap::<(String, String), BTreeMap<String, usize>>::new(),
        BTreeMap::<(String, String), usize>::new(),
        BTreeMap::<(String, String, String), usize>::new(),
    );
    let (mut file_in, mut file_out) = (HashMap::<String, usize>::new(), HashMap::<String, usize>::new());
    for e in &edges_out {
        if e.layer == "backbone" { *file_out.entry(e.source.clone()).or_default() += 1; *file_in.entry(e.target.clone()).or_default() += 1; }
        if e.source.starts_with("chan:") || e.target.starts_with("chan:") {
            let s = if e.source.starts_with("chan:") { Some(e.source.clone()) } else { file_to_sub.get(&e.source).cloned() };
            let d = if e.target.starts_with("chan:") { Some(e.target.clone()) } else { file_to_sub.get(&e.target).cloned() };
            if let (Some(se), Some(de)) = (s, d) && se != de {
                *chan_pairs.entry((se, de, e.kind.clone())).or_default() += e.weight.max(1);
            }
            continue;
        }
        if let (Some(ss), Some(ds)) = (file_to_sub.get(&e.source), file_to_sub.get(&e.target)) {
            if ss == ds { *sub_internal.entry(ss.clone()).or_default() += 1; }
            else {
                *pair_kinds.entry((ss.clone(), ds.clone())).or_default().entry(e.kind.clone()).or_default() += e.weight.max(1);
                if e.layer == "backbone" {
                    *backbone_dir.entry((ss.clone(), ds.clone())).or_default() += e.weight.max(1);
                }
            }
        }
    }

    // Stage 3: SCC Condensation + Transitive Reduction on backbone subsystem DAG
    let sub_ids: Vec<String> = sub_rank_cnt.keys().map(|s| format!("sub:{s}")).collect();
    let sub_to_idx: HashMap<&str, usize> = sub_ids.iter().enumerate().map(|(i, id)| (id.as_str(), i)).collect();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); sub_ids.len()];
    for (u, v) in backbone_dir.keys() {
        if let (Some(&ui), Some(&vi)) = (sub_to_idx.get(u.as_str()), sub_to_idx.get(v.as_str())) {
            adj[ui].push(vi);
        }
    }
    let sccs = tarjan_scc_indices(sub_ids.len(), &adj);
    let mut node_to_scc = HashMap::with_capacity(sub_ids.len());
    for (sid, comp) in sccs.iter().enumerate() {
        for &ni in comp {
            node_to_scc.insert(sub_ids[ni].clone(), sid);
        }
    }
    let mut scc_adj = vec![HashSet::new(); sccs.len()];
    let (mut sub_in, mut sub_out) = (HashMap::<String, usize>::new(), HashMap::<String, usize>::new());
    for (u, v) in backbone_dir.keys() {
        *sub_out.entry(u.clone()).or_default() += 1; *sub_in.entry(v.clone()).or_default() += 1;
        if let (Some(&su), Some(&sv)) = (node_to_scc.get(u), node_to_scc.get(v)) && su != sv {
            scc_adj[su].insert(sv);
        }
    }

    let (mut overview_edges, mut handled) = (Vec::new(), HashSet::new());
    for ((u, v), &w_uv) in &backbone_dir {
        let canon = if u <= v { (u.clone(), v.clone()) } else { (v.clone(), u.clone()) };
        if !handled.insert(canon) { continue; }
        let w_vu = backbone_dir.get(&(v.clone(), u.clone())).copied().unwrap_or(0);
        let (src, dst, weight, rev_w, bidir) = if w_vu > 0 {
            if w_uv > w_vu || (w_uv == w_vu && u <= v) { (u.clone(), v.clone(), w_uv, w_vu, true) } else { (v.clone(), u.clone(), w_vu, w_uv, true) }
        } else { (u.clone(), v.clone(), w_uv, 0, false) };

        let mut bd = BTreeMap::<String, usize>::new();
        for pair in [(src.clone(), dst.clone()), (dst.clone(), src.clone())] {
            if pair.0 == dst && !bidir { continue; }
            if let Some(km) = pair_kinds.get(&pair) { for (k, c) in km { *bd.entry(k.clone()).or_default() += *c; } }
        }
        let primary_kind = ["imports", "implements", "extends"].iter().find(|k| bd.contains_key(**k)).copied().unwrap_or("configures").to_string();
        let (su, sv) = (node_to_scc.get(&src).copied().unwrap_or(0), node_to_scc.get(&dst).copied().unwrap_or(1));
        let in_cycle = su == sv;
        overview_edges.push(OverviewEdge {
            id: format!("oe_{}", overview_edges.len()), source: src, target: dst, layer: "backbone".into(),
            primary_kind, weight, reverse_weight: rev_w, bidirectional: bidir, in_cycle,
            transitive: !in_cycle && has_alternate_scc_path(&scc_adj, su, sv),
            kinds_breakdown: bd.into_iter().collect(),
        });
    }
    for ((u, v), km) in &pair_kinds {
        if backbone_dir.contains_key(&(u.clone(), v.clone())) || backbone_dir.contains_key(&(v.clone(), u.clone())) { continue; }
        let w: usize = km.values().sum();
        if w > 0 {
            overview_edges.push(OverviewEdge {
                id: format!("oe_{}", overview_edges.len()), source: u.clone(), target: v.clone(), layer: "detail".into(),
                primary_kind: "calls".into(), weight: w, reverse_weight: 0, bidirectional: false, in_cycle: false, transitive: false,
                kinds_breakdown: km.iter().map(|(k, c)| (k.clone(), *c)).collect(),
            });
        }
    }
    for ((s, d, k), w) in chan_pairs {
        overview_edges.push(OverviewEdge {
            id: format!("oe_{}", overview_edges.len()), source: s, target: d, layer: "channel".into(), primary_kind: k.clone(),
            weight: w, reverse_weight: 0, bidirectional: false, in_cycle: false, transitive: false, kinds_breakdown: vec![(k, w)],
        });
    }

    // Stage 4: Role, Connectivity Status, Subtitle, Dock & Shared-Hub classification
    let (mut nodes_out, mut connected_subs) = (Vec::new(), 0usize);
    for (sub, &(rank, count)) in &sub_rank_cnt {
        let sub_id = format!("sub:{sub}");
        let (in_d, out_d, int_e) = (sub_in.get(&sub_id).copied().unwrap_or(0), sub_out.get(&sub_id).copied().unwrap_or(0), sub_internal.get(&sub_id).copied().unwrap_or(0));
        if in_d > 0 || out_d > 0 { connected_subs += 1; }
        let lmap = sub_langs.get(sub);
        let has_code = lmap.is_some_and(|m| m.keys().any(|l| is_code_lang(l)));
        let dom_lang = lmap.and_then(|m| m.iter().max_by(|(l1, c1), (l2, c2)| is_code_lang(l1).cmp(&is_code_lang(l2)).then_with(|| c1.cmp(c2)).then_with(|| l2.cmp(l1))).map(|(l, _)| l.clone())).unwrap_or_else(|| "code".into());
        let (role, status, note, in_dock) = classify_subsystem_role(sub, &dom_lang, in_d, out_d, int_e, has_code);
        let ann = annotations.get(&sub_id).or_else(|| annotations.get(&format!("dir:{sub}"))).or_else(|| annotations.get(&format!("dir:{sub}/src"))).or_else(|| annotations.get(sub));
        let subtitle = ann.map(|a| a.summary.chars().take(48).collect())
            .or_else(|| sub_syms.get(sub).filter(|v| !v.is_empty()).map(|s| format!("{} · {}", pretty_lang(&dom_lang), s.iter().take(2).cloned().collect::<Vec<_>>().join(", "))))
            .unwrap_or_else(|| format!("{} · {}", pretty_lang(&dom_lang), plural(count, "file", "files")));

        nodes_out.push(ViewerNode {
            id: sub_id, parent: None, label: sub.clone(), kind: "subsystem".into(), path: format!("{sub} ({count} files)"),
            subsystem: sub.clone(), language: dom_lang, subtitle, role: role.into(), connectivity_status: status.into(),
            connectivity_note: note, in_dock, file_count: count, in_degree: in_d, out_degree: out_d, internal_edges: int_e,
            rank_score: rank, symbols: Vec::new(), annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(), invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.is_some_and(|a| a.stale),
        });
    }
    let shared_hubs: Vec<String> = if connected_subs >= 5 {
        nodes_out.iter().filter(|n| n.kind == "subsystem" && !n.in_dock && n.out_degree == 0 && n.in_degree * 100 >= connected_subs * 60).map(|n| n.id.clone()).collect()
    } else { Vec::new() };

    for f in &file_nodes {
        let sub = if f.subsystem.is_empty() { "root".into() } else { f.subsystem.clone() };
        let ann = annotations.get(&f.id).or_else(|| annotations.get(&f.path));
        let (in_d, out_d) = (file_in.get(&f.id).copied().unwrap_or(0), file_out.get(&f.id).copied().unwrap_or(0));
        let subtitle = ann.map(|a| a.summary.chars().take(48).collect())
            .or_else(|| file_shorts.get(&f.id).filter(|v| !v.is_empty()).map(|s| format!("{} · {}", pretty_lang(&f.language), s.iter().take(2).cloned().collect::<Vec<_>>().join(", "))))
            .unwrap_or_else(|| pretty_lang(&f.language).into());
        nodes_out.push(ViewerNode {
            id: f.id.clone(), parent: Some(format!("sub:{sub}")), label: f.name.clone(), kind: "file".into(), path: f.path.clone(),
            subsystem: sub, language: f.language.clone(), subtitle,
            role: if is_code_lang(&f.language) { "core" } else if f.language == "markdown" { "docs" } else { "infra" }.into(),
            connectivity_status: if in_d > 0 || out_d > 0 { "connected" } else { "unlinked" }.into(),
            connectivity_note: if in_d > 0 || out_d > 0 { format!("{in_d} incoming, {out_d} outgoing static dependency edges.") } else { "No direct file-level import edges in this view.".into() },
            in_dock: false, file_count: 1, in_degree: in_d, out_degree: out_d, internal_edges: 0, rank_score: f.rank_score,
            symbols: file_syms.remove(&f.id).unwrap_or_default(), annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(), invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.is_some_and(|a| a.stale),
        });
    }
    for ch in kept_channels {
        let ann = annotations.get(&ch.id);
        let touched = chan_subs.get(ch.id.as_str()).map(HashSet::len).unwrap_or(0);
        nodes_out.push(ViewerNode {
            id: ch.id.clone(), parent: None, label: ch.name.clone(), kind: "data_channel".into(), path: ch.path.clone(),
            subsystem: ch.subsystem.clone(), language: "channel".into(), subtitle: format!("Cross-subsystem · {touched} subsystems"),
            role: "channel".into(), connectivity_status: "connected".into(),
            connectivity_note: format!("Shared channel bridging {touched} distinct subsystems."),
            in_dock: false, file_count: 0, in_degree: touched, out_degree: 0, internal_edges: 0, rank_score: ch.rank_score,
            symbols: Vec::new(), annotation: ann.map(|a| a.summary.clone()),
            tags: ann.map(|a| a.tags.clone()).unwrap_or_default(), invariants: ann.map(|a| a.invariants.clone()).unwrap_or_default(),
            stale: ann.is_some_and(|a| a.stale),
        });
    }

    // Bound file-level edges serialized into HTML payload so massive repos stay fast & compact (< ~1.5 MB).
    let (mut bb_ch_edges, mut detail_edges): (Vec<ViewerEdge>, Vec<ViewerEdge>) =
        edges_out.into_iter().partition(|e| e.layer != "detail");
    if bb_ch_edges.len() > 2000 {
        bb_ch_edges.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.id.cmp(&b.id)));
        bb_ch_edges.truncate(2000);
    }
    if detail_edges.len() > 1500 {
        detail_edges.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.id.cmp(&b.id)));
        detail_edges.truncate(1500);
    }
    bb_ch_edges.extend(detail_edges);

    let root_name_raw = identity.worktree_root.file_name().and_then(|n| n.to_str()).unwrap_or(&identity.project_id);
    let root_name = sanitize_untrusted_text(&redact_sensitive(root_name_raw));
    // Defense-in-depth output redaction + Unicode sanitization before HTML/Mermaid serialization
    for n in &mut nodes_out {
        n.label = sanitize_untrusted_text(&redact_sensitive(&n.label));
        n.subtitle = sanitize_untrusted_text(&redact_sensitive(&n.subtitle));
        n.path = sanitize_untrusted_text(&redact_sensitive(&n.path));
        if let Some(ref mut a) = n.annotation {
            *a = sanitize_untrusted_text(&redact_sensitive(a));
        }
        for s in &mut n.symbols { *s = sanitize_untrusted_text(&redact_sensitive(s)); }
        for t in &mut n.tags { *t = sanitize_untrusted_text(&redact_sensitive(t)); }
        for inv in &mut n.invariants { *inv = sanitize_untrusted_text(&redact_sensitive(inv)); }
    }
    Ok(ViewerPayload {
        project_id: identity.project_id.clone(), root_name, scale_tier: scale_tier.as_str().into(),
        persistence_mode: persistence_mode.into(), file_count, total_nodes: raw_nodes.len(), total_edges: raw_edges.len(),
        auto_promote_files: connected_subs <= 1 && sub_internal.values().sum::<usize>() > 0,
        shared_hubs, nodes: nodes_out, edges: bb_ch_edges, overview_edges,
    })
}

fn sanitize_mermaid_label(raw: &str) -> String {
    raw.chars().map(|c| if matches!(c, '"'|'\''|'`'|'<'|'>'|'['|']'|'{'|'}'|'('|')'|'|'|';'|'\n'|'\r') { ' ' } else { c })
        .collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(44).collect()
}

pub fn render_mermaid(payload: &ViewerPayload, max_nodes: usize) -> String {
    let cap = max_nodes.clamp(1, MAX_MERMAID_NODES);
    let dock_count = payload.nodes.iter().filter(|n| n.kind == "subsystem" && n.in_dock).count();
    let mut top: Vec<&ViewerNode> = payload.nodes.iter().filter(|n| (n.kind == "subsystem" && !n.in_dock) || n.kind == "data_channel").collect();
    if top.is_empty() { top = payload.nodes.iter().filter(|n| n.kind == "subsystem").collect(); }
    top.sort_by(|a, b| (b.kind == "subsystem").cmp(&(a.kind == "subsystem")).then_with(|| b.rank_score.total_cmp(&a.rank_score)).then_with(|| a.id.cmp(&b.id)));
    let omitted = top.len().saturating_sub(cap);
    top.truncate(cap);

    let (mut aliases, mut out) = (HashMap::new(), String::from("flowchart TD\n"));
    for (i, n) in top.iter().enumerate() {
        let a = format!("N{i}");
        let lbl = sanitize_mermaid_label(&n.label);
        let line = if n.kind == "data_channel" { format!("  {a}{{\"{lbl}\"}}\n") } else { format!("  {a}[\"{lbl}\"]\n") };
        if out.len() + line.len() < MAX_MERMAID_BYTES - 256 {
            out.push_str(&line);
            aliases.insert(n.id.as_str(), a);
        }
    }
    let has_direct = payload.overview_edges.iter().any(|e| e.layer == "backbone" && !e.transitive);
    let mut edges: Vec<&OverviewEdge> = payload.overview_edges.iter()
        .filter(|e| {
            aliases.contains_key(e.source.as_str())
                && aliases.contains_key(e.target.as_str())
                && ((e.layer == "backbone" && (!has_direct || !e.transitive)) || e.layer == "channel")
        })
        .collect();
    edges.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.source.cmp(&b.source)).then_with(|| a.target.cmp(&b.target)));

    for e in edges.into_iter().take(MAX_MERMAID_EDGES) {
        let (sa, da) = (&aliases[e.source.as_str()], &aliases[e.target.as_str()]);
        let line = if e.bidirectional { format!("  {sa} <-->|\"{} / {}\"| {da}\n", e.weight, e.reverse_weight) }
            else if e.weight > 1 { format!("  {sa} -->|\"{} refs\"| {da}\n", e.weight) }
            else { format!("  {sa} --> {da}\n") };
        if out.len() + line.len() > MAX_MERMAID_BYTES - 128 { break; }
        out.push_str(&line);
    }
    if omitted > 0 {
        let c = format!("  %% +{omitted} lower-rank subsystems omitted to stay readable\n");
        if out.len() + c.len() <= MAX_MERMAID_BYTES { out.push_str(&c); }
    }
    if dock_count > 0 && !top.iter().all(|n| n.in_dock) {
        let c = format!("  %% +{dock_count} standalone/config/docs subsystems omitted from backbone diagram\n");
        if out.len() + c.len() <= MAX_MERMAID_BYTES { out.push_str(&c); }
    }
    out
}

fn escape_json_for_script_tag(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 32);
    let mut last = 0;
    for (i, ch) in json.char_indices() {
        let rep = match ch {
            '<' => "\\u003c", '>' => "\\u003e", '&' => "\\u0026",
            '\u{2028}' => "\\u2028", '\u{2029}' => "\\u2029", _ => continue,
        };
        out.push_str(&json[last..i]);
        out.push_str(rep);
        last = i + ch.len_utf8();
    }
    out.push_str(&json[last..]);
    out
}

fn viewer_assets() -> Result<&'static (String, String)> {
    if let Some(cached) = VIEWER_ASSETS.get() {
        return Ok(cached);
    }
    let js = gunzip_to_string(VIEWER_JS_GZ)?;
    let css = gunzip_to_string(VIEWER_CSS_GZ)?;
    Ok(VIEWER_ASSETS.get_or_init(|| (js, css)))
}

/// Strict CSP policy for `<meta http-equiv="Content-Security-Policy">` in offline `view.html`.
pub fn viewer_csp_meta_value() -> Result<String> {
    let js_hash = VIEWER_JS_SHA256_B64.trim();
    Ok(format!(
        "default-src 'none'; script-src 'sha256-{js_hash}'; worker-src blob:; child-src blob:; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none';"
    ))
}

/// Strict HTTP `Content-Security-Policy` header for `skellycode view --serve` (adds `frame-ancestors 'none'`).
pub fn viewer_csp_http_header() -> Result<String> {
    Ok(format!("{} frame-ancestors 'none';", viewer_csp_meta_value()?))
}

pub fn render_html(payload: &ViewerPayload) -> Result<String> {
    let (js, css) = viewer_assets()?;
    let csp_meta = viewer_csp_meta_value()?;
    let worker_b64 = ELK_WORKER_B64.get_or_init(|| base64_encode(ELK_WORKER_GZ));
    let safe_json = escape_json_for_script_tag(&serde_json::to_string(payload)?);
    let title = payload.root_name.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");

    Ok(format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp_meta}">
<link rel="icon" href="data:,"><title>SkellyCode — {title}</title><style>{css}</style>
</head>
<body>
<header class="topbar">
  <div class="brand"><span class="brand-dot" aria-hidden="true"></span><span id="proj-title">{title}</span><span class="pill" id="proj-meta"></span></div>
  <div class="search-wrap"><input id="search-input" type="search" placeholder="Search subsystems, files, symbols (Ctrl+K)..." autocomplete="off"><div id="search-results"></div></div>
  <div class="controls">
    <div class="ctl-group" role="group" aria-label="Granularity"><button class="btn active" id="btn-collapse">Subsystems</button><button class="btn" id="btn-expand">Files</button></div>
    <div class="ctl-group" role="group" aria-label="Layers"><button class="btn" id="btn-transitive">Transitive</button><button class="btn" id="btn-calls">Calls</button><button class="btn" id="btn-channels">Channels</button></div>
    <button class="btn standalone-btn" id="btn-dir">Flow: TB ↕</button><button class="btn standalone-btn" id="btn-fit">Fit</button><button class="btn standalone-btn" id="btn-theme">Light</button>
  </div>
</header>
<main class="stage-wrap">
  <div class="canvas-banner" id="canvas-banner"></div>
  <div id="loading-overlay"><span class="spinner"></span><span>Routing orthogonal architecture layout…</span></div>
  <svg id="canvas-svg" aria-label="SkellyCode architecture diagram">
    <defs>
      <marker id="arrow-default" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#64748b"/></marker>
      <marker id="arrow-transitive" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 1 2 L 9 5 L 1 8 z" fill="#475569"/></marker>
      <marker id="arrow-in" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#38bdf8"/></marker>
      <marker id="arrow-out" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#f59e0b"/></marker>
      <marker id="arrow-cycle" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#f472b6"/></marker>
      <marker id="arrow-cycle-start" viewBox="0 0 10 10" refX="1.5" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 9 1.5 L 1 5 L 9 8.5 z" fill="#f472b6"/></marker>
      <marker id="arrow-channel" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#eab308"/></marker>
    </defs>
    <g id="svg-viewport"><g id="svg-compounds"></g><g id="svg-edges"></g><g id="svg-nodes"></g></g>
  </svg>
  <aside id="inspector" aria-label="Node Inspector"></aside>
  <div class="hint-bar">Hover to spotlight · Click to inspect &amp; isolate trail · Double-click subsystem to expand · Scroll/pinch to zoom</div>
  <div class="legend-wrap">
    <div id="legend-popover" role="dialog" aria-label="Diagram Legend">
      <div class="leg-title"><span>Map Legend</span><span style="color:var(--muted);font-weight:400;">Deterministic</span></div>
      <div class="leg-rule"><strong>A → B</strong> means <em>A depends on B</em></div>
      <div class="leg-sec"><div class="leg-sec-h">Focus Highlighting</div>
        <div class="leg-row"><span class="leg-swatch" style="background:var(--upstream)"></span>Upstream (who uses this)</div>
        <div class="leg-row"><span class="leg-swatch" style="background:var(--downstream)"></span>Downstream (what this uses)</div>
        <div class="leg-row"><span class="leg-swatch" style="background:var(--cycle)"></span>Mutual cycle (A ⇄ B)</div>
        <div class="leg-row"><span class="leg-swatch" style="border-top:2px dashed var(--edge-transitive);background:transparent;"></span>Transitive shortcut (folded by default)</div>
        <div class="leg-row"><span class="leg-swatch" style="border-top:2px dashed var(--channel);background:transparent;"></span>Cross-subsystem channel</div>
      </div>
      <div class="leg-sec"><div class="leg-sec-h">Card Roles</div>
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
  <div class="dock-bar" id="dock-bar"><div class="dock-bar-title"><span id="dock-title">Standalone, Config &amp; Docs</span><span style="font-weight:400;color:var(--muted);font-size:11px;">(0 static cross-subsystem imports · click any item for explanation)</span></div><span style="font-size:11px;">Toggle ▾</span></div>
  <div class="dock-body" id="dock-body"></div>
</section>
<div id="edge-tooltip" role="tooltip"></div>
<script id="skellycode-data" type="application/json">{safe_json}</script>
<script id="skellycode-elk-worker-gz" type="application/octet-stream">{worker_b64}</script>
<script>{js}</script>
</body>
</html>
"##
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use skellycode_core::{Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord, SemanticAnnotation, resolve_project_identity};

    fn mk_file_pair(path: &str, lang: &str, sub: &str, rank: f64) -> (FileRecord, NodeRecord) {
        let name = path.rsplit('/').next().unwrap_or(path);
        (
            FileRecord { path: path.into(), language: lang.into(), content_hash: format!("h_{path}"), size_bytes: 50, line_count: 5, mtime_secs: 0 },
            NodeRecord::simple(format!("file:{path}"), NodeKind::File, name, path, lang, format!("h_{path}"), rank, sub),
        )
    }

    fn mk_edge(s: &str, d: &str, k: EdgeKind) -> EdgeRecord {
        EdgeRecord::new(s, d, k, Confidence::ResolvedAst, "")
    }

    fn make_test_store(subsystems: usize, files_per_sub: usize) -> (tempfile::TempDir, SkellyStore, ProjectIdentity) {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("graph.db")).unwrap();
        let (mut files, mut nodes, mut edges) = (Vec::new(), Vec::new(), Vec::new());
        for s in 0..subsystems {
            let sub = if s == 0 { "sub(0)[special]\"quote\"".into() } else { format!("sub_{s:02}") };
            for f in 0..files_per_sub {
                let path = format!("{sub}/file_{f}.rs");
                let (fr, nr) = mk_file_pair(&path, "rust", &sub, 1.0 / (1.0 + s as f64));
                let sym_id = format!("sym:{path}#fn_{f}");
                let mut sym = NodeRecord::simple(&sym_id, NodeKind::Callable, format!("fn_{f}"), &path, "rust", &fr.content_hash, 0.5, &sub);
                sym.signature = format!("pub fn fn_{f}()");
                files.push(fr); nodes.push(nr); nodes.push(sym);
                edges.push(mk_edge(&format!("file:{path}"), &sym_id, EdgeKind::Contains));
                if s + 1 < subsystems && f == 0 {
                    edges.push(mk_edge(&format!("file:{path}"), &format!("file:sub_{:02}/file_0.rs", s + 1), EdgeKind::Imports));
                }
            }
        }
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();
        store.sync_annotations(&[SemanticAnnotation {
            target_id: "file:sub_01/file_0.rs".into(), source_layer: "solo".into(),
            summary: "Handles grass </script><script>alert(1)</script> safely".into(), tags: vec!["pasto".into()],
            invariants: vec!["must not break html".into()], content_hash: "h_sub_01/file_0.rs".into(),
            lamport: 1, machine_id: "m1".into(), updated_at: "2026-11-29T00:00:00Z".into(), stale: false,
        }]).unwrap();
        (tmp, store, id)
    }

    #[test]
    fn mermaid_enforces_vertical_td_caps_and_sanitizes_labels() {
        let (_t, store, id) = make_test_store(40, 2);
        let m = render_mermaid(&build_viewer_payload(&store, &id, "solo", 500).unwrap(), 35);
        assert!(m.starts_with("flowchart TD\n") && m.len() <= MAX_MERMAID_BYTES && !m.contains("quote\"\""));
        assert!(m.lines().filter(|l| l.trim_start().starts_with('N') && l.contains("[\"")).count() <= MAX_MERMAID_NODES);
        assert!(m.lines().filter(|l| l.contains("-->")).count() <= MAX_MERMAID_EDGES);
    }

    #[test]
    fn viewer_payload_builds_hierarchy_and_attaches_annotations() {
        let (_t, store, id) = make_test_store(3, 2);
        let p = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        assert!(p.nodes.iter().any(|n| n.kind == "subsystem") && p.nodes.iter().any(|n| n.kind == "file" && n.parent.is_some()));
        let ann = p.nodes.iter().find(|n| n.id == "file:sub_01/file_0.rs").unwrap();
        assert!(ann.annotation.as_deref().unwrap_or("").contains("Handles grass") && ann.tags == vec!["pasto"] && !ann.symbols.is_empty() && !p.edges.is_empty());
    }

    #[test]
    fn render_html_escapes_script_injection_and_is_mobile_touch_ready() {
        let (_t, store, id) = make_test_store(3, 2);
        let html = render_html(&build_viewer_payload(&store, &id, "solo", 100).unwrap()).unwrap();
        assert!(html.contains("<!DOCTYPE html>") && html.contains("100dvh") && (html.contains("touch-action:none") || html.contains("touch-action: none")));
        assert!(!html.contains("</script><script>alert(1)</script>") && html.contains("\\u003c/script\\u003e"));
    }

    #[test]
    fn render_html_includes_strict_csp_and_zero_new_function() {
        let (_t, store, id) = make_test_store(2, 1);
        let html = render_html(&build_viewer_payload(&store, &id, "solo", 100).unwrap()).unwrap();
        assert!(html.contains("http-equiv=\"Content-Security-Policy\""), "missing CSP meta tag");
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("script-src 'sha256-"));
        assert!(html.contains("worker-src blob:"));
        assert!(!html.contains("unsafe-eval"));
        assert!(!html.contains("new Function"), "viewer JS bundle must not contain new Function()");
    }

    #[test]
    fn projection_applies_transitive_reduction_preserves_cycles_and_merges_bidirectional() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let (mut files, mut nodes) = (Vec::new(), Vec::new());
        for s in ["sub_a", "sub_b", "sub_c", "sub_d", "sub_e"] {
            let (f, n) = mk_file_pair(&format!("{s}/lib.rs"), "rust", s, 0.8);
            files.push(f); nodes.push(n);
        }
        let edges = vec![
            mk_edge("file:sub_a/lib.rs", "file:sub_b/lib.rs", EdgeKind::Imports),
            mk_edge("file:sub_a/lib.rs", "file:sub_b/lib.rs", EdgeKind::Calls),
            mk_edge("file:sub_b/lib.rs", "file:sub_c/lib.rs", EdgeKind::Imports),
            mk_edge("file:sub_a/lib.rs", "file:sub_c/lib.rs", EdgeKind::Imports),
            mk_edge("file:sub_d/lib.rs", "file:sub_e/lib.rs", EdgeKind::Imports),
            mk_edge("file:sub_e/lib.rs", "file:sub_d/lib.rs", EdgeKind::Imports),
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();
        let p = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        let ab = p.overview_edges.iter().find(|e| e.source == "sub:sub_a" && e.target == "sub:sub_b" && e.layer == "backbone").unwrap();
        assert!(!ab.transitive && ab.kinds_breakdown.iter().any(|(k, _)| k == "imports") && ab.kinds_breakdown.iter().any(|(k, _)| k == "calls"));
        assert!(p.overview_edges.iter().find(|e| e.source == "sub:sub_a" && e.target == "sub:sub_c" && e.layer == "backbone").unwrap().transitive);
        let cyc: Vec<_> = p.overview_edges.iter().filter(|e| e.layer == "backbone" && ((e.source == "sub:sub_d" && e.target == "sub:sub_e") || (e.source == "sub:sub_e" && e.target == "sub:sub_d"))).collect();
        assert_eq!(cyc.len(), 1); assert!(cyc[0].bidirectional && cyc[0].in_cycle && !cyc[0].transitive);
    }

    #[test]
    fn projection_filters_single_subsystem_channels_and_classifies_dock_roles() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let specs = [
            ("crates/cli/src/main.rs", "rust", "crates/cli", 0.9), ("crates/svc/src/lib.rs", "rust", "crates/svc", 0.8),
            ("crates/core/src/lib.rs", "rust", "crates/core", 0.95), ("viewer/src/a.js", "javascript", "viewer", 0.5),
            ("viewer/src/b.js", "javascript", "viewer", 0.5), ("skills/SKILL.md", "markdown", "skills", 0.2),
            (".devcontainer/devcontainer.json", "json", ".devcontainer", 0.2),
        ];
        let (files, mut nodes): (Vec<_>, Vec<_>) = specs.into_iter().map(|(p, l, s, r)| mk_file_pair(p, l, s, r)).unzip();
        nodes.push(NodeRecord::simple("chan:event:click", NodeKind::DataChannel, "event:click", "channel/event/click", "channel", "", 0.7, "channel/event"));
        nodes.push(NodeRecord::simple("chan:event:sync", NodeKind::DataChannel, "event:sync", "channel/event/sync", "channel", "", 0.7, "channel/event"));
        let edges = vec![
            mk_edge("file:crates/cli/src/main.rs", "file:crates/svc/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:crates/cli/src/main.rs", "file:crates/core/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:crates/svc/src/lib.rs", "file:crates/core/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:viewer/src/a.js", "file:viewer/src/b.js", EdgeKind::Imports),
            mk_edge("file:viewer/src/a.js", "chan:event:click", EdgeKind::Subscribes),
            mk_edge("file:crates/cli/src/main.rs", "chan:event:sync", EdgeKind::Emits),
            mk_edge("file:crates/svc/src/lib.rs", "chan:event:sync", EdgeKind::Subscribes),
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();
        let p = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        assert!(!p.nodes.iter().any(|n| n.id == "chan:event:click") && p.nodes.iter().any(|n| n.id == "chan:event:sync"));
        let find = |id: &str| p.nodes.iter().find(|n| n.id == id).unwrap();
        assert_eq!((find("sub:crates/cli").role.as_str(), find("sub:crates/cli").in_dock), ("entry", false));
        assert_eq!((find("sub:crates/core").role.as_str(), find("sub:crates/core").in_dock), ("shared", false));
        assert_eq!((find("sub:viewer").role.as_str(), find("sub:viewer").in_dock, find("sub:viewer").internal_edges), ("standalone", true, 1));
        assert_eq!((find("sub:skills").role.as_str(), find("sub:skills").in_dock), ("docs", true));
        assert_eq!((find("sub:.devcontainer").role.as_str(), find("sub:.devcontainer").in_dock), ("infra", true));
        let m = render_mermaid(&p, 25);
        assert!(!m.contains(".devcontainer") && !m.contains("\"skills\""));
    }

    #[test]
    fn projection_auto_promotes_files_for_single_subsystem_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let (f1, n1) = mk_file_pair("src/main.rs", "rust", "src", 0.9);
        let (f2, n2) = mk_file_pair("src/app.rs", "rust", "src", 0.8);
        store.apply_incremental_update(&id, &[], &[f1, f2], &[n1, n2], &[mk_edge("file:src/main.rs", "file:src/app.rs", EdgeKind::Imports)]).unwrap();
        assert!(build_viewer_payload(&store, &id, "solo", 100).unwrap().auto_promote_files);
    }

    #[test]
    fn excludes_dev_dependencies_and_test_files_from_production_backbone() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let specs = [
            ("crates/cli/src/main.rs", "rust", "crates/cli", 0.9),
            ("crates/graph/Cargo.toml", "cargo_toml", "crates/graph", 0.7),
            ("crates/graph/src/lib.rs", "rust", "crates/graph", 0.8),
            ("crates/graph/tests/bridge_test.rs", "rust", "crates/graph", 0.2),
            ("crates/parse/src/lib.rs", "rust", "crates/parse", 0.8),
            ("crates/core/src/lib.rs", "rust", "crates/core", 0.95),
        ];
        let (files, nodes): (Vec<_>, Vec<_>) = specs.into_iter().map(|(p, l, s, r)| mk_file_pair(p, l, s, r)).unzip();
        let edges = vec![
            mk_edge("file:crates/cli/src/main.rs", "file:crates/graph/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:crates/cli/src/main.rs", "file:crates/parse/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:crates/cli/src/main.rs", "file:crates/core/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:crates/graph/src/lib.rs", "file:crates/core/src/lib.rs", EdgeKind::Imports),
            mk_edge("file:crates/parse/src/lib.rs", "file:crates/core/src/lib.rs", EdgeKind::Imports),
            // dev-dependency + test-only import from graph -> parse
            mk_edge("file:crates/graph/Cargo.toml", "file:crates/parse/src/lib.rs", EdgeKind::Configures),
            mk_edge("file:crates/graph/tests/bridge_test.rs", "file:crates/parse/src/lib.rs", EdgeKind::Imports),
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();
        let p = build_viewer_payload(&store, &id, "solo", 100).unwrap();
        assert!(!p.overview_edges.iter().any(|e| e.source == "sub:crates/graph" && e.target == "sub:crates/parse" && e.layer == "backbone"));
        let cli_parse = p.overview_edges.iter().find(|e| e.source == "sub:crates/cli" && e.target == "sub:crates/parse" && e.layer == "backbone").unwrap();
        assert!(!cli_parse.transitive, "cli -> parse must not be hidden by dev-dependency graph -> parse");
    }

    #[test]
    fn viewer_payload_prioritizes_prod_files_over_tests_under_max_files_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let (f1, mut n1) = mk_file_pair("tests/huge_test.rs", "rust", "tests", 0.99);
        n1.is_test = true;
        let (f2, n2) = mk_file_pair("src/core.rs", "rust", "src", 0.2);
        store.apply_incremental_update(&id, &[], &[f1, f2], &[n1, n2], &[]).unwrap();
        let p = build_viewer_payload(&store, &id, "solo", 1).unwrap();
        assert!(p.nodes.iter().any(|n| n.id == "file:src/core.rs"));
        assert!(!p.nodes.iter().any(|n| n.id == "file:tests/huge_test.rs"));
    }
}

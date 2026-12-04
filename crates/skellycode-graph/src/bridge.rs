use crate::analytics::TransientGraph;
use anyhow::Result;
use skellycode_core::{
    SkellyStore, Confidence, EdgeKind, NodeKind, frame_untrusted_output, sanitize_inline_untrusted,
};
use petgraph::Direction;
use petgraph::graph::{EdgeIndex, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedSummary { pub id: String, pub name: String, pub path: String, pub start_line: u32 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeHop {
    pub node_id: String, pub name: String, pub kind: String, pub path: String, pub start_line: u32,
    pub via_edge: Option<String>, pub confidence: Option<String>, pub direction: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgePath { pub total_cost: f64, pub hops: Vec<BridgeHop> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubstrate {
    pub node_id: String, pub name: String, pub kind: String, pub path: String,
    pub dist_from: f64, pub dist_to: f64, pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeReport {
    pub from_queries: Vec<String>, pub to_queries: Vec<String>, pub from_seeds: Vec<SeedSummary>,
    pub to_seeds: Vec<SeedSummary>, pub direct_paths: Vec<BridgePath>,
    pub shared_substrates: Vec<SharedSubstrate>, pub has_uncertain_edges: bool,
}

#[derive(Debug, Clone, Copy)]
struct QueueState { cost: f64, hops: usize, node: NodeIndex }
impl PartialEq for QueueState { fn eq(&self, o: &Self) -> bool { self.cost.to_bits() == o.cost.to_bits() && self.node == o.node } }
impl Eq for QueueState {}
impl Ord for QueueState { fn cmp(&self, o: &Self) -> Ordering { o.cost.total_cmp(&self.cost).then_with(|| o.hops.cmp(&self.hops)) } }
impl PartialOrd for QueueState { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }

#[derive(Clone, Copy)]
struct PrevEdge { prev: NodeIndex, edge: EdgeIndex, direction: &'static str }

#[inline]
fn edge_base_cost(kind: EdgeKind, forward: bool) -> f64 {
    let base = match kind {
        EdgeKind::Contains => 0.25,
        EdgeKind::Emits | EdgeKind::Subscribes | EdgeKind::ReadsWrites | EdgeKind::Configures => 0.70,
        EdgeKind::Calls | EdgeKind::Implements | EdgeKind::Extends => 1.00,
        EdgeKind::Imports => 1.20,
    };
    base + if forward { 0.0 } else { 0.25 }
}

/// Zero-allocation dense-array hub-damped Dijkstra over an in-memory `TransientGraph`.
fn run_dijkstra(tg: &TransientGraph, deg_penalties: &[f64], seeds: &[NodeIndex], max_hops: usize, prefer_forward: bool) -> (Vec<f64>, Vec<Option<PrevEdge>>, Vec<NodeIndex>) {
    let n = tg.graph.node_count();
    let (mut dist, mut prev, mut heap, mut touched) = (vec![f64::INFINITY; n], vec![None; n], BinaryHeap::with_capacity(64), Vec::with_capacity(64));
    for &s in seeds {
        if dist[s.index()].is_infinite() {
            dist[s.index()] = 0.0;
            touched.push(s);
            heap.push(QueueState { cost: 0.0, hops: 0, node: s });
        }
    }
    while let Some(QueueState { cost, hops, node }) = heap.pop() {
        if cost > dist[node.index()] || hops >= max_hops { continue; }
        for (dir, fwd, arrow) in [(Direction::Outgoing, prefer_forward, "->"), (Direction::Incoming, !prefer_forward, "<-")] {
            for e in tg.graph.edges_directed(node, dir) {
                let next = if dir == Direction::Outgoing { e.target() } else { e.source() };
                let ni = next.index();
                let nc = cost + edge_base_cost(e.weight().kind, fwd) + deg_penalties[ni];
                if nc < dist[ni] {
                    if dist[ni].is_infinite() { touched.push(next); }
                    dist[ni] = nc;
                    prev[ni] = Some(PrevEdge { prev: node, edge: e.id(), direction: arrow });
                    heap.push(QueueState { cost: nc, hops: hops + 1, node: next });
                }
            }
        }
    }
    (dist, prev, touched)
}

fn resolve_seeds(store: &SkellyStore, tg: &TransientGraph, queries: &[String], per_q: usize) -> Result<(Vec<NodeIndex>, Vec<SeedSummary>)> {
    let (mut idxs, mut sums, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    let mut add = |id: &str| -> bool {
        let Some(&idx) = tg.id_to_idx.get(id) else { return false; };
        if !seen.insert(idx) { return false; }
        let n = &tg.graph[idx];
        idxs.push(idx);
        sums.push(SeedSummary { id: n.id.clone(), name: n.name.clone(), path: n.path.clone(), start_line: n.start_line });
        true
    };
    for q in queries {
        if let Some((exact_id, _, _)) = store.resolve_entity_id(q)? { add(&exact_id); }
        let hits = store.search(q, None, None, per_q + 4)?;
        let has_code = hits.iter().any(|h| matches!(h.kind.as_str(), "file" | "type" | "callable"));
        let has_prod = hits.iter().any(|h| tg.id_to_idx.get(&h.id).is_some_and(|&i| !tg.graph[i].is_test));
        let mut added = 0;
        for h in hits {
            if (has_code && h.kind == "data_channel") || added >= per_q { continue; }
            if has_prod && tg.id_to_idx.get(&h.id).is_some_and(|&i| tg.graph[i].is_test) { continue; }
            if add(&h.id) { added += 1; }
        }
    }
    // If production seeds exist, drop any test-only seeds so bridge anchors stay on production code.
    if idxs.iter().any(|&i| !tg.graph[i].is_test) {
        let mut prod_idxs = Vec::with_capacity(idxs.len());
        let mut prod_sums = Vec::with_capacity(sums.len());
        for (idx, sum) in idxs.into_iter().zip(sums) {
            if !tg.graph[idx].is_test { prod_idxs.push(idx); prod_sums.push(sum); }
        }
        idxs = prod_idxs;
        sums = prod_sums;
    }
    Ok((idxs, sums))
}

fn reconstruct_path(tg: &TransientGraph, prev: &[Option<PrevEdge>], target: NodeIndex, total_cost: f64) -> (BridgePath, bool) {
    let (mut chain, mut cur, mut uncertain) = (Vec::new(), target, false);
    for _ in 0..33 {
        let pe = prev[cur.index()];
        if let Some(p) = pe {
            let conf = tg.graph[p.edge].confidence;
            if !matches!(conf, Confidence::ResolvedAst | Confidence::ExactScip) { uncertain = true; }
        }
        chain.push((cur, pe));
        match pe { Some(p) => cur = p.prev, None => break }
    }
    chain.reverse();
    let hops = chain.into_iter().map(|(idx, pe)| {
        let n = &tg.graph[idx];
        BridgeHop {
            node_id: n.id.clone(), name: n.name.clone(), kind: n.kind.as_str().into(), path: n.path.clone(), start_line: n.start_line,
            via_edge: pe.map(|p| tg.graph[p.edge].kind.as_str().into()),
            confidence: pe.map(|p| tg.graph[p.edge].confidence.as_str().into()),
            direction: pe.map(|p| p.direction.into()),
        }
    }).collect();
    (BridgePath { total_cost, hops }, uncertain)
}

pub fn find_bridge_with_graph(store: &SkellyStore, tg: &TransientGraph, from_q: &[String], to_q: &[String], max_hops: usize, max_paths: usize) -> Result<BridgeReport> {
    let (from_idxs, from_seeds) = resolve_seeds(store, tg, from_q, 4)?;
    let (to_idxs, to_seeds) = resolve_seeds(store, tg, to_q, 4)?;
    if from_idxs.is_empty() || to_idxs.is_empty() {
        return Ok(BridgeReport {
            from_queries: from_q.to_vec(), to_queries: to_q.to_vec(), from_seeds, to_seeds,
            direct_paths: Vec::new(), shared_substrates: Vec::new(), has_uncertain_edges: false,
        });
    }
    // Exclude overlapping seeds (e.g. shared search token hitting both anchors) when distinct anchors exist,
    // so we surface genuine multi-hop paths instead of trivial 0-hop self-matches.
    let fset_all: HashSet<_> = from_idxs.iter().copied().collect();
    let tset_all: HashSet<_> = to_idxs.iter().copied().collect();
    let from_distinct: Vec<NodeIndex> = from_idxs.iter().copied().filter(|n| !tset_all.contains(n)).collect();
    let to_distinct: Vec<NodeIndex> = to_idxs.iter().copied().filter(|n| !fset_all.contains(n)).collect();
    let active_from: &[NodeIndex] = if !from_distinct.is_empty() && !to_distinct.is_empty() { &from_distinct } else { &from_idxs };
    let active_to: &[NodeIndex] = if !from_distinct.is_empty() && !to_distinct.is_empty() { &to_distinct } else { &to_idxs };

    let hops = max_hops.clamp(1, 8);
    let deg_penalties: Vec<f64> = tg.in_degrees.iter().map(|&d| 0.65 * (1.0 + d as f64).ln()).collect();
    let (dist_from, prev_from, touched_from) = run_dijkstra(tg, &deg_penalties, active_from, hops, true);
    let (dist_to, _, _) = run_dijkstra(tg, &deg_penalties, active_to, hops, false);

    let mut reached: Vec<(NodeIndex, f64)> = active_to.iter()
        .filter_map(|&t| { let c = dist_from[t.index()]; c.is_finite().then_some((t, c)) })
        .collect();
    let has_non_trivial = reached.iter().any(|(_, c)| *c > 0.0);
    if has_non_trivial { reached.retain(|(_, c)| *c > 0.0); }
    reached.sort_unstable_by(|a, b| a.1.total_cmp(&b.1));
    let (mut direct_paths, mut has_uncertain_edges) = (Vec::new(), false);
    for (t, cost) in reached.into_iter().take(max_paths.max(1)) {
        let (p, u) = reconstruct_path(tg, &prev_from, t, cost);
        has_uncertain_edges |= u;
        direct_paths.push(p);
    }

    let (fset, tset): (HashSet<_>, HashSet<_>) = (active_from.iter().copied().collect(), active_to.iter().copied().collect());
    let mut substrates: Vec<SharedSubstrate> = touched_from.into_iter()
        .filter(|n| !fset.contains(n) && !tset.contains(n) && tg.in_degrees[n.index()] < 50 && dist_to[n.index()].is_finite())
        .map(|node| {
            let (df, dt, n) = (dist_from[node.index()], dist_to[node.index()], &tg.graph[node]);
            let reason = match n.kind {
                NodeKind::DataChannel => "shared event/shader/config channel",
                NodeKind::File => "shared module/file",
                NodeKind::Type => "shared type/component",
                NodeKind::Callable => "shared tick/dispatcher function",
                _ => "shared graph node",
            };
            SharedSubstrate { node_id: n.id.clone(), name: n.name.clone(), kind: n.kind.as_str().into(), path: n.path.clone(), dist_from: df, dist_to: dt, reason: reason.into() }
        }).collect();
    substrates.sort_unstable_by(|a, b| (a.dist_from + a.dist_to).total_cmp(&(b.dist_from + b.dist_to)));
    substrates.truncate(5);

    if direct_paths.is_empty() && substrates.is_empty() {
        if let (Some(fs), Some(ts)) = (from_seeds.first(), to_seeds.first()) {
            let common: Vec<&str> = fs.path.split('/').zip(ts.path.split('/')).take_while(|(a, b)| a == b).map(|(a, _)| a).collect();
            let anc = if common.is_empty() { ".".into() } else { common.join("/") };
            substrates.push(SharedSubstrate {
                node_id: format!("dir:{anc}"), name: anc.clone(), kind: "directory".into(), path: anc,
                dist_from: 0.0, dist_to: 0.0, reason: "no direct link yet — nearest common parent module for new wiring".into(),
            });
        }
    }
    Ok(BridgeReport { from_queries: from_q.to_vec(), to_queries: to_q.to_vec(), from_seeds, to_seeds, direct_paths, shared_substrates: substrates, has_uncertain_edges })
}

pub fn find_bridge(store: &SkellyStore, from_q: &[String], to_q: &[String], max_hops: usize, max_paths: usize) -> Result<BridgeReport> {
    let tg = TransientGraph::load_from_store(store)?;
    find_bridge_with_graph(store, &tg, from_q, to_q, max_hops, max_paths)
}

pub fn format_bridge_compact(r: &BridgeReport, token_budget: usize) -> String {
    let cap = token_budget.saturating_mul(4).max(500);
    let fq: Vec<String> = r.from_queries.iter().map(|q| sanitize_inline_untrusted(q)).collect();
    let tq: Vec<String> = r.to_queries.iter().map(|q| sanitize_inline_untrusted(q)).collect();
    let mut header = format!("BRIDGE [{}] <-> [{}]\n", fq.join(", "), tq.join(", "));
    if r.has_uncertain_edges { header.push_str("! note: includes heuristic/event edges (verify dynamically)\n"); }
    let mut body = String::from("anchors:\n");
    for (lbl, seeds) in [("A", &r.from_seeds), ("B", &r.to_seeds)] {
        for s in seeds.iter().take(3) {
            body.push_str(&format!("  {lbl}: {} ({}:{})\n", sanitize_inline_untrusted(&s.name), sanitize_inline_untrusted(&s.path), s.start_line));
        }
    }
    if r.direct_paths.is_empty() {
        body.push_str("paths: none (disconnected subsystems — see shared substrates)\n");
    } else {
        body.push_str(&format!("paths ({}):\n", r.direct_paths.len()));
        for (idx, p) in r.direct_paths.iter().enumerate() {
            let mut blk = format!("  #{idx} (cost {:.2}):\n", p.total_cost);
            for h in &p.hops {
                let hp = sanitize_inline_untrusted(&h.path);
                let hn = sanitize_inline_untrusted(&h.name);
                let loc = if h.start_line > 0 { format!("{hp}:{}", h.start_line) } else { hp };
                match (&h.via_edge, &h.direction, &h.confidence) {
                    (Some(ek), Some(d), Some(c)) => blk.push_str(&format!("    {d} [{ek}|{c}] {hn} ({loc})\n")),
                    _ => blk.push_str(&format!("    * {hn} ({loc})\n")),
                }
            }
            if header.len() + body.len() + blk.len() + 180 > cap { body.push_str("  ... (remaining paths omitted by token budget)\n"); break; }
            body.push_str(&blk);
        }
    }
    if !r.shared_substrates.is_empty() && header.len() + body.len() + 260 < cap {
        body.push_str("shared_substrates:\n");
        for sub in r.shared_substrates.iter().take(4) {
            let line = format!(
                "  ~ [{}] {} ({}) — {}\n",
                sub.kind,
                sanitize_inline_untrusted(&sub.name),
                sanitize_inline_untrusted(&sub.path),
                sanitize_inline_untrusted(&sub.reason)
            );
            if header.len() + body.len() + line.len() + 180 > cap { break; }
            body.push_str(&line);
        }
    }
    frame_untrusted_output(&header, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skellycode_core::{Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord, resolve_project_identity};

    #[test]
    fn avoids_trivial_zero_cost_self_paths_when_anchors_share_a_token() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let files = vec![
            FileRecord { path: "src/api.rs".into(), language: "rust".into(), content_hash: "h1".into(), size_bytes: 50, line_count: 5, mtime_secs: 0 },
            FileRecord { path: "src/fts.rs".into(), language: "rust".into(), content_hash: "h2".into(), size_bytes: 50, line_count: 5, mtime_secs: 0 },
        ];
        let nodes = vec![
            NodeRecord::simple("file:src/api.rs", NodeKind::File, "api.rs", "src/api.rs", "rust", "h1", 0.7, "src"),
            NodeRecord::simple("sym:src/api.rs#skelly_search", NodeKind::Callable, "skelly_search", "src/api.rs", "rust", "h1", 0.7, "src"),
            NodeRecord::simple("sym:src/api.rs#SearchHit", NodeKind::Type, "SearchHit", "src/api.rs", "rust", "h1", 0.7, "src"),
            NodeRecord::simple("file:src/fts.rs", NodeKind::File, "fts.rs", "src/fts.rs", "rust", "h2", 0.7, "src"),
            NodeRecord::simple("sym:src/fts.rs#search_fts", NodeKind::Callable, "search_fts", "src/fts.rs", "rust", "h2", 0.7, "src"),
        ];
        let edges = vec![
            EdgeRecord::new("sym:src/api.rs#skelly_search", "sym:src/fts.rs#search_fts", EdgeKind::Calls, Confidence::HeuristicName, "search_fts"),
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();

        let rep = find_bridge(&store, &["skelly_search".into()], &["search_fts".into()], 4, 5).unwrap();
        assert!(!rep.direct_paths.is_empty());
        assert!(rep.direct_paths.iter().all(|p| p.total_cost > 0.0 && p.hops.len() >= 2));
    }

    #[test]
    fn find_bridge_prefers_production_anchors_over_test_symbols() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let files = vec![
            FileRecord { path: "compiler/parse/mod.rs".into(), language: "rust".into(), content_hash: "h1".into(), size_bytes: 50, line_count: 5, mtime_secs: 0 },
            FileRecord { path: "tests/ui/parser_test.rs".into(), language: "rust".into(), content_hash: "h2".into(), size_bytes: 50, line_count: 5, mtime_secs: 0 },
            FileRecord { path: "compiler/codegen/cx.rs".into(), language: "rust".into(), content_hash: "h3".into(), size_bytes: 50, line_count: 5, mtime_secs: 0 },
        ];
        let mut prod_p = NodeRecord::simple("sym:compiler/parse/mod.rs#Parser", NodeKind::Type, "Parser", "compiler/parse/mod.rs", "rust", "h1", 0.001, "compiler/parse");
        prod_p.is_public = true;
        let mut test_p = NodeRecord::simple("sym:tests/ui/parser_test.rs#Parser", NodeKind::Type, "Parser", "tests/ui/parser_test.rs", "rust", "h2", 0.9, "tests");
        test_p.is_test = true;
        let mut cx = NodeRecord::simple("sym:compiler/codegen/cx.rs#CodegenCx", NodeKind::Type, "CodegenCx", "compiler/codegen/cx.rs", "rust", "h3", 0.5, "compiler/codegen");
        cx.is_public = true;
        let nodes = vec![
            NodeRecord::simple("file:compiler/parse/mod.rs", NodeKind::File, "mod.rs", "compiler/parse/mod.rs", "rust", "h1", 0.5, "compiler/parse"),
            prod_p,
            NodeRecord::simple("file:tests/ui/parser_test.rs", NodeKind::File, "parser_test.rs", "tests/ui/parser_test.rs", "rust", "h2", 0.5, "tests"),
            test_p,
            NodeRecord::simple("file:compiler/codegen/cx.rs", NodeKind::File, "cx.rs", "compiler/codegen/cx.rs", "rust", "h3", 0.5, "compiler/codegen"),
            cx,
        ];
        let edges = vec![
            EdgeRecord::new("sym:compiler/parse/mod.rs#Parser", "sym:compiler/codegen/cx.rs#CodegenCx", EdgeKind::Calls, Confidence::ResolvedAst, ""),
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();

        let rep = find_bridge(&store, &["Parser".into()], &["CodegenCx".into()], 4, 5).unwrap();
        assert!(!rep.from_seeds.is_empty());
        assert_eq!(rep.from_seeds[0].path, "compiler/parse/mod.rs", "test anchor hijacked bridge: {:?}", rep.from_seeds);
    }
}

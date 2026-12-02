use crate::analytics::TransientGraph;
use anyhow::Result;
use codeatlas_core::AtlasStore;
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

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

#[derive(Debug, Clone)]
struct QueueState { cost: f64, hops: usize, node: NodeIndex }
impl PartialEq for QueueState { fn eq(&self, o: &Self) -> bool { self.cost.to_bits() == o.cost.to_bits() && self.node == o.node } }
impl Eq for QueueState {}
impl Ord for QueueState { fn cmp(&self, o: &Self) -> Ordering { o.cost.total_cmp(&self.cost).then_with(|| o.hops.cmp(&self.hops)) } }
impl PartialOrd for QueueState { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }

struct PrevEdge { prev: NodeIndex, edge_kind: String, confidence: String, direction: &'static str }

fn edge_step_cost(kind: &str, forward: bool, dst_in_degree: u32) -> f64 {
    let base = match kind {
        "contains" => 0.25, "emits" | "subscribes" | "reads_writes" | "configures" => 0.70,
        "calls" | "implements" | "extends" => 1.00, "imports" => 1.20, _ => 1.50,
    };
    base + if forward { 0.0 } else { 0.25 } + 0.65 * (1.0 + dst_in_degree as f64).ln()
}

fn run_dijkstra(tg: &TransientGraph, seeds: &[NodeIndex], max_hops: usize, prefer_forward: bool) -> (HashMap<NodeIndex, f64>, HashMap<NodeIndex, PrevEdge>) {
    let (mut dist, mut prev, mut heap) = (HashMap::new(), HashMap::new(), BinaryHeap::new());
    for &s in seeds { dist.insert(s, 0.0); heap.push(QueueState { cost: 0.0, hops: 0, node: s }); }
    while let Some(QueueState { cost, hops, node }) = heap.pop() {
        if cost > dist.get(&node).copied().unwrap_or(f64::INFINITY) || hops >= max_hops { continue; }
        for (dir, fwd, arrow) in [(Direction::Outgoing, prefer_forward, "->"), (Direction::Incoming, !prefer_forward, "<-")] {
            for e in tg.graph.edges_directed(node, dir) {
                let next = if dir == Direction::Outgoing { e.target() } else { e.source() };
                let nc = cost + edge_step_cost(&e.weight().kind, fwd, tg.in_degrees[next.index()]);
                if nc < dist.get(&next).copied().unwrap_or(f64::INFINITY) {
                    dist.insert(next, nc);
                    prev.insert(next, PrevEdge { prev: node, edge_kind: e.weight().kind.clone(), confidence: e.weight().confidence.clone(), direction: arrow });
                    heap.push(QueueState { cost: nc, hops: hops + 1, node: next });
                }
            }
        }
    }
    (dist, prev)
}

fn resolve_seeds(store: &AtlasStore, tg: &TransientGraph, queries: &[String], per_q: usize) -> Result<(Vec<NodeIndex>, Vec<SeedSummary>)> {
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
        let hits = store.search(q, None, None, per_q + 2)?;
        let has_code = hits.iter().any(|h| matches!(h.kind.as_str(), "file" | "type" | "callable"));
        let mut added = 0;
        for h in hits {
            if (has_code && h.kind == "data_channel") || added >= per_q { continue; }
            if add(&h.id) { added += 1; }
        }
    }
    Ok((idxs, sums))
}

fn reconstruct_path(tg: &TransientGraph, prev: &HashMap<NodeIndex, PrevEdge>, target: NodeIndex, total_cost: f64) -> (BridgePath, bool) {
    let (mut chain, mut cur, mut uncertain) = (Vec::new(), target, false);
    for _ in 0..33 {
        let pe = prev.get(&cur);
        if pe.is_some_and(|p| p.confidence != "resolved_ast" && p.confidence != "exact_scip") { uncertain = true; }
        chain.push((cur, pe));
        match pe { Some(p) => cur = p.prev, None => break }
    }
    chain.reverse();
    let hops = chain.into_iter().map(|(idx, pe)| {
        let n = &tg.graph[idx];
        BridgeHop {
            node_id: n.id.clone(), name: n.name.clone(), kind: n.kind.clone(), path: n.path.clone(), start_line: n.start_line,
            via_edge: pe.map(|p| p.edge_kind.clone()), confidence: pe.map(|p| p.confidence.clone()), direction: pe.map(|p| p.direction.into()),
        }
    }).collect();
    (BridgePath { total_cost, hops }, uncertain)
}

pub fn find_bridge(store: &AtlasStore, from_q: &[String], to_q: &[String], max_hops: usize, max_paths: usize) -> Result<BridgeReport> {
    let tg = TransientGraph::load_from_store(store)?;
    let (from_idxs, from_seeds) = resolve_seeds(store, &tg, from_q, 4)?;
    let (to_idxs, to_seeds) = resolve_seeds(store, &tg, to_q, 4)?;
    if from_idxs.is_empty() || to_idxs.is_empty() {
        return Ok(BridgeReport {
            from_queries: from_q.to_vec(), to_queries: to_q.to_vec(), from_seeds, to_seeds,
            direct_paths: Vec::new(), shared_substrates: Vec::new(), has_uncertain_edges: false,
        });
    }
    let hops = max_hops.clamp(1, 8);
    let (dist_from, prev_from) = run_dijkstra(&tg, &from_idxs, hops, true);
    let (dist_to, _) = run_dijkstra(&tg, &to_idxs, hops, false);

    let mut reached: Vec<(NodeIndex, f64)> = to_idxs.iter().filter_map(|&t| dist_from.get(&t).map(|&c| (t, c))).collect();
    reached.sort_by(|a, b| a.1.total_cmp(&b.1));
    let (mut direct_paths, mut has_uncertain_edges) = (Vec::new(), false);
    for (t, cost) in reached.into_iter().take(max_paths.max(1)) {
        let (p, u) = reconstruct_path(&tg, &prev_from, t, cost);
        has_uncertain_edges |= u;
        direct_paths.push(p);
    }

    let (fset, tset): (HashSet<_>, HashSet<_>) = (from_idxs.into_iter().collect(), to_idxs.into_iter().collect());
    let mut substrates: Vec<SharedSubstrate> = dist_from.iter()
        .filter(|(n, _)| !fset.contains(n) && !tset.contains(n) && tg.in_degrees[n.index()] < 50)
        .filter_map(|(&node, &df)| dist_to.get(&node).map(|&dt| {
            let n = &tg.graph[node];
            let reason = match n.kind.as_str() {
                "data_channel" => "shared event/shader/config channel",
                "file" => "shared module/file",
                "type" => "shared type/component",
                "callable" => "shared tick/dispatcher function",
                _ => "shared graph node",
            };
            SharedSubstrate { node_id: n.id.clone(), name: n.name.clone(), kind: n.kind.clone(), path: n.path.clone(), dist_from: df, dist_to: dt, reason: reason.into() }
        })).collect();
    substrates.sort_by(|a, b| (a.dist_from + a.dist_to).total_cmp(&(b.dist_from + b.dist_to)));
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

pub fn format_bridge_compact(r: &BridgeReport, token_budget: usize) -> String {
    let cap = token_budget.saturating_mul(4).max(500);
    let mut out = format!("BRIDGE [{}] <-> [{}]\n", r.from_queries.join(", "), r.to_queries.join(", "));
    if r.has_uncertain_edges { out.push_str("! note: includes heuristic/event edges (verify dynamically)\n"); }
    out.push_str("anchors:\n");
    for (lbl, seeds) in [("A", &r.from_seeds), ("B", &r.to_seeds)] {
        for s in seeds.iter().take(3) { out.push_str(&format!("  {lbl}: {} ({}:{})\n", s.name, s.path, s.start_line)); }
    }
    if r.direct_paths.is_empty() {
        out.push_str("paths: none (disconnected subsystems — see shared substrates)\n");
    } else {
        out.push_str(&format!("paths ({}):\n", r.direct_paths.len()));
        for (idx, p) in r.direct_paths.iter().enumerate() {
            let mut blk = format!("  #{idx} (cost {:.2}):\n", p.total_cost);
            for h in &p.hops {
                let loc = if h.start_line > 0 { format!("{}:{}", h.path, h.start_line) } else { h.path.clone() };
                match (&h.via_edge, &h.direction, &h.confidence) {
                    (Some(ek), Some(d), Some(c)) => blk.push_str(&format!("    {d} [{ek}|{c}] {} ({loc})\n", h.name)),
                    _ => blk.push_str(&format!("    * {} ({loc})\n", h.name)),
                }
            }
            if out.len() + blk.len() > cap { out.push_str("  ... (remaining paths omitted by token budget)\n"); break; }
            out.push_str(&blk);
        }
    }
    if !r.shared_substrates.is_empty() && out.len() + 80 < cap {
        out.push_str("shared_substrates:\n");
        for sub in r.shared_substrates.iter().take(4) {
            let line = format!("  ~ [{}] {} ({}) — {}\n", sub.kind, sub.name, sub.path, sub.reason);
            if out.len() + line.len() > cap { break; }
            out.push_str(&line);
        }
    }
    out
}

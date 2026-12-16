use crate::analytics::TransientGraph;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use skellycode_core::{
    CompactEdge, Confidence, EdgeKind, NodeKind, SkellyStore, frame_untrusted_output,
    sanitize_inline_untrusted,
};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedSummary {
    pub id: String,
    pub name: String,
    pub path: String,
    pub start_line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeHop {
    pub node_id: String,
    pub name: String,
    pub kind: String,
    pub path: String,
    pub start_line: u32,
    pub via_edge: Option<String>,
    pub confidence: Option<String>,
    pub direction: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgePath {
    pub total_cost: f64,
    pub hops: Vec<BridgeHop>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubstrate {
    pub node_id: String,
    pub name: String,
    pub kind: String,
    pub path: String,
    pub dist_from: f64,
    pub dist_to: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeReport {
    pub from_queries: Vec<String>,
    pub to_queries: Vec<String>,
    pub from_seeds: Vec<SeedSummary>,
    pub to_seeds: Vec<SeedSummary>,
    pub direct_paths: Vec<BridgePath>,
    pub shared_substrates: Vec<SharedSubstrate>,
    pub has_uncertain_edges: bool,
}

#[derive(Debug, Clone, Copy)]
struct QueueState {
    cost: f64,
    hops: usize,
    node: u32,
}
impl PartialEq for QueueState {
    fn eq(&self, o: &Self) -> bool {
        self.cost.to_bits() == o.cost.to_bits() && self.hops == o.hops && self.node == o.node
    }
}
impl Eq for QueueState {}
impl Ord for QueueState {
    fn cmp(&self, o: &Self) -> Ordering {
        o.cost
            .total_cmp(&self.cost)
            .then_with(|| o.hops.cmp(&self.hops))
            .then_with(|| o.node.cmp(&self.node))
    }
}
impl PartialOrd for QueueState {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

#[derive(Clone, Copy)]
struct PrevEdge {
    prev: u32,
    edge: CompactEdge,
    forward: bool,
}

#[inline]
fn edge_base_cost(kind: EdgeKind, forward: bool) -> f64 {
    let base = match kind {
        EdgeKind::Contains => 0.25,
        EdgeKind::Emits | EdgeKind::Subscribes | EdgeKind::ReadsWrites | EdgeKind::Configures => {
            0.70
        }
        EdgeKind::Calls | EdgeKind::Implements | EdgeKind::Extends => 1.00,
        EdgeKind::Imports => 1.20,
    };
    base + if forward { 0.0 } else { 0.25 }
}

/// Graphs at or below this node count use flat dense arrays directly (<= 32 KiB for `dist`),
/// avoiding hashing overhead on small and medium repositories.
const DENSE_NODE_THRESHOLD: usize = 4_096;

/// Adaptive distance table for bounded Dijkstra:
/// - Small graphs (`n <= DENSE_NODE_THRESHOLD`): dense `Vec<f64>` (L1-resident, zero hashing).
/// - Large graphs (`n > DENSE_NODE_THRESHOLD`): starts sparse (`HashMap<u32, f64>`) to avoid
///   multi-megabyte full-graph allocations per query, promoting to dense if the frontier grows large.
enum DistTable {
    Dense(Vec<f64>),
    Sparse {
        map: HashMap<u32, f64>,
        node_count: usize,
        promote_at: usize,
    },
}

impl DistTable {
    fn new(node_count: usize) -> Self {
        if node_count <= DENSE_NODE_THRESHOLD {
            Self::Dense(vec![f64::INFINITY; node_count])
        } else {
            let promote_at = (node_count / 8).clamp(DENSE_NODE_THRESHOLD, 32_768);
            Self::Sparse {
                map: HashMap::with_capacity(128),
                node_count,
                promote_at,
            }
        }
    }

    #[inline]
    fn get(&self, idx: u32) -> f64 {
        match self {
            Self::Dense(v) => v.get(idx as usize).copied().unwrap_or(f64::INFINITY),
            Self::Sparse { map, .. } => map.get(&idx).copied().unwrap_or(f64::INFINITY),
        }
    }

    /// Relax distance for `idx`. Returns `(updated, was_unvisited)`.
    #[inline]
    fn relax(&mut self, idx: u32, new_cost: f64) -> (bool, bool) {
        match self {
            Self::Dense(v) => {
                let Some(slot) = v.get_mut(idx as usize) else {
                    return (false, false);
                };
                if new_cost < *slot {
                    let was_inf = slot.is_infinite();
                    *slot = new_cost;
                    (true, was_inf)
                } else {
                    (false, false)
                }
            }
            Self::Sparse {
                map,
                node_count,
                promote_at,
            } => {
                if (idx as usize) >= *node_count {
                    return (false, false);
                }
                match map.get_mut(&idx) {
                    Some(slot) => {
                        if new_cost < *slot {
                            *slot = new_cost;
                            (true, false)
                        } else {
                            (false, false)
                        }
                    }
                    None => {
                        if !new_cost.is_finite() {
                            return (false, false);
                        }
                        map.insert(idx, new_cost);
                        if map.len() >= *promote_at {
                            let mut dense = vec![f64::INFINITY; *node_count];
                            for (&k, &val) in map.iter() {
                                dense[k as usize] = val;
                            }
                            *self = Self::Dense(dense);
                        }
                        (true, true)
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn is_dense(&self) -> bool {
        matches!(self, Self::Dense(_))
    }
}

/// Adaptive predecessor table paired with `DistTable`.
enum PrevTable {
    Empty,
    Dense(Vec<Option<PrevEdge>>),
    Sparse {
        map: HashMap<u32, PrevEdge>,
        node_count: usize,
        promote_at: usize,
    },
}

impl PrevTable {
    fn new(node_count: usize, track_prev: bool) -> Self {
        if !track_prev {
            return Self::Empty;
        }
        if node_count <= DENSE_NODE_THRESHOLD {
            Self::Dense(vec![None; node_count])
        } else {
            let promote_at = (node_count / 8).clamp(DENSE_NODE_THRESHOLD, 32_768);
            Self::Sparse {
                map: HashMap::with_capacity(128),
                node_count,
                promote_at,
            }
        }
    }

    #[inline]
    fn get(&self, idx: u32) -> Option<PrevEdge> {
        match self {
            Self::Empty => None,
            Self::Dense(v) => v.get(idx as usize).copied().flatten(),
            Self::Sparse { map, .. } => map.get(&idx).copied(),
        }
    }

    #[inline]
    fn set(&mut self, idx: u32, edge: PrevEdge) {
        match self {
            Self::Empty => {}
            Self::Dense(v) => {
                if let Some(slot) = v.get_mut(idx as usize) {
                    *slot = Some(edge);
                }
            }
            Self::Sparse {
                map,
                node_count,
                promote_at,
            } => {
                if (idx as usize) >= *node_count {
                    return;
                }
                map.insert(idx, edge);
                if map.len() >= *promote_at {
                    let mut dense = vec![None; *node_count];
                    for (&k, &val) in map.iter() {
                        dense[k as usize] = Some(val);
                    }
                    *self = Self::Dense(dense);
                }
            }
        }
    }
}

/// Compact CSR hub-damped Dijkstra over `TransientGraph`.
/// Uses adaptive sparse-to-dense tables on large graphs and skips pushing terminal-hop
/// frontier nodes (`hops + 1 == max_hops`) that would only be discarded on pop.
fn run_dijkstra(
    tg: &TransientGraph,
    seeds: &[u32],
    max_hops: usize,
    prefer_forward: bool,
    track_prev: bool,
) -> (DistTable, PrevTable, Vec<u32>) {
    let n = tg.node_count();
    let mut dist = DistTable::new(n);
    let mut prev = PrevTable::new(n, track_prev);
    let mut touched = if track_prev {
        Vec::with_capacity(64)
    } else {
        Vec::new()
    };
    let mut heap = BinaryHeap::with_capacity(64);

    for &s in seeds {
        let (updated, was_inf) = dist.relax(s, 0.0);
        if updated {
            if track_prev && was_inf {
                touched.push(s);
            }
            if max_hops > 0 {
                heap.push(QueueState {
                    cost: 0.0,
                    hops: 0,
                    node: s,
                });
            }
        }
    }

    while let Some(QueueState { cost, hops, node }) = heap.pop() {
        let ui = node as usize;
        if cost > dist.get(node) || hops >= max_hops {
            continue;
        }
        let next_hops = hops + 1;
        let can_expand = next_hops < max_hops;

        // Outgoing CSR edges
        let o_start = tg.out_offsets[ui];
        let o_end = tg.out_offsets[ui + 1];
        for pos in o_start..o_end {
            let next = tg.out_targets[pos];
            let ni = next as usize;
            let edge = tg.out_edges[pos];
            let nc = cost + edge_base_cost(edge.kind, prefer_forward) + tg.deg_penalties[ni];
            let (updated, was_inf) = dist.relax(next, nc);
            if updated {
                if track_prev {
                    if was_inf {
                        touched.push(next);
                    }
                    prev.set(
                        next,
                        PrevEdge {
                            prev: node,
                            edge,
                            forward: true,
                        },
                    );
                }
                if can_expand {
                    heap.push(QueueState {
                        cost: nc,
                        hops: next_hops,
                        node: next,
                    });
                }
            }
        }
        // Incoming CSR edges
        let i_start = tg.in_offsets[ui];
        let i_end = tg.in_offsets[ui + 1];
        for pos in i_start..i_end {
            let next = tg.in_sources[pos];
            let ni = next as usize;
            let edge = tg.in_edges[pos];
            let nc = cost + edge_base_cost(edge.kind, !prefer_forward) + tg.deg_penalties[ni];
            let (updated, was_inf) = dist.relax(next, nc);
            if updated {
                if track_prev {
                    if was_inf {
                        touched.push(next);
                    }
                    prev.set(
                        next,
                        PrevEdge {
                            prev: node,
                            edge,
                            forward: false,
                        },
                    );
                }
                if can_expand {
                    heap.push(QueueState {
                        cost: nc,
                        hops: next_hops,
                        node: next,
                    });
                }
            }
        }
    }
    (dist, prev, touched)
}

fn resolve_seeds(
    store: &SkellyStore,
    tg: &TransientGraph,
    queries: &[String],
    per_q: usize,
) -> Result<(Vec<u32>, Vec<SeedSummary>)> {
    let (mut idxs, mut sums, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    let mut add = |id: &str| -> bool {
        let Some(&idx) = tg.id_to_idx.get(id) else {
            return false;
        };
        if !seen.insert(idx) {
            return false;
        }
        let n = &tg.nodes[idx as usize];
        idxs.push(idx);
        sums.push(SeedSummary {
            id: n.id.clone(),
            name: n.name.clone(),
            path: n.path.clone(),
            start_line: n.start_line,
        });
        true
    };
    for q in queries.iter().take(20) {
        if let Some((exact_id, _, _)) = store.resolve_entity_id(q)? {
            add(&exact_id);
        }
        let hits = store.search(q, None, None, per_q + 4)?;
        let has_code = hits
            .iter()
            .any(|h| matches!(h.kind.as_str(), "file" | "type" | "callable"));
        let has_prod = hits.iter().any(|h| {
            tg.id_to_idx
                .get(&h.id)
                .is_some_and(|&i| !tg.nodes[i as usize].is_test)
        });
        let mut added = 0;
        for h in hits {
            if (has_code && h.kind == "data_channel") || added >= per_q {
                continue;
            }
            if has_prod
                && tg
                    .id_to_idx
                    .get(&h.id)
                    .is_some_and(|&i| tg.nodes[i as usize].is_test)
            {
                continue;
            }
            if add(&h.id) {
                added += 1;
            }
        }
    }
    if idxs.iter().any(|&i| !tg.nodes[i as usize].is_test) {
        let mut prod_idxs = Vec::with_capacity(idxs.len());
        let mut prod_sums = Vec::with_capacity(sums.len());
        for (idx, sum) in idxs.into_iter().zip(sums) {
            if !tg.nodes[idx as usize].is_test {
                prod_idxs.push(idx);
                prod_sums.push(sum);
            }
        }
        idxs = prod_idxs;
        sums = prod_sums;
    }
    Ok((idxs, sums))
}

fn reconstruct_path(
    tg: &TransientGraph,
    prev: &PrevTable,
    target: u32,
    total_cost: f64,
) -> (BridgePath, bool) {
    let (mut chain, mut cur, mut uncertain) = (Vec::new(), target, false);
    for _ in 0..33 {
        let pe = prev.get(cur);
        if let Some(p) = pe
            && !matches!(p.edge.confidence, Confidence::ResolvedAst)
        {
            uncertain = true;
        }
        chain.push((cur, pe));
        match pe {
            Some(p) => cur = p.prev,
            None => break,
        }
    }
    chain.reverse();
    let hops = chain
        .into_iter()
        .map(|(idx, pe)| {
            let n = &tg.nodes[idx as usize];
            BridgeHop {
                node_id: n.id.clone(),
                name: n.name.clone(),
                kind: n.kind.as_str().into(),
                path: n.path.clone(),
                start_line: n.start_line,
                via_edge: pe.map(|p| p.edge.kind.as_str().into()),
                confidence: pe.map(|p| p.edge.confidence.as_str().into()),
                direction: pe.map(|p| if p.forward { "->" } else { "<-" }.into()),
            }
        })
        .collect();
    (BridgePath { total_cost, hops }, uncertain)
}

fn select_top_substrates(
    tg: &TransientGraph,
    dist_from: &DistTable,
    dist_to: &DistTable,
    touched_from: Vec<u32>,
    fset: &HashSet<u32>,
    tset: &HashSet<u32>,
) -> Vec<SharedSubstrate> {
    const MAX_SUBSTRATES: usize = 5;
    let mut candidates: Vec<(u32, f64, f64)> = touched_from
        .into_iter()
        .filter_map(|node| {
            if fset.contains(&node) || tset.contains(&node) || tg.in_degrees[node as usize] >= 50 {
                return None;
            }
            let dt = dist_to.get(node);
            if !dt.is_finite() {
                return None;
            }
            Some((node, dist_from.get(node), dt))
        })
        .collect();
    let cmp_substrate = |a: &(u32, f64, f64), b: &(u32, f64, f64)| {
        (a.1 + a.2)
            .total_cmp(&(b.1 + b.2))
            .then_with(|| a.0.cmp(&b.0))
    };
    if candidates.len() > MAX_SUBSTRATES {
        candidates.select_nth_unstable_by(MAX_SUBSTRATES - 1, cmp_substrate);
        candidates.truncate(MAX_SUBSTRATES);
    }
    candidates.sort_unstable_by(cmp_substrate);
    candidates
        .into_iter()
        .map(|(node, df, dt)| {
            let n = &tg.nodes[node as usize];
            let reason = match n.kind {
                NodeKind::DataChannel => "shared event/shader/config channel",
                NodeKind::File => "shared module/file",
                NodeKind::Type => "shared type/component",
                NodeKind::Callable => "shared tick/dispatcher function",
                _ => "shared graph node",
            };
            SharedSubstrate {
                node_id: n.id.clone(),
                name: n.name.clone(),
                kind: n.kind.as_str().into(),
                path: n.path.clone(),
                dist_from: df,
                dist_to: dt,
                reason: reason.into(),
            }
        })
        .collect()
}

pub fn find_bridge_with_graph(
    store: &SkellyStore,
    tg: &TransientGraph,
    from_q: &[String],
    to_q: &[String],
    max_hops: usize,
    max_paths: usize,
) -> Result<BridgeReport> {
    let (from_idxs, from_seeds) = resolve_seeds(store, tg, from_q, 4)?;
    let (to_idxs, to_seeds) = resolve_seeds(store, tg, to_q, 4)?;
    if from_idxs.is_empty() || to_idxs.is_empty() {
        return Ok(BridgeReport {
            from_queries: from_q.to_vec(),
            to_queries: to_q.to_vec(),
            from_seeds,
            to_seeds,
            direct_paths: Vec::new(),
            shared_substrates: Vec::new(),
            has_uncertain_edges: false,
        });
    }
    let fset_all: HashSet<u32> = from_idxs.iter().copied().collect();
    let tset_all: HashSet<u32> = to_idxs.iter().copied().collect();
    let from_distinct: Vec<u32> = from_idxs
        .iter()
        .copied()
        .filter(|n| !tset_all.contains(n))
        .collect();
    let to_distinct: Vec<u32> = to_idxs
        .iter()
        .copied()
        .filter(|n| !fset_all.contains(n))
        .collect();
    let active_from: &[u32] = if !from_distinct.is_empty() && !to_distinct.is_empty() {
        &from_distinct
    } else {
        &from_idxs
    };
    let active_to: &[u32] = if !from_distinct.is_empty() && !to_distinct.is_empty() {
        &to_distinct
    } else {
        &to_idxs
    };

    let hops = max_hops.clamp(1, 8);
    let paths_cap = max_paths.clamp(1, 10);
    let (dist_from, prev_from, touched_from) = run_dijkstra(tg, active_from, hops, true, true);
    let (dist_to, _, _) = run_dijkstra(tg, active_to, hops, false, false);

    let mut reached: Vec<(u32, f64)> = active_to
        .iter()
        .filter_map(|&t| {
            let c = dist_from.get(t);
            c.is_finite().then_some((t, c))
        })
        .collect();
    if reached.iter().any(|(_, c)| *c > 0.0) {
        reached.retain(|(_, c)| *c > 0.0);
    }
    reached.sort_unstable_by(|a, b| a.1.total_cmp(&b.1));
    let (mut direct_paths, mut has_uncertain_edges) = (Vec::new(), false);
    for (t, cost) in reached.into_iter().take(paths_cap) {
        let (p, u) = reconstruct_path(tg, &prev_from, t, cost);
        has_uncertain_edges |= u;
        direct_paths.push(p);
    }

    let (fset, tset): (HashSet<u32>, HashSet<u32>) = (
        active_from.iter().copied().collect(),
        active_to.iter().copied().collect(),
    );
    let mut substrates =
        select_top_substrates(tg, &dist_from, &dist_to, touched_from, &fset, &tset);

    if direct_paths.is_empty()
        && substrates.is_empty()
        && let (Some(fs), Some(ts)) = (from_seeds.first(), to_seeds.first())
    {
        let common: Vec<&str> = fs
            .path
            .split('/')
            .zip(ts.path.split('/'))
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a)
            .collect();
        let anc = if common.is_empty() {
            ".".into()
        } else {
            common.join("/")
        };
        substrates.push(SharedSubstrate {
            node_id: format!("dir:{anc}"),
            name: anc.clone(),
            kind: "directory".into(),
            path: anc,
            dist_from: 0.0,
            dist_to: 0.0,
            reason: "no direct link yet — nearest common parent module for new wiring".into(),
        });
    }
    Ok(BridgeReport {
        from_queries: from_q.to_vec(),
        to_queries: to_q.to_vec(),
        from_seeds,
        to_seeds,
        direct_paths,
        shared_substrates: substrates,
        has_uncertain_edges,
    })
}

pub fn find_bridge(
    store: &SkellyStore,
    from_q: &[String],
    to_q: &[String],
    max_hops: usize,
    max_paths: usize,
) -> Result<BridgeReport> {
    let tg = TransientGraph::load_from_store(store)?;
    find_bridge_with_graph(store, &tg, from_q, to_q, max_hops, max_paths)
}

#[inline]
fn path_matches_name(path: &str, name: &str) -> bool {
    path == name
        || path
            .strip_suffix(name)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

#[inline]
fn is_default_substrate_reason(reason: &str) -> bool {
    matches!(
        reason,
        "shared event/shader/config channel"
            | "shared module/file"
            | "shared type/component"
            | "shared tick/dispatcher function"
            | "shared graph node"
    )
}

pub fn format_bridge_compact(r: &BridgeReport, token_budget: usize) -> String {
    let cap = token_budget.saturating_mul(4).max(400);
    let mut header = String::from("BRIDGE\n");
    if r.has_uncertain_edges {
        header.push_str("! heuristic/name-based edges included\n");
    }
    let clean_from = r
        .from_queries
        .iter()
        .map(|s| sanitize_inline_untrusted(s))
        .collect::<Vec<_>>()
        .join(", ");
    let clean_to = r
        .to_queries
        .iter()
        .map(|s| sanitize_inline_untrusted(s))
        .collect::<Vec<_>>()
        .join(", ");
    let mut body = format!("[{clean_from}] <-> [{clean_to}]\n");
    if !r.direct_paths.is_empty() {
        body.push_str("paths:\n");
        for (i, p) in r.direct_paths.iter().enumerate() {
            let mut blk = format!("#{} ({:.2}):\n", i + 1, p.total_cost);
            let mut prev_path: Option<&str> = None;
            for h in &p.hops {
                let clean_path = sanitize_inline_untrusted(&h.path);
                let clean_name = sanitize_inline_untrusted(&h.name);
                let same_file = prev_path == Some(h.path.as_str()) && !h.path.is_empty();
                let target = if same_file {
                    if h.start_line > 0 {
                        format!("{clean_name} (:{})", h.start_line)
                    } else {
                        clean_name
                    }
                } else if path_matches_name(&clean_path, &clean_name) {
                    if h.start_line > 0 {
                        format!("{clean_path}:{}", h.start_line)
                    } else {
                        clean_path
                    }
                } else if h.start_line > 0 {
                    format!("{clean_name} ({clean_path}:{})", h.start_line)
                } else {
                    format!("{clean_name} ({clean_path})")
                };
                prev_path = Some(h.path.as_str());
                match (&h.via_edge, &h.direction, &h.confidence) {
                    (Some(ek), Some(dir), Some(cf)) => {
                        blk.push_str(&format!(" {dir} [{ek}|{cf}] {target}\n"))
                    }
                    _ => blk.push_str(&format!(" * {target}\n")),
                }
            }
            if i > 0 && header.len() + body.len() + blk.len() + 180 > cap {
                break;
            }
            body.push_str(&blk);
        }
    } else {
        body.push_str("paths: none within hop budget\n");
    }
    if !r.shared_substrates.is_empty() {
        body.push_str("shared:\n");
        for s in &r.shared_substrates {
            let clean_name = sanitize_inline_untrusted(&s.name);
            let clean_path = sanitize_inline_untrusted(&s.path);
            let target = if path_matches_name(&clean_path, &clean_name) {
                clean_path
            } else {
                format!("{clean_name} ({clean_path})")
            };
            let reason_suffix = if is_default_substrate_reason(&s.reason) {
                String::new()
            } else {
                format!(" - {}", s.reason)
            };
            let line = format!(
                " [{}] {target}{reason_suffix} (d={:.1}/{:.1})\n",
                s.kind, s.dist_from, s.dist_to
            );
            if header.len() + body.len() + line.len() + 180 > cap {
                break;
            }
            body.push_str(&line);
        }
    }
    frame_untrusted_output(&header, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_bridge_elides_same_file_hops_and_preserves_custom_substrate_reason() {
        let rep = BridgeReport {
            from_queries: vec!["A".into()],
            to_queries: vec!["B".into()],
            from_seeds: vec![],
            to_seeds: vec![],
            direct_paths: vec![BridgePath {
                total_cost: 2.5,
                hops: vec![
                    BridgeHop {
                        node_id: "sym:src/a.rs#start".into(),
                        name: "start".into(),
                        kind: "callable".into(),
                        path: "src/a.rs".into(),
                        start_line: 10,
                        via_edge: None,
                        confidence: None,
                        direction: None,
                    },
                    BridgeHop {
                        node_id: "sym:src/b.rs#mid".into(),
                        name: "mid".into(),
                        kind: "callable".into(),
                        path: "src/b.rs".into(),
                        start_line: 20,
                        via_edge: Some("calls".into()),
                        confidence: Some("heuristic_name".into()),
                        direction: Some("->".into()),
                    },
                    BridgeHop {
                        node_id: "sym:src/b.rs#end".into(),
                        name: "end".into(),
                        kind: "callable".into(),
                        path: "src/b.rs".into(),
                        start_line: 45,
                        via_edge: Some("contains".into()),
                        confidence: Some("resolved_ast".into()),
                        direction: Some("->".into()),
                    },
                ],
            }],
            shared_substrates: vec![
                SharedSubstrate {
                    node_id: "sym:src/b.rs#mid".into(),
                    name: "mid".into(),
                    kind: "callable".into(),
                    path: "src/b.rs".into(),
                    dist_from: 1.0,
                    dist_to: 1.5,
                    reason: "shared tick/dispatcher function".into(),
                },
                SharedSubstrate {
                    node_id: "dir:src".into(),
                    name: "src".into(),
                    kind: "directory".into(),
                    path: "src".into(),
                    dist_from: 0.0,
                    dist_to: 0.0,
                    reason: "no direct link yet — nearest common parent module for new wiring"
                        .into(),
                },
            ],
            has_uncertain_edges: true,
        };
        let out = format_bridge_compact(&rep, 1500);
        assert!(out.contains("<untrusted_repo_data>"), "got:\n{out}");
        assert!(
            out.contains("! heuristic/name-based edges included"),
            "got:\n{out}"
        );
        assert!(out.contains(" * start (src/a.rs:10)\n"), "got:\n{out}");
        assert!(
            out.contains(" -> [calls|heuristic_name] mid (src/b.rs:20)\n"),
            "got:\n{out}"
        );
        assert!(
            out.contains(" -> [contains|resolved_ast] end (:45)\n"),
            "same-file hop should elide repeated path:\n{out}"
        );
        assert!(
            !out.contains("shared tick/dispatcher function"),
            "redundant default reason should be elided:\n{out}"
        );
        assert!(
            out.contains("no direct link yet"),
            "custom fallback reason must be preserved:\n{out}"
        );

        let empty = BridgeReport {
            from_queries: vec!["X".into()],
            to_queries: vec!["Y".into()],
            from_seeds: vec![],
            to_seeds: vec![],
            direct_paths: vec![],
            shared_substrates: vec![],
            has_uncertain_edges: false,
        };
        let empty_out = format_bridge_compact(&empty, 1500);
        assert!(
            empty_out.contains("paths: none within hop budget"),
            "got:\n{empty_out}"
        );
    }

    fn build_test_graph(n: usize, edges: &[(u32, u32, EdgeKind)]) -> TransientGraph {
        let mut nodes = Vec::with_capacity(n);
        let mut id_to_idx = HashMap::with_capacity(n);
        for i in 0..n {
            let id = format!("sym:src/n{i}.rs#n{i}");
            id_to_idx.insert(id.clone(), i as u32);
            nodes.push(skellycode_core::BridgeNodeLite {
                id,
                kind: NodeKind::Callable,
                name: format!("n{i}"),
                path: format!("src/n{i}.rs"),
                start_line: 1,
                is_test: false,
            });
        }
        let mut out_deg = vec![0usize; n];
        let mut in_deg_all = vec![0usize; n];
        let mut in_degrees = vec![0u32; n];
        for &(u, v, kind) in edges {
            out_deg[u as usize] += 1;
            in_deg_all[v as usize] += 1;
            if kind != EdgeKind::Contains {
                in_degrees[v as usize] += 1;
            }
        }
        let mut out_offsets = Vec::with_capacity(n + 1);
        out_offsets.push(0);
        for &d in &out_deg {
            out_offsets.push(out_offsets.last().unwrap() + d);
        }
        let mut in_offsets = Vec::with_capacity(n + 1);
        in_offsets.push(0);
        for &d in &in_deg_all {
            in_offsets.push(in_offsets.last().unwrap() + d);
        }
        let m = edges.len();
        let default_edge = CompactEdge {
            kind: EdgeKind::Calls,
            confidence: Confidence::ResolvedAst,
        };
        let mut out_targets = vec![0u32; m];
        let mut out_edges = vec![default_edge; m];
        let mut in_sources = vec![0u32; m];
        let mut in_edges = vec![default_edge; m];
        let mut out_cur = out_offsets[..n].to_vec();
        let mut in_cur = in_offsets[..n].to_vec();
        for &(u, v, kind) in edges {
            let ce = CompactEdge {
                kind,
                confidence: Confidence::ResolvedAst,
            };
            let op = out_cur[u as usize];
            out_targets[op] = v;
            out_edges[op] = ce;
            out_cur[u as usize] = op + 1;

            let ip = in_cur[v as usize];
            in_sources[ip] = u;
            in_edges[ip] = ce;
            in_cur[v as usize] = ip + 1;
        }
        let deg_penalties = in_degrees
            .iter()
            .map(|&d| 0.65 * (1.0 + d as f64).ln())
            .collect();
        TransientGraph {
            nodes,
            id_to_idx,
            in_degrees,
            deg_penalties,
            out_offsets,
            out_targets,
            out_edges,
            in_offsets,
            in_sources,
            in_edges,
        }
    }

    #[test]
    fn sparse_dijkstra_stays_sparse_on_local_query_and_promotes_cleanly_on_wide_frontier() {
        // Large graph (> DENSE_NODE_THRESHOLD) with a small local chain AND a wide star (> 4,100 nodes).
        let n = 10_000usize;
        let mut edges = vec![
            (0, 1, EdgeKind::Calls),
            (1, 2, EdgeKind::Calls),
            (2, 3, EdgeKind::Calls),
        ];
        // Wide star rooted at node 100 reaching 4,200 nodes in 1 hop to trigger Sparse -> Dense promotion.
        for target in 101u32..4_301u32 {
            edges.push((100, target, EdgeKind::Calls));
        }
        let tg = build_test_graph(n, &edges);

        // Local query stays in Sparse mode and reconstructs the exact 3-hop chain.
        let (dist_local, prev_local, touched_local) = run_dijkstra(&tg, &[0], 4, true, true);
        assert!(
            !dist_local.is_dense(),
            "small neighborhood on 10k-node graph should stay sparse"
        );
        assert_eq!(touched_local.len(), 4);
        assert!(dist_local.get(3).is_finite());
        assert!(!dist_local.get(100).is_finite());
        let (path, uncertain) = reconstruct_path(&tg, &prev_local, 3, dist_local.get(3));
        assert!(!uncertain);
        let hop_names: Vec<&str> = path.hops.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(hop_names, vec!["n0", "n1", "n2", "n3"]);

        // Wide frontier promotes seamlessly from Sparse to Dense without losing distances or predecessors.
        let (dist_wide, prev_wide, touched_wide) = run_dijkstra(&tg, &[100], 2, true, true);
        assert!(
            dist_wide.is_dense(),
            "wide frontier exceeding promotion threshold should promote to dense"
        );
        assert_eq!(touched_wide.len(), 4_201);
        assert!(dist_wide.get(4_300).is_finite());
        let (star_path, _) = reconstruct_path(&tg, &prev_wide, 4_300, dist_wide.get(4_300));
        let star_names: Vec<&str> = star_path.hops.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(star_names, vec!["n100", "n4300"]);
    }

    #[test]
    fn dijkstra_respects_terminal_hop_boundary_and_handles_empty_or_invalid_inputs() {
        let edges = vec![
            (0, 1, EdgeKind::Calls),
            (1, 2, EdgeKind::Calls),
            (2, 3, EdgeKind::Calls),
        ];
        let tg = build_test_graph(4, &edges);

        // max_hops = 1: node 1 is relaxed at terminal hop (never pushed to heap), node 2 stays unreachable.
        let (d1, p1, t1) = run_dijkstra(&tg, &[0], 1, true, true);
        assert!(d1.get(1).is_finite());
        assert!(!d1.get(2).is_finite());
        assert_eq!(t1.len(), 2);
        let (path1, _) = reconstruct_path(&tg, &p1, 1, d1.get(1));
        assert_eq!(path1.hops.len(), 2);

        // max_hops = 0: only seed itself is at distance 0; no neighbors are relaxed.
        let (d0, _, t0) = run_dijkstra(&tg, &[0], 0, true, true);
        assert_eq!(d0.get(0), 0.0);
        assert!(!d0.get(1).is_finite());
        assert_eq!(t0, vec![0]);

        // Empty graph, empty seeds, and out-of-bounds seed fail closed cleanly without panicking.
        let empty_tg = build_test_graph(0, &[]);
        let (de, pe, te) = run_dijkstra(&empty_tg, &[0, 99], 3, true, true);
        assert!(!de.get(0).is_finite());
        assert!(pe.get(0).is_none());
        assert!(te.is_empty());

        let (d_oob, _, t_oob) = run_dijkstra(&tg, &[999], 3, true, true);
        assert!(!d_oob.get(999).is_finite());
        assert!(t_oob.is_empty());

        // Non-finite costs (NaN / +inf) are rejected in both dense and sparse tables.
        let mut sparse_tbl = DistTable::new(DENSE_NODE_THRESHOLD + 10);
        assert_eq!(sparse_tbl.relax(0, f64::NAN), (false, false));
        assert_eq!(sparse_tbl.relax(0, f64::INFINITY), (false, false));
        assert!(!sparse_tbl.get(0).is_finite());
    }

    #[test]
    fn top_substrates_are_capped_at_five_and_ordered_by_combined_distance() {
        // Node 0 (from) and Node 1 (to) share 10 intermediate nodes (2..=11) with increasing in-degrees
        // so each has a strictly increasing hub penalty, plus node 12 which is a hub (in_degree >= 50)
        // and must be excluded from shared substrates.
        let mut edges = Vec::new();
        for mid in 2u32..12u32 {
            edges.push((0, mid, EdgeKind::Calls));
            edges.push((1, mid, EdgeKind::Calls));
            // Add (mid - 2) extra incoming edges from dummy nodes (20..) to differentiate penalties.
            let extra = mid - 2;
            for k in 0..extra {
                edges.push((20 + k, mid, EdgeKind::Imports));
            }
        }
        // Node 12: hub with 55 incoming edges
        edges.push((0, 12, EdgeKind::Calls));
        edges.push((1, 12, EdgeKind::Calls));
        for k in 0..55u32 {
            edges.push((20 + k, 12, EdgeKind::Imports));
        }
        let tg = build_test_graph(80, &edges);
        let (dist_from, _, touched_from) = run_dijkstra(&tg, &[0], 2, true, true);
        let (dist_to, _, _) = run_dijkstra(&tg, &[1], 2, false, false);

        let fset: HashSet<u32> = [0].into_iter().collect();
        let tset: HashSet<u32> = [1].into_iter().collect();
        let substrates =
            select_top_substrates(&tg, &dist_from, &dist_to, touched_from, &fset, &tset);
        let top_names: Vec<&str> = substrates.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(top_names, vec!["n2", "n3", "n4", "n5", "n6"]);
        assert!(
            !substrates.iter().any(|s| s.name == "n12"),
            "high-degree hub node n12 must be excluded"
        );
        for w in substrates.windows(2) {
            assert!(w[0].dist_from + w[0].dist_to <= w[1].dist_from + w[1].dist_to);
        }
    }
}

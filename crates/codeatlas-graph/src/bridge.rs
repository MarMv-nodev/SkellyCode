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

#[derive(Debug, Clone)]
struct QueueState {
    cost: f64,
    hops: usize,
    node: NodeIndex,
}

impl PartialEq for QueueState {
    fn eq(&self, other: &Self) -> bool {
        self.cost.to_bits() == other.cost.to_bits() && self.node == other.node
    }
}
impl Eq for QueueState {}

impl Ord for QueueState {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by cost, then hops
        other
            .cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
            .then_with(|| other.hops.cmp(&self.hops))
    }
}
impl PartialOrd for QueueState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn edge_step_cost(kind: &str, forward: bool, dst_in_degree: u32) -> f64 {
    let base = match kind {
        "contains" => 0.25,
        "emits" | "subscribes" | "reads_writes" | "configures" => 0.70,
        "calls" | "implements" | "extends" => 1.00,
        "imports" => 1.20,
        _ => 1.50,
    };
    let dir_penalty = if forward { 0.0 } else { 0.25 };
    // Hub-damping penalty: utility super-nodes (high in-degree) are heavily penalized
    // so architectural channels (events/shaders/world state) win over Log::info / Vec3!
    let hub_penalty = 0.65 * (1.0 + dst_in_degree as f64).ln();
    base + dir_penalty + hub_penalty
}

struct PrevEdge {
    prev: NodeIndex,
    edge_kind: String,
    confidence: String,
    direction: String,
}

fn run_dijkstra(
    tg: &TransientGraph,
    seeds: &[NodeIndex],
    max_hops: usize,
    prefer_forward: bool,
) -> (HashMap<NodeIndex, f64>, HashMap<NodeIndex, PrevEdge>) {
    let mut dist: HashMap<NodeIndex, f64> = HashMap::new();
    let mut prev: HashMap<NodeIndex, PrevEdge> = HashMap::new();
    let mut heap = BinaryHeap::new();

    for &s in seeds {
        dist.insert(s, 0.0);
        heap.push(QueueState {
            cost: 0.0,
            hops: 0,
            node: s,
        });
    }

    while let Some(QueueState { cost, hops, node }) = heap.pop() {
        if cost > dist.get(&node).copied().unwrap_or(f64::INFINITY) {
            continue;
        }
        if hops >= max_hops {
            continue;
        }

        // Outgoing edges
        for e in tg.graph.edges_directed(node, Direction::Outgoing) {
            let next = e.target();
            let step = edge_step_cost(
                &e.weight().kind,
                prefer_forward,
                tg.in_degrees[next.index()],
            );
            let next_cost = cost + step;
            if next_cost < dist.get(&next).copied().unwrap_or(f64::INFINITY) {
                dist.insert(next, next_cost);
                prev.insert(
                    next,
                    PrevEdge {
                        prev: node,
                        edge_kind: e.weight().kind.clone(),
                        confidence: e.weight().confidence.clone(),
                        direction: "->".to_string(),
                    },
                );
                heap.push(QueueState {
                    cost: next_cost,
                    hops: hops + 1,
                    node: next,
                });
            }
        }

        // Incoming edges (allows meeting through shared subscribers, channels, or parent files)
        for e in tg.graph.edges_directed(node, Direction::Incoming) {
            let next = e.source();
            let step = edge_step_cost(
                &e.weight().kind,
                !prefer_forward,
                tg.in_degrees[next.index()],
            );
            let next_cost = cost + step;
            if next_cost < dist.get(&next).copied().unwrap_or(f64::INFINITY) {
                dist.insert(next, next_cost);
                prev.insert(
                    next,
                    PrevEdge {
                        prev: node,
                        edge_kind: e.weight().kind.clone(),
                        confidence: e.weight().confidence.clone(),
                        direction: "<-".to_string(),
                    },
                );
                heap.push(QueueState {
                    cost: next_cost,
                    hops: hops + 1,
                    node: next,
                });
            }
        }
    }

    (dist, prev)
}

fn resolve_seeds(
    store: &AtlasStore,
    tg: &TransientGraph,
    queries: &[String],
    per_query_limit: usize,
) -> Result<(Vec<NodeIndex>, Vec<SeedSummary>)> {
    let mut indices = Vec::new();
    let mut summaries = Vec::new();
    let mut seen: HashSet<NodeIndex> = HashSet::new();

    for q in queries {
        // Check exact ID/symbol first, then FTS5 search
        if let Some((exact_id, _, _)) = store.resolve_entity_id(q)? {
            if let Some(&idx) = tg.id_to_idx.get(&exact_id) {
                if seen.insert(idx) {
                    let n = &tg.graph[idx];
                    indices.push(idx);
                    summaries.push(SeedSummary {
                        id: n.id.clone(),
                        name: n.name.clone(),
                        path: n.path.clone(),
                        start_line: n.start_line,
                    });
                }
            }
        }
        let hits = store.search(q, None, None, per_query_limit + 2)?;
        // Prefer concrete code symbols/files over shared DataChannels when both match,
        // so paths show the full publisher -> channel -> subscriber chain.
        let has_code_hit = hits
            .iter()
            .any(|h| matches!(h.kind.as_str(), "file" | "type" | "callable"));
        let mut added_for_q = 0usize;
        for h in hits {
            if has_code_hit && h.kind == "data_channel" {
                continue;
            }
            if added_for_q >= per_query_limit {
                break;
            }
            if let Some(&idx) = tg.id_to_idx.get(&h.id) {
                if seen.insert(idx) {
                    let n = &tg.graph[idx];
                    indices.push(idx);
                    summaries.push(SeedSummary {
                        id: n.id.clone(),
                        name: n.name.clone(),
                        path: n.path.clone(),
                        start_line: n.start_line,
                    });
                    added_for_q += 1;
                }
            }
        }
    }
    Ok((indices, summaries))
}

fn reconstruct_path(
    tg: &TransientGraph,
    prev: &HashMap<NodeIndex, PrevEdge>,
    target: NodeIndex,
    total_cost: f64,
) -> (BridgePath, bool) {
    let mut chain: Vec<(NodeIndex, Option<&PrevEdge>)> = Vec::new();
    let mut cur = target;
    let mut guard = 0usize;
    let mut uncertain = false;
    loop {
        let edge_ref = prev.get(&cur);
        if let Some(pe) = edge_ref {
            if pe.confidence != "resolved_ast" && pe.confidence != "exact_scip" {
                uncertain = true;
            }
        }
        chain.push((cur, edge_ref));
        match edge_ref {
            Some(pe) if guard < 32 => {
                cur = pe.prev;
                guard += 1;
            }
            _ => break,
        }
    }
    chain.reverse();

    let hops = chain
        .into_iter()
        .map(|(idx, pe)| {
            let n = &tg.graph[idx];
            BridgeHop {
                node_id: n.id.clone(),
                name: n.name.clone(),
                kind: n.kind.clone(),
                path: n.path.clone(),
                start_line: n.start_line,
                via_edge: pe.map(|p| p.edge_kind.clone()),
                confidence: pe.map(|p| p.confidence.clone()),
                direction: pe.map(|p| p.direction.clone()),
            }
        })
        .collect();

    (BridgePath { total_cost, hops }, uncertain)
}

/// Multi-seed cross-subsystem bridge localization ("GTA 6 test"):
/// 1. Grounds `from_queries` and `to_queries` into candidate graph seeds (BM25 + annotations + channels).
/// 2. Runs hub-damped Dijkstra to find lowest-cost architectural paths connecting Anchor A <-> Anchor B.
/// 3. If no direct bridge exists (greenfield feature wiring), identifies the **nearest shared
///    architectural substrate** reachable from both sides (or common ancestor subsystem/module).
pub fn find_bridge(
    store: &AtlasStore,
    from_queries: &[String],
    to_queries: &[String],
    max_hops: usize,
    max_paths: usize,
) -> Result<BridgeReport> {
    let tg = TransientGraph::load_from_store(store)?;
    let hops = max_hops.clamp(1, 8);
    let (from_idxs, from_seeds) = resolve_seeds(store, &tg, from_queries, 4)?;
    let (to_idxs, to_seeds) = resolve_seeds(store, &tg, to_queries, 4)?;

    if from_idxs.is_empty() || to_idxs.is_empty() {
        return Ok(BridgeReport {
            from_queries: from_queries.to_vec(),
            to_queries: to_queries.to_vec(),
            from_seeds,
            to_seeds,
            direct_paths: Vec::new(),
            shared_substrates: Vec::new(),
            has_uncertain_edges: false,
        });
    }

    let (dist_from, prev_from) = run_dijkstra(&tg, &from_idxs, hops, true);
    let (dist_to, _prev_to) = run_dijkstra(&tg, &to_idxs, hops, false);

    // 1. Collect direct bridges (any `to_seed` reached from `from_seeds`)
    let mut direct_paths = Vec::new();
    let mut has_uncertain_edges = false;
    let mut reached_targets: Vec<(NodeIndex, f64)> = to_idxs
        .iter()
        .filter_map(|&t| dist_from.get(&t).copied().map(|c| (t, c)))
        .collect();
    reached_targets.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(Ordering::Equal));

    for (target, cost) in reached_targets.into_iter().take(max_paths.max(1)) {
        let (path, unc) = reconstruct_path(&tg, &prev_from, target, cost);
        has_uncertain_edges |= unc;
        direct_paths.push(path);
    }

    // 2. Always compute top shared substrates (essential when no direct path exists yet!)
    let from_set: HashSet<NodeIndex> = from_idxs.iter().copied().collect();
    let to_set: HashSet<NodeIndex> = to_idxs.iter().copied().collect();
    let mut substrates: Vec<SharedSubstrate> = Vec::new();

    for (&node, &df) in &dist_from {
        if from_set.contains(&node) || to_set.contains(&node) {
            continue;
        }
        if let Some(&dt) = dist_to.get(&node) {
            // Skip massive utility super-nodes as substrates
            if tg.in_degrees[node.index()] >= 50 {
                continue;
            }
            let n = &tg.graph[node];
            let reason = match n.kind.as_str() {
                "data_channel" => "shared event/shader/config channel".to_string(),
                "file" => "shared module/file".to_string(),
                "type" => "shared type/component".to_string(),
                "callable" => "shared tick/dispatcher function".to_string(),
                _ => "shared graph node".to_string(),
            };
            substrates.push(SharedSubstrate {
                node_id: n.id.clone(),
                name: n.name.clone(),
                kind: n.kind.clone(),
                path: n.path.clone(),
                dist_from: df,
                dist_to: dt,
                reason,
            });
        }
    }

    substrates.sort_by(|a, b| {
        (a.dist_from + a.dist_to)
            .partial_cmp(&(b.dist_from + b.dist_to))
            .unwrap_or(Ordering::Equal)
    });
    substrates.truncate(5);

    // 3. Fallback for completely disconnected greenfield subsystems: common ancestor path
    if direct_paths.is_empty() && substrates.is_empty() {
        if let (Some(fs), Some(ts)) = (from_seeds.first(), to_seeds.first()) {
            let fparts: Vec<&str> = fs.path.split('/').collect();
            let tparts: Vec<&str> = ts.path.split('/').collect();
            let mut common = Vec::new();
            for (a, b) in fparts.iter().zip(tparts.iter()) {
                if a == b {
                    common.push(*a);
                } else {
                    break;
                }
            }
            let ancestor = if common.is_empty() {
                ".".to_string()
            } else {
                common.join("/")
            };
            substrates.push(SharedSubstrate {
                node_id: format!("dir:{ancestor}"),
                name: ancestor.clone(),
                kind: "directory".to_string(),
                path: ancestor,
                dist_from: 0.0,
                dist_to: 0.0,
                reason: "no direct link yet — nearest common parent module for new wiring"
                    .to_string(),
            });
        }
    }

    Ok(BridgeReport {
        from_queries: from_queries.to_vec(),
        to_queries: to_queries.to_vec(),
        from_seeds,
        to_seeds,
        direct_paths,
        shared_substrates: substrates,
        has_uncertain_edges,
    })
}

/// Formats a BridgeReport as compact narrow-screen text (<= 72 cols) within `token_budget`.
pub fn format_bridge_compact(report: &BridgeReport, token_budget: usize) -> String {
    let char_budget = token_budget.saturating_mul(4).max(500);
    let mut out = format!(
        "BRIDGE [{}] <-> [{}]\n",
        report.from_queries.join(", "),
        report.to_queries.join(", ")
    );
    if report.has_uncertain_edges {
        out.push_str("! note: includes heuristic/event edges (verify dynamically)\n");
    }

    out.push_str("anchors:\n");
    for s in report.from_seeds.iter().take(3) {
        out.push_str(&format!("  A: {} ({}:{})\n", s.name, s.path, s.start_line));
    }
    for s in report.to_seeds.iter().take(3) {
        out.push_str(&format!("  B: {} ({}:{})\n", s.name, s.path, s.start_line));
    }

    if !report.direct_paths.is_empty() {
        out.push_str(&format!("paths ({}):\n", report.direct_paths.len()));
        for (idx, p) in report.direct_paths.iter().enumerate() {
            let mut block = format!("  #{idx} (cost {:.2}):\n", p.total_cost);
            for hop in &p.hops {
                let loc = if hop.start_line > 0 {
                    format!("{}:{}", hop.path, hop.start_line)
                } else {
                    hop.path.clone()
                };
                match (&hop.via_edge, &hop.direction, &hop.confidence) {
                    (Some(ek), Some(dir), Some(conf)) => {
                        block.push_str(&format!(
                            "    {dir} [{ek}|{conf}] {} ({loc})\n",
                            hop.name
                        ));
                    }
                    _ => {
                        block.push_str(&format!("    * {} ({loc})\n", hop.name));
                    }
                }
            }
            if out.len() + block.len() > char_budget {
                out.push_str("  ... (remaining paths omitted by token budget)\n");
                break;
            }
            out.push_str(&block);
        }
    } else {
        out.push_str("paths: none (disconnected subsystems — see shared substrates)\n");
    }

    if !report.shared_substrates.is_empty() && out.len() + 80 < char_budget {
        out.push_str("shared_substrates:\n");
        for sub in report.shared_substrates.iter().take(4) {
            let line = format!(
                "  ~ [{}] {} ({}) — {}\n",
                sub.kind, sub.name, sub.path, sub.reason
            );
            if out.len() + line.len() > char_budget {
                break;
            }
            out.push_str(&line);
        }
    }

    out
}

use crate::analytics::TransientGraph;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use skellycode_core::{
    CompactEdge, Confidence, DEFAULT_MAX_BRIDGE_NODES, EdgeKind, FederatedWorkspace, NodeKind,
    SearchHit, SkellyStore, frame_untrusted_output, sanitize_inline_untrusted,
};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};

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

/// Compact CSR hub-damped Dijkstra over `TransientGraph`.
/// When `track_prev` is false, skips allocating the `prev` and `touched` arrays.
fn run_dijkstra(
    tg: &TransientGraph,
    seeds: &[u32],
    max_hops: usize,
    prefer_forward: bool,
    track_prev: bool,
) -> (Vec<f64>, Vec<Option<PrevEdge>>, Vec<u32>) {
    let n = tg.node_count();
    let mut dist = vec![f64::INFINITY; n];
    let mut prev = if track_prev {
        vec![None; n]
    } else {
        Vec::new()
    };
    let mut touched = if track_prev {
        Vec::with_capacity(64)
    } else {
        Vec::new()
    };
    let mut heap = BinaryHeap::with_capacity(64);

    for &s in seeds {
        let si = s as usize;
        if si < n && dist[si].is_infinite() {
            dist[si] = 0.0;
            if track_prev {
                touched.push(s);
            }
            heap.push(QueueState {
                cost: 0.0,
                hops: 0,
                node: s,
            });
        }
    }

    while let Some(QueueState { cost, hops, node }) = heap.pop() {
        let ui = node as usize;
        if cost > dist[ui] || hops >= max_hops {
            continue;
        }
        // Outgoing CSR edges
        let o_start = tg.out_offsets[ui];
        let o_end = tg.out_offsets[ui + 1];
        for pos in o_start..o_end {
            let next = tg.out_targets[pos];
            let ni = next as usize;
            let edge = tg.out_edges[pos];
            let nc = cost + edge_base_cost(edge.kind, prefer_forward) + tg.deg_penalties[ni];
            if nc < dist[ni] {
                if track_prev && dist[ni].is_infinite() {
                    touched.push(next);
                }
                dist[ni] = nc;
                if track_prev {
                    prev[ni] = Some(PrevEdge {
                        prev: node,
                        edge,
                        forward: true,
                    });
                }
                heap.push(QueueState {
                    cost: nc,
                    hops: hops + 1,
                    node: next,
                });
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
            if nc < dist[ni] {
                if track_prev && dist[ni].is_infinite() {
                    touched.push(next);
                }
                dist[ni] = nc;
                if track_prev {
                    prev[ni] = Some(PrevEdge {
                        prev: node,
                        edge,
                        forward: false,
                    });
                }
                heap.push(QueueState {
                    cost: nc,
                    hops: hops + 1,
                    node: next,
                });
            }
        }
    }
    (dist, prev, touched)
}

trait SeedResolver {
    fn resolve_entity(&self, q: &str) -> Result<Option<(String, String, String)>>;
    fn search_hits(&self, q: &str, limit: usize) -> Result<Vec<SearchHit>>;
}

impl SeedResolver for SkellyStore {
    fn resolve_entity(&self, q: &str) -> Result<Option<(String, String, String)>> {
        self.resolve_entity_id(q)
    }
    fn search_hits(&self, q: &str, limit: usize) -> Result<Vec<SearchHit>> {
        self.search(q, None, None, limit)
    }
}

impl SeedResolver for FederatedWorkspace {
    fn resolve_entity(&self, q: &str) -> Result<Option<(String, String, String)>> {
        self.resolve_entity_id(q)
    }
    fn search_hits(&self, q: &str, limit: usize) -> Result<Vec<SearchHit>> {
        self.federated_search(q, None, None, limit)
    }
}

fn resolve_seeds_with<R: SeedResolver>(
    resolver: &R,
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
        if let Some((exact_id, _, _)) = resolver.resolve_entity(q)? {
            add(&exact_id);
        }
        let hits = resolver.search_hits(q, per_q + 4)?;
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
    prev: &[Option<PrevEdge>],
    target: u32,
    total_cost: f64,
) -> (BridgePath, bool) {
    let (mut chain, mut cur, mut uncertain) = (Vec::new(), target, false);
    for _ in 0..33 {
        let pe = prev[cur as usize];
        if let Some(p) = pe
            && !matches!(
                p.edge.confidence,
                Confidence::ResolvedAst | Confidence::ExactScip
            )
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

fn run_bridge_core<R: SeedResolver>(
    resolver: &R,
    tg: &TransientGraph,
    from_q: &[String],
    to_q: &[String],
    max_hops: usize,
    max_paths: usize,
    fallback_common_dir: bool,
) -> Result<BridgeReport> {
    let (from_idxs, from_seeds) = resolve_seeds_with(resolver, tg, from_q, 4)?;
    let (to_idxs, to_seeds) = resolve_seeds_with(resolver, tg, to_q, 4)?;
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
            let c = dist_from[t as usize];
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
    let mut substrates: Vec<SharedSubstrate> = touched_from
        .into_iter()
        .filter(|n| {
            !fset.contains(n)
                && !tset.contains(n)
                && tg.in_degrees[*n as usize] < 50
                && dist_to[*n as usize].is_finite()
        })
        .map(|node| {
            let ni = node as usize;
            let (df, dt, n) = (dist_from[ni], dist_to[ni], &tg.nodes[ni]);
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
        .collect();
    substrates
        .sort_unstable_by(|a, b| (a.dist_from + a.dist_to).total_cmp(&(b.dist_from + b.dist_to)));
    substrates.truncate(5);

    if fallback_common_dir
        && direct_paths.is_empty()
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

pub fn find_bridge_with_graph(
    store: &SkellyStore,
    tg: &TransientGraph,
    from_q: &[String],
    to_q: &[String],
    max_hops: usize,
    max_paths: usize,
) -> Result<BridgeReport> {
    run_bridge_core(store, tg, from_q, to_q, max_hops, max_paths, true)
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

/// Multi-repo federated bridge across a `.skellycode/workspace.toml` workspace.
pub fn find_bridge_federated(
    ws: &FederatedWorkspace,
    from_q: &[String],
    to_q: &[String],
    max_hops: usize,
    max_paths: usize,
) -> Result<BridgeReport> {
    let (nodes, edges) = ws.export_federated_bridge_snapshot(DEFAULT_MAX_BRIDGE_NODES)?;
    let tg = TransientGraph::from_parts(nodes, edges);
    run_bridge_core(ws, &tg, from_q, to_q, max_hops, max_paths, false)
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
}

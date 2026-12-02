use anyhow::Result;
use codeatlas_core::{AtlasStore, GraphEdgeLite, GraphNodeLite};
use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSummary {
    pub nodes_analyzed: usize,
    pub edges_analyzed: usize,
    pub clusters_count: usize,
    pub max_k_core: u32,
    pub top_hubs: Vec<(String, String, f64)>,
}

pub struct TransientGraph {
    pub graph: DiGraph<GraphNodeLite, GraphEdgeLite>,
    pub id_to_idx: HashMap<String, NodeIndex>,
    pub in_degrees: Vec<u32>,
}

impl TransientGraph {
    /// Hydrates a compact transient `petgraph` from SQLite. Caller drops it immediately after use.
    pub fn load_from_store(store: &AtlasStore) -> Result<Self> {
        let (nodes, edges) = store.export_graph_snapshot()?;
        let mut graph = DiGraph::with_capacity(nodes.len(), edges.len());
        let mut id_to_idx = HashMap::with_capacity(nodes.len());

        for n in nodes {
            let id = n.id.clone();
            let idx = graph.add_node(n);
            id_to_idx.insert(id, idx);
        }

        for e in edges {
            if let (Some(&src), Some(&dst)) = (id_to_idx.get(&e.src_id), id_to_idx.get(&e.dst_id)) {
                if src != dst {
                    graph.add_edge(src, dst, e);
                }
            }
        }

        // Compute non-`contains` incoming degree for utility-hub damping
        let mut in_degrees = vec![0u32; graph.node_count()];
        for idx in graph.node_indices() {
            let mut deg = 0u32;
            for edge in graph.edges_directed(idx, Direction::Incoming) {
                if edge.weight().kind != "contains" {
                    deg += 1;
                }
            }
            in_degrees[idx.index()] = deg;
        }

        Ok(Self {
            graph,
            id_to_idx,
            in_degrees,
        })
    }

    /// Utility-hub damping factor: `1 / ln(e + in_degree)` down-weights loggers/allocators/Vec3.
    #[inline]
    pub fn hub_damp(&self, idx: NodeIndex) -> f64 {
        let deg = self.in_degrees.get(idx.index()).copied().unwrap_or(0) as f64;
        1.0 / (std::f64::consts::E + deg).ln()
    }
}

/// Computes hub-damped PageRank across structural/behavioral edges.
pub fn compute_pagerank(tg: &TransientGraph, iterations: usize) -> Vec<f64> {
    let n = tg.graph.node_count();
    if n == 0 {
        return Vec::new();
    }
    let damping = 0.85;
    let mut scores = vec![1.0 / n as f64; n];
    let mut next = vec![0.0; n];

    // Precompute weighted out-degree per node
    let mut out_weight_sum = vec![0.0f64; n];
    for idx in tg.graph.node_indices() {
        let mut sum = 0.0;
        for edge in tg.graph.edges_directed(idx, Direction::Outgoing) {
            if edge.weight().kind == "contains" {
                continue;
            }
            let target = edge.target();
            sum += tg.hub_damp(target);
        }
        out_weight_sum[idx.index()] = sum;
    }

    let base = (1.0 - damping) / n as f64;
    for _ in 0..iterations {
        next.fill(base);
        let mut dangling_sum = 0.0;
        for idx in tg.graph.node_indices() {
            let i = idx.index();
            let wsum = out_weight_sum[i];
            if wsum <= 0.0 {
                dangling_sum += scores[i];
                continue;
            }
            let share = damping * scores[i] / wsum;
            for edge in tg.graph.edges_directed(idx, Direction::Outgoing) {
                if edge.weight().kind == "contains" {
                    continue;
                }
                let dst = edge.target();
                next[dst.index()] += share * tg.hub_damp(dst);
            }
        }
        let dangling_contrib = damping * dangling_sum / n as f64;
        for val in &mut next {
            *val += dangling_contrib;
        }
        std::mem::swap(&mut scores, &mut next);
    }

    // Normalize scores to [0.0, 1.0]
    let max_score = scores
        .iter()
        .copied()
        .fold(0.0f64, |acc, v| if v > acc { v } else { acc });
    if max_score > 0.0 {
        for s in &mut scores {
            *s /= max_score;
        }
    }
    scores
}

/// Deterministic linear-time $k$-core decomposition on the undirected behavioral/structural graph.
pub fn compute_k_core(tg: &TransientGraph) -> Vec<u32> {
    let n = tg.graph.node_count();
    if n == 0 {
        return Vec::new();
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for edge in tg.graph.edge_indices() {
        let Some((u, v)) = tg.graph.edge_endpoints(edge) else {
            continue;
        };
        if tg.graph[edge].kind == "contains" {
            continue;
        }
        let ui = u.index();
        let vi = v.index();
        if ui != vi {
            adj[ui].push(vi);
            adj[vi].push(ui);
        }
    }
    for nbrs in &mut adj {
        nbrs.sort_unstable();
        nbrs.dedup();
    }

    let mut deg: Vec<usize> = adj.iter().map(|v| v.len()).collect();
    let max_deg = deg.iter().copied().max().unwrap_or(0);
    let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); max_deg + 1];
    for (u, &d) in deg.iter().enumerate() {
        buckets[d].push(u);
    }

    let mut core = vec![0u32; n];
    let mut removed = vec![false; n];
    let mut current_k = 0usize;

    for d in 0..=max_deg {
        while let Some(u) = buckets[d].pop() {
            if removed[u] || deg[u] != d {
                continue;
            }
            removed[u] = true;
            current_k = current_k.max(d);
            core[u] = current_k as u32;
            for &v in &adj[u] {
                if !removed[v] && deg[v] > d {
                    deg[v] -= 1;
                    buckets[deg[v]].push(v);
                }
            }
        }
    }
    core
}

/// Deterministic Leiden-style modularity refinement seeded by directory/subsystem priors,
/// followed by Jaccard cluster stabilization so edits never randomly rename subsystem IDs.
pub fn compute_stabilized_clusters(
    tg: &TransientGraph,
    pagerank: &[f64],
) -> Vec<String> {
    let n = tg.graph.node_count();
    if n == 0 {
        return Vec::new();
    }

    // Record prior subsystem memberships for Jaccard stabilization
    let mut prior_sets: BTreeMap<String, HashSet<usize>> = BTreeMap::new();
    let mut labels: Vec<String> = Vec::with_capacity(n);
    for idx in tg.graph.node_indices() {
        let sub = tg.graph[idx].subsystem.clone();
        let init = if sub.is_empty() {
            "root".to_string()
        } else {
            sub
        };
        prior_sets.entry(init.clone()).or_default().insert(idx.index());
        labels.push(init);
    }

    // Build hub-damped undirected weighted adjacency over non-utility behavioral/structural edges
    let mut weighted_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    for edge in tg.graph.edge_indices() {
        let Some((u, v)) = tg.graph.edge_endpoints(edge) else {
            continue;
        };
        let w = match tg.graph[edge].kind.as_str() {
            "contains" => 2.0, // keeps file and its symbols strongly cohesive
            "emits" | "subscribes" | "reads_writes" | "configures" => 1.4,
            "calls" | "implements" | "extends" => 1.2,
            "imports" => 1.0,
            _ => 0.5,
        };
        let damp = tg.hub_damp(u).min(tg.hub_damp(v));
        let eff = w * damp;
        weighted_adj[u.index()].push((v.index(), eff));
        weighted_adj[v.index()].push((u.index(), eff));
    }

    // Deterministic fixed-order local label-propagation / modularity refinement
    // (only refine non-channel code nodes that have clear cross-edge pull)
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| tg.graph[NodeIndex::new(a)].id.cmp(&tg.graph[NodeIndex::new(b)].id));

    for _pass in 0..4 {
        let mut changed = 0usize;
        for &u in &order {
            let node = &tg.graph[NodeIndex::new(u)];
            if node.kind == "data_channel" || node.kind == "directory" {
                continue;
            }
            if weighted_adj[u].is_empty() {
                continue;
            }
            let mut votes: BTreeMap<&str, f64> = BTreeMap::new();
            // Small prior-directory inertia prevents degenerate collapse into 1 giant cluster
            *votes.entry(labels[u].as_str()).or_insert(0.0) += 0.65;
            for &(v, w) in &weighted_adj[u] {
                if matches!(
                    tg.graph[NodeIndex::new(v)].kind.as_str(),
                    "data_channel" | "directory"
                ) {
                    continue;
                }
                *votes.entry(labels[v].as_str()).or_insert(0.0) += w;
            }
            if let Some((best_label, _)) = votes.into_iter().max_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.0.cmp(a.0))
            }) {
                if best_label != labels[u] {
                    labels[u] = best_label.to_string();
                    changed += 1;
                }
            }
        }
        if changed == 0 {
            break;
        }
    }

    // Group refined clusters and stabilize names via Jaccard overlap with prior_sets
    let mut new_clusters: BTreeMap<String, HashSet<usize>> = BTreeMap::new();
    for (i, lbl) in labels.iter().enumerate() {
        new_clusters.entry(lbl.clone()).or_default().insert(i);
    }

    let mut used_names: HashSet<String> = HashSet::new();
    let mut remap: HashMap<String, String> = HashMap::new();
    for (raw_name, members) in &new_clusters {
        let mut best_prior: Option<(String, f64)> = None;
        for (pname, pmembers) in &prior_sets {
            if used_names.contains(pname) {
                continue;
            }
            let inter = members.intersection(pmembers).count() as f64;
            let union = members.union(pmembers).count() as f64;
            if union > 0.0 {
                let jaccard = inter / union;
                if jaccard >= 0.35
                    && best_prior
                        .as_ref()
                        .map(|(_, j)| jaccard > *j)
                        .unwrap_or(true)
                {
                    best_prior = Some((pname.clone(), jaccard));
                }
            }
        }
        let chosen = if let Some((stable, _)) = best_prior {
            stable
        } else {
            // Fallback: pick top-PageRank member's directory prefix
            let rep = members
                .iter()
                .max_by(|&&a, &&b| {
                    pagerank[a]
                        .partial_cmp(&pagerank[b])
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .copied()
                .unwrap_or(0);
            let p = &tg.graph[NodeIndex::new(rep)].subsystem;
            if p.is_empty() { raw_name.clone() } else { p.clone() }
        };
        used_names.insert(chosen.clone());
        remap.insert(raw_name.clone(), chosen);
    }

    labels
        .into_iter()
        .map(|l| remap.get(&l).cloned().unwrap_or(l))
        .collect()
}

/// Runs transient graph analytics (PPR + $k$-core + Jaccard-stabilized clusters),
/// persists scores back to SQLite, and immediately drops the in-memory `petgraph`.
pub fn run_transient_analytics(store: &mut AtlasStore) -> Result<AnalyticsSummary> {
    let tg = TransientGraph::load_from_store(store)?;
    let nodes_analyzed = tg.graph.node_count();
    let edges_analyzed = tg.graph.edge_count();

    if nodes_analyzed == 0 {
        return Ok(AnalyticsSummary {
            nodes_analyzed: 0,
            edges_analyzed: 0,
            clusters_count: 0,
            max_k_core: 0,
            top_hubs: Vec::new(),
        });
    }

    let pr = compute_pagerank(&tg, 20);
    let kcore = compute_k_core(&tg);
    let max_k_core = kcore.iter().copied().max().unwrap_or(0);
    let clusters = compute_stabilized_clusters(&tg, &pr);

    let mut unique_clusters: HashSet<&str> = HashSet::new();
    let mut updates: Vec<(String, f64, String)> = Vec::with_capacity(nodes_analyzed);
    let mut hub_candidates: Vec<(String, String, f64)> = Vec::new();

    for idx in tg.graph.node_indices() {
        let i = idx.index();
        let node = &tg.graph[idx];
        // Blend PageRank (75%) + normalized k-core centrality (25%)
        let k_norm = if max_k_core > 0 {
            kcore[i] as f64 / max_k_core as f64
        } else {
            0.0
        };
        let score = (0.75 * pr[i] + 0.25 * k_norm).clamp(0.0, 1.0);
        unique_clusters.insert(clusters[i].as_str());
        updates.push((node.id.clone(), score, clusters[i].clone()));
        if matches!(node.kind.as_str(), "file" | "type" | "callable" | "data_channel") {
            hub_candidates.push((node.id.clone(), node.name.clone(), score));
        }
    }

    let clusters_count = unique_clusters.len();
    hub_candidates.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    hub_candidates.truncate(8);

    // Explicitly drop petgraph BEFORE writing back to SQLite to minimize peak RAM
    drop(tg);

    store.persist_graph_analytics(&updates)?;

    Ok(AnalyticsSummary {
        nodes_analyzed,
        edges_analyzed,
        clusters_count,
        max_k_core,
        top_hubs: hub_candidates,
    })
}

use anyhow::Result;
use codeatlas_core::{AtlasStore, GraphEdgeLite, GraphNodeLite};
use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSummary {
    pub nodes_analyzed: usize, pub edges_analyzed: usize, pub clusters_count: usize,
    pub max_k_core: u32, pub top_hubs: Vec<(String, String, f64)>,
}

pub struct TransientGraph {
    pub graph: DiGraph<GraphNodeLite, GraphEdgeLite>,
    pub id_to_idx: HashMap<String, NodeIndex>,
    pub in_degrees: Vec<u32>,
}

impl TransientGraph {
    pub fn load_from_store(store: &AtlasStore) -> Result<Self> {
        let (nodes, edges) = store.export_graph_snapshot()?;
        let (mut graph, mut id_to_idx) = (DiGraph::with_capacity(nodes.len(), edges.len()), HashMap::with_capacity(nodes.len()));
        for n in nodes { let id = n.id.clone(); id_to_idx.insert(id, graph.add_node(n)); }
        for e in edges {
            if let (Some(&s), Some(&d)) = (id_to_idx.get(&e.src_id), id_to_idx.get(&e.dst_id)) {
                if s != d { graph.add_edge(s, d, e); }
            }
        }
        let in_degrees = graph.node_indices().map(|i| {
            graph.edges_directed(i, Direction::Incoming).filter(|e| e.weight().kind != "contains").count() as u32
        }).collect();
        Ok(Self { graph, id_to_idx, in_degrees })
    }

    #[inline]
    pub fn hub_damp(&self, idx: NodeIndex) -> f64 {
        1.0 / (std::f64::consts::E + self.in_degrees.get(idx.index()).copied().unwrap_or(0) as f64).ln()
    }
}

pub fn compute_pagerank(tg: &TransientGraph, iterations: usize) -> Vec<f64> {
    let n = tg.graph.node_count();
    if n == 0 { return Vec::new(); }
    let (damping, base) = (0.85, 0.15 / n as f64);
    let (mut scores, mut next) = (vec![1.0 / n as f64; n], vec![0.0; n]);
    let out_w: Vec<f64> = tg.graph.node_indices().map(|i| {
        tg.graph.edges_directed(i, Direction::Outgoing)
            .filter(|e| e.weight().kind != "contains")
            .map(|e| tg.hub_damp(e.target())).sum()
    }).collect();

    for _ in 0..iterations {
        next.fill(base);
        let mut dangling = 0.0;
        for idx in tg.graph.node_indices() {
            let (i, wsum) = (idx.index(), out_w[idx.index()]);
            if wsum <= 0.0 { dangling += scores[i]; continue; }
            let share = damping * scores[i] / wsum;
            for e in tg.graph.edges_directed(idx, Direction::Outgoing).filter(|e| e.weight().kind != "contains") {
                next[e.target().index()] += share * tg.hub_damp(e.target());
            }
        }
        let d_add = damping * dangling / n as f64;
        for v in &mut next { *v += d_add; }
        std::mem::swap(&mut scores, &mut next);
    }
    let max_s = scores.iter().copied().fold(0.0f64, f64::max);
    if max_s > 0.0 { for s in &mut scores { *s /= max_s; } }
    scores
}

pub fn compute_k_core(tg: &TransientGraph) -> Vec<u32> {
    let n = tg.graph.node_count();
    if n == 0 { return Vec::new(); }
    let mut adj = vec![Vec::new(); n];
    for e in tg.graph.edge_indices() {
        if tg.graph[e].kind == "contains" { continue; }
        if let Some((u, v)) = tg.graph.edge_endpoints(e) {
            if u != v { adj[u.index()].push(v.index()); adj[v.index()].push(u.index()); }
        }
    }
    for nb in &mut adj { nb.sort_unstable(); nb.dedup(); }
    let mut deg: Vec<usize> = adj.iter().map(Vec::len).collect();
    let max_deg = deg.iter().copied().max().unwrap_or(0);
    let mut buckets = vec![Vec::new(); max_deg + 1];
    for (u, &d) in deg.iter().enumerate() { buckets[d].push(u); }

    let (mut core, mut removed, mut cur_k) = (vec![0u32; n], vec![false; n], 0usize);
    for d in 0..=max_deg {
        while let Some(u) = buckets[d].pop() {
            if removed[u] || deg[u] != d { continue; }
            removed[u] = true;
            cur_k = cur_k.max(d);
            core[u] = cur_k as u32;
            for &v in &adj[u] {
                if !removed[v] && deg[v] > d { deg[v] -= 1; buckets[deg[v]].push(v); }
            }
        }
    }
    core
}

pub fn compute_stabilized_clusters(tg: &TransientGraph, pagerank: &[f64]) -> Vec<String> {
    let n = tg.graph.node_count();
    if n == 0 { return Vec::new(); }
    let (mut prior_sets, mut labels): (BTreeMap<String, HashSet<usize>>, Vec<String>) = (BTreeMap::new(), Vec::with_capacity(n));
    for idx in tg.graph.node_indices() {
        let init = if tg.graph[idx].subsystem.is_empty() { "root".into() } else { tg.graph[idx].subsystem.clone() };
        prior_sets.entry(init.clone()).or_default().insert(idx.index());
        labels.push(init);
    }

    let mut w_adj = vec![Vec::new(); n];
    for e in tg.graph.edge_indices() {
        if let Some((u, v)) = tg.graph.edge_endpoints(e) {
            let w = match tg.graph[e].kind.as_str() {
                "contains" => 2.0, "emits" | "subscribes" | "reads_writes" | "configures" => 1.4,
                "calls" | "implements" | "extends" => 1.2, "imports" => 1.0, _ => 0.5,
            } * tg.hub_damp(u).min(tg.hub_damp(v));
            w_adj[u.index()].push((v.index(), w));
            w_adj[v.index()].push((u.index(), w));
        }
    }

    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| tg.graph[NodeIndex::new(a)].id.cmp(&tg.graph[NodeIndex::new(b)].id));
    for _ in 0..4 {
        let mut changed = 0;
        for &u in &order {
            if matches!(tg.graph[NodeIndex::new(u)].kind.as_str(), "data_channel" | "directory") || w_adj[u].is_empty() { continue; }
            let mut votes: BTreeMap<&str, f64> = BTreeMap::from([(labels[u].as_str(), 0.65)]);
            for &(v, w) in &w_adj[u] {
                if !matches!(tg.graph[NodeIndex::new(v)].kind.as_str(), "data_channel" | "directory") {
                    *votes.entry(labels[v].as_str()).or_default() += w;
                }
            }
            if let Some((best, _)) = votes.into_iter().max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.0.cmp(a.0))) {
                if best != labels[u] { labels[u] = best.into(); changed += 1; }
            }
        }
        if changed == 0 { break; }
    }

    let mut new_clusters: BTreeMap<String, HashSet<usize>> = BTreeMap::new();
    for (i, l) in labels.iter().enumerate() { new_clusters.entry(l.clone()).or_default().insert(i); }
    let (mut used, mut remap) = (HashSet::new(), HashMap::new());
    for (raw, members) in &new_clusters {
        let best = prior_sets.iter()
            .filter(|(p, _)| !used.contains(*p))
            .filter_map(|(p, pm)| {
                let u = members.union(pm).count() as f64;
                let j = if u > 0.0 { members.intersection(pm).count() as f64 / u } else { 0.0 };
                (j >= 0.35).then_some((p.clone(), j))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p)
            .unwrap_or_else(|| {
                let rep = members.iter().copied().max_by(|&a, &b| pagerank[a].total_cmp(&pagerank[b])).unwrap_or(0);
                let p = &tg.graph[NodeIndex::new(rep)].subsystem;
                if p.is_empty() { raw.clone() } else { p.clone() }
            });
        used.insert(best.clone());
        remap.insert(raw.clone(), best);
    }
    labels.into_iter().map(|l| remap.get(&l).cloned().unwrap_or(l)).collect()
}

pub fn run_transient_analytics(store: &mut AtlasStore) -> Result<AnalyticsSummary> {
    let tg = TransientGraph::load_from_store(store)?;
    let (nodes_analyzed, edges_analyzed) = (tg.graph.node_count(), tg.graph.edge_count());
    if nodes_analyzed == 0 {
        return Ok(AnalyticsSummary { nodes_analyzed: 0, edges_analyzed: 0, clusters_count: 0, max_k_core: 0, top_hubs: Vec::new() });
    }
    let pr = compute_pagerank(&tg, 20);
    let kcore = compute_k_core(&tg);
    let max_k_core = kcore.iter().copied().max().unwrap_or(0);
    let clusters = compute_stabilized_clusters(&tg, &pr);

    let (mut unique, mut updates, mut hubs) = (HashSet::new(), Vec::with_capacity(nodes_analyzed), Vec::new());
    for idx in tg.graph.node_indices() {
        let (i, node) = (idx.index(), &tg.graph[idx]);
        let score = (0.75 * pr[i] + 0.25 * if max_k_core > 0 { kcore[i] as f64 / max_k_core as f64 } else { 0.0 }).clamp(0.0, 1.0);
        unique.insert(clusters[i].as_str());
        updates.push((node.id.clone(), score, clusters[i].clone()));
        if matches!(node.kind.as_str(), "file" | "type" | "callable" | "data_channel") {
            hubs.push((node.id.clone(), node.name.clone(), score));
        }
    }
    let clusters_count = unique.len();
    hubs.sort_by(|a, b| b.2.total_cmp(&a.2));
    hubs.truncate(8);
    drop(tg);
    store.persist_graph_analytics(&updates)?;
    Ok(AnalyticsSummary { nodes_analyzed, edges_analyzed, clusters_count, max_k_core, top_hubs: hubs })
}

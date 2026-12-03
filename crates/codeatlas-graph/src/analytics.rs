use anyhow::Result;
use codeatlas_core::{AtlasStore, GraphEdgeLite, GraphNodeLite};
use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSummary {
    pub nodes_analyzed: usize, pub edges_analyzed: usize, pub clusters_count: usize,
    pub max_k_core: u32, pub top_hubs: Vec<(String, String, f64)>,
}

pub struct TransientGraph {
    pub graph: DiGraph<GraphNodeLite, GraphEdgeLite>,
    pub id_to_idx: HashMap<String, NodeIndex>,
    pub in_degrees: Vec<u32>,
    pub hub_damps: Vec<f64>,
}

impl TransientGraph {
    fn from_snapshot(nodes: Vec<GraphNodeLite>, edges: Vec<GraphEdgeLite>) -> Self {
        let (mut graph, mut id_to_idx) = (DiGraph::with_capacity(nodes.len(), edges.len()), HashMap::with_capacity(nodes.len()));
        for n in nodes { let id = n.id.clone(); id_to_idx.insert(id, graph.add_node(n)); }
        for e in edges {
            if let (Some(&s), Some(&d)) = (id_to_idx.get(&e.src_id), id_to_idx.get(&e.dst_id)) {
                if s != d { graph.add_edge(s, d, e); }
            }
        }
        let n = graph.node_count();
        let mut in_degrees = vec![0u32; n];
        for e in graph.edge_indices() {
            if graph[e].kind != "contains" {
                if let Some((_, dst)) = graph.edge_endpoints(e) { in_degrees[dst.index()] += 1; }
            }
        }
        let hub_damps: Vec<f64> = in_degrees.iter().map(|&d| 1.0 / (std::f64::consts::E + d as f64).ln()).collect();
        Self { graph, id_to_idx, in_degrees, hub_damps }
    }

    pub fn load_from_store(store: &AtlasStore) -> Result<Self> {
        let (nodes, edges) = store.export_graph_snapshot()?;
        Ok(Self::from_snapshot(nodes, edges))
    }

    pub fn load_for_analytics(store: &AtlasStore) -> Result<Self> {
        let (nodes, edges) = store.export_analytics_snapshot()?;
        Ok(Self::from_snapshot(nodes, edges))
    }

    #[inline]
    pub fn hub_damp(&self, idx: NodeIndex) -> f64 {
        self.hub_damps.get(idx.index()).copied().unwrap_or(1.0)
    }
}

/// Compact CSR PageRank with precomputed hub-damping weights (zero graph lookups or ln() inside iterations).
pub fn compute_pagerank(tg: &TransientGraph, iterations: usize) -> Vec<f64> {
    let n = tg.graph.node_count();
    if n == 0 { return Vec::new(); }

    let mut offsets = Vec::with_capacity(n + 1);
    let mut targets = Vec::with_capacity(tg.graph.edge_count());
    let mut out_w = Vec::with_capacity(n);
    offsets.push(0usize);
    for idx in tg.graph.node_indices() {
        let mut wsum = 0.0;
        for e in tg.graph.edges_directed(idx, Direction::Outgoing) {
            if e.weight().kind != "contains" {
                let t = e.target().index();
                targets.push(t);
                wsum += tg.hub_damps[t];
            }
        }
        offsets.push(targets.len());
        out_w.push(wsum);
    }

    let (damping, base) = (0.85, 0.15 / n as f64);
    let (mut scores, mut next) = (vec![1.0 / n as f64; n], vec![0.0; n]);
    let damps = &tg.hub_damps;

    for _ in 0..iterations {
        next.fill(base);
        let mut dangling = 0.0;
        for i in 0..n {
            let wsum = out_w[i];
            if wsum <= 0.0 { dangling += scores[i]; continue; }
            let share = damping * scores[i] / wsum;
            for &t in &targets[offsets[i]..offsets[i + 1]] {
                next[t] += share * damps[t];
            }
        }
        let d_add = damping * dangling / n as f64;
        for v in &mut next { *v += d_add; }
        std::mem::swap(&mut scores, &mut next);
    }
    let max_s = scores.iter().copied().fold(0.0f64, f64::max);
    if max_s > 0.0 {
        let inv = 1.0 / max_s;
        for s in &mut scores { *s *= inv; }
    }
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

/// Integer-indexed label propagation + O(N) overlap Jaccard stabilization (zero string clones in hot loop).
pub fn compute_stabilized_clusters(tg: &TransientGraph, pagerank: &[f64]) -> Vec<String> {
    let n = tg.graph.node_count();
    if n == 0 { return Vec::new(); }

    let mut name_to_cid: HashMap<&str, u32> = HashMap::new();
    let mut cid_names: Vec<&str> = Vec::new();
    let mut prior_cid: Vec<u32> = Vec::with_capacity(n);
    let mut skip_node: Vec<bool> = Vec::with_capacity(n);

    for idx in tg.graph.node_indices() {
        let node = &tg.graph[idx];
        let name = if node.subsystem.is_empty() { "root" } else { node.subsystem.as_str() };
        let cid = *name_to_cid.entry(name).or_insert_with(|| {
            let id = cid_names.len() as u32;
            cid_names.push(name);
            id
        });
        prior_cid.push(cid);
        // Anchor all structural code nodes (files, symbols, directories, channels) to their defining
        // subsystem so cross-crate calls never hijack symbols into another crate's subsystem.
        skip_node.push(matches!(node.kind.as_str(), "file" | "type" | "callable" | "data_channel" | "directory"));
    }

    let mut labels = prior_cid.clone();
    let mut w_adj = vec![Vec::new(); n];
    for e in tg.graph.edge_indices() {
        if let Some((u, v)) = tg.graph.edge_endpoints(e) {
            let (ui, vi) = (u.index(), v.index());
            let w = match tg.graph[e].kind.as_str() {
                "contains" => 2.0, "emits" | "subscribes" | "reads_writes" | "configures" => 1.4,
                "calls" | "implements" | "extends" => 1.2, "imports" => 1.0, _ => 0.5,
            } * tg.hub_damps[ui].min(tg.hub_damps[vi]);
            w_adj[ui].push((vi, w));
            w_adj[vi].push((ui, w));
        }
    }

    let mut order: Vec<usize> = (0..n).collect();
    order.sort_unstable_by(|&a, &b| tg.graph[NodeIndex::new(a)].id.cmp(&tg.graph[NodeIndex::new(b)].id));
    let mut votes: Vec<(u32, f64)> = Vec::with_capacity(16);

    for _ in 0..4 {
        let mut changed = 0;
        for &u in &order {
            if skip_node[u] || w_adj[u].is_empty() { continue; }
            votes.clear();
            votes.push((labels[u], 0.65));
            for &(v, w) in &w_adj[u] {
                if skip_node[v] { continue; }
                let lv = labels[v];
                if let Some(entry) = votes.iter_mut().find(|(c, _)| *c == lv) { entry.1 += w; }
                else { votes.push((lv, w)); }
            }
            if let Some(&(best, _)) = votes.iter().max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| cid_names[b.0 as usize].cmp(cid_names[a.0 as usize]))) {
                if best != labels[u] { labels[u] = best; changed += 1; }
            }
        }
        if changed == 0 { break; }
    }

    // O(N) overlap counting for Jaccard stabilization
    let k = cid_names.len();
    let (mut prior_cnt, mut new_cnt, mut best_rep) = (vec![0usize; k], vec![0usize; k], vec![(0usize, -1.0f64); k]);
    let mut overlaps: Vec<HashMap<u32, usize>> = vec![HashMap::new(); k];
    for i in 0..n {
        let (p, l) = (prior_cid[i] as usize, labels[i] as usize);
        prior_cnt[p] += 1;
        new_cnt[l] += 1;
        *overlaps[l].entry(prior_cid[i]).or_default() += 1;
        if pagerank[i] > best_rep[l].1 { best_rep[l] = (i, pagerank[i]); }
    }

    let mut raw_order: Vec<usize> = (0..k).filter(|&c| new_cnt[c] > 0).collect();
    raw_order.sort_unstable_by(|&a, &b| cid_names[a].cmp(cid_names[b]));
    let (mut used, mut remap) = (vec![false; k], vec![String::new(); k]);

    for raw in raw_order {
        let mut best_prior: Option<(usize, f64)> = None;
        for (&p_u32, &inter) in &overlaps[raw] {
            let p = p_u32 as usize;
            if used[p] { continue; }
            let union = new_cnt[raw] + prior_cnt[p] - inter;
            let j = if union > 0 { inter as f64 / union as f64 } else { 0.0 };
            if j >= 0.35 && best_prior.is_none_or(|(bp, bj)| j > bj || (j == bj && cid_names[p] < cid_names[bp])) {
                best_prior = Some((p, j));
            }
        }
        let chosen = if let Some((p, _)) = best_prior {
            used[p] = true;
            cid_names[p].to_string()
        } else {
            let rep_sub = &tg.graph[NodeIndex::new(best_rep[raw].0)].subsystem;
            if rep_sub.is_empty() { cid_names[raw].to_string() } else { rep_sub.clone() }
        };
        remap[raw] = chosen;
    }

    labels.into_iter().map(|l| remap[l as usize].clone()).collect()
}

pub fn run_transient_analytics(store: &mut AtlasStore) -> Result<AnalyticsSummary> {
    let tg = TransientGraph::load_for_analytics(store)?;
    let (nodes_analyzed, edges_analyzed) = (tg.graph.node_count(), tg.graph.edge_count());
    if nodes_analyzed == 0 {
        return Ok(AnalyticsSummary { nodes_analyzed: 0, edges_analyzed: 0, clusters_count: 0, max_k_core: 0, top_hubs: Vec::new() });
    }
    let pr = compute_pagerank(&tg, 20);
    let kcore = compute_k_core(&tg);
    let max_k_core = kcore.iter().copied().max().unwrap_or(0);
    let clusters = compute_stabilized_clusters(&tg, &pr);

    let (mut unique, mut updates, mut hubs) = (HashSet::new(), Vec::new(), Vec::new());
    let inv_k = if max_k_core > 0 { 0.25 / max_k_core as f64 } else { 0.0 };
    for idx in tg.graph.node_indices() {
        let (i, node) = (idx.index(), &tg.graph[idx]);
        let mut score = (0.75 * pr[i] + kcore[i] as f64 * inv_k).clamp(0.0, 1.0);
        if node.is_test {
            score *= 0.15;
        }
        unique.insert(clusters[i].as_str());
        let sub_changed = clusters[i] != node.subsystem;
        if (score - node.rank_score).abs() >= 1e-3 || sub_changed {
            updates.push((node.id.clone(), score, sub_changed.then(|| clusters[i].clone())));
        }
        if matches!(node.kind.as_str(), "file" | "type" | "callable" | "data_channel") {
            hubs.push((node.id.clone(), node.name.clone(), score));
        }
    }
    let clusters_count = unique.len();
    hubs.sort_unstable_by(|a, b| b.2.total_cmp(&a.2));
    hubs.truncate(8);
    drop(tg);
    store.persist_graph_analytics(&updates)?;
    Ok(AnalyticsSummary { nodes_analyzed, edges_analyzed, clusters_count, max_k_core, top_hubs: hubs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeatlas_core::{Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord, resolve_project_identity};

    #[test]
    fn preserves_defining_subsystem_and_deprioritizes_test_nodes() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&tmp.path().join("g.db")).unwrap();
        let files = vec![
            FileRecord { path: "crates/cli/src/ops.rs".into(), language: "rust".into(), content_hash: "h1".into(), size_bytes: 50, line_count: 10, mtime_secs: 0 },
            FileRecord { path: "crates/core/src/store.rs".into(), language: "rust".into(), content_hash: "h2".into(), size_bytes: 50, line_count: 10, mtime_secs: 0 },
        ];
        let mut test_fn = NodeRecord::simple("sym:crates/cli/src/ops.rs#test_runner", NodeKind::Callable, "test_runner", "crates/cli/src/ops.rs", "rust", "ht", 0.25, "crates/cli");
        test_fn.is_test = true;
        let nodes = vec![
            NodeRecord::simple("file:crates/cli/src/ops.rs", NodeKind::File, "ops.rs", "crates/cli/src/ops.rs", "rust", "h1", 0.7, "crates/cli"),
            NodeRecord::simple("sym:crates/cli/src/ops.rs#run_cmd", NodeKind::Callable, "run_cmd", "crates/cli/src/ops.rs", "rust", "hc", 0.6, "crates/cli"),
            test_fn,
            NodeRecord::simple("file:crates/core/src/store.rs", NodeKind::File, "store.rs", "crates/core/src/store.rs", "rust", "h2", 0.7, "crates/core"),
            NodeRecord::simple("sym:crates/core/src/store.rs#open_db", NodeKind::Callable, "open_db", "crates/core/src/store.rs", "rust", "ho", 0.6, "crates/core"),
            NodeRecord::simple("sym:crates/core/src/store.rs#query_db", NodeKind::Callable, "query_db", "crates/core/src/store.rs", "rust", "hq", 0.6, "crates/core"),
        ];
        let edges = vec![
            EdgeRecord::new("file:crates/cli/src/ops.rs", "sym:crates/cli/src/ops.rs#run_cmd", EdgeKind::Contains, Confidence::ResolvedAst, ""),
            EdgeRecord::new("file:crates/cli/src/ops.rs", "sym:crates/cli/src/ops.rs#test_runner", EdgeKind::Contains, Confidence::ResolvedAst, ""),
            EdgeRecord::new("file:crates/core/src/store.rs", "sym:crates/core/src/store.rs#open_db", EdgeKind::Contains, Confidence::ResolvedAst, ""),
            EdgeRecord::new("file:crates/core/src/store.rs", "sym:crates/core/src/store.rs#query_db", EdgeKind::Contains, Confidence::ResolvedAst, ""),
            EdgeRecord::new("sym:crates/cli/src/ops.rs#run_cmd", "sym:crates/core/src/store.rs#open_db", EdgeKind::Calls, Confidence::HeuristicName, "open_db"),
            EdgeRecord::new("sym:crates/cli/src/ops.rs#run_cmd", "sym:crates/core/src/store.rs#query_db", EdgeKind::Calls, Confidence::HeuristicName, "query_db"),
            EdgeRecord::new("sym:crates/cli/src/ops.rs#test_runner", "sym:crates/core/src/store.rs#open_db", EdgeKind::Calls, Confidence::HeuristicName, "open_db"),
            EdgeRecord::new("sym:crates/cli/src/ops.rs#test_runner", "sym:crates/core/src/store.rs#query_db", EdgeKind::Calls, Confidence::HeuristicName, "query_db"),
        ];
        store.apply_incremental_update(&id, &[], &files, &nodes, &edges).unwrap();
        run_transient_analytics(&mut store).unwrap();

        let (snap, _) = store.export_graph_snapshot().unwrap();
        let run_cmd = snap.iter().find(|n| n.id == "sym:crates/cli/src/ops.rs#run_cmd").unwrap();
        let open_db = snap.iter().find(|n| n.id == "sym:crates/core/src/store.rs#open_db").unwrap();
        let runner = snap.iter().find(|n| n.id == "sym:crates/cli/src/ops.rs#test_runner").unwrap();
        assert_eq!(run_cmd.subsystem, "crates/cli");
        assert_eq!(open_db.subsystem, "crates/core");
        assert!(runner.rank_score < run_cmd.rank_score, "test rank {} >= prod rank {}", runner.rank_score, run_cmd.rank_score);
    }
}

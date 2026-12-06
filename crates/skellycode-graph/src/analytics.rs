use anyhow::Result;
use serde::{Deserialize, Serialize};
use skellycode_core::{BridgeNodeLite, CompactEdge, EdgeKind, SkellyStore};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSummary {
    pub nodes_analyzed: usize,
    pub edges_analyzed: usize,
    pub clusters_count: usize,
    pub max_k_core: u32,
    pub top_hubs: Vec<(String, String, f64)>,
}

/// Compact flat-CSR directed graph for hub-damped `bridge` queries (zero `petgraph` overhead).
pub struct TransientGraph {
    pub nodes: Vec<BridgeNodeLite>,
    pub id_to_idx: HashMap<String, u32>,
    pub in_degrees: Vec<u32>,
    pub deg_penalties: Vec<f64>,
    pub out_offsets: Vec<usize>,
    pub out_targets: Vec<u32>,
    pub out_edges: Vec<CompactEdge>,
    pub in_offsets: Vec<usize>,
    pub in_sources: Vec<u32>,
    pub in_edges: Vec<CompactEdge>,
}

impl TransientGraph {
    fn from_bridge_snapshot(
        nodes: Vec<BridgeNodeLite>,
        edges: Vec<(u32, u32, CompactEdge)>,
    ) -> Self {
        let n = nodes.len();
        let mut id_to_idx = HashMap::with_capacity(n);
        for (i, node) in nodes.iter().enumerate() {
            id_to_idx.insert(node.id.clone(), i as u32);
        }
        let mut out_deg = vec![0usize; n];
        let mut in_deg_all = vec![0usize; n];
        let mut in_degrees = vec![0u32; n];
        let mut valid_edges = 0usize;
        for &(u, v, e) in &edges {
            let (ui, vi) = (u as usize, v as usize);
            if ui < n && vi < n {
                out_deg[ui] += 1;
                in_deg_all[vi] += 1;
                if e.kind != EdgeKind::Contains {
                    in_degrees[vi] += 1;
                }
                valid_edges += 1;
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

        let mut out_targets = vec![0u32; valid_edges];
        let mut out_edges = vec![
            CompactEdge {
                kind: EdgeKind::Imports,
                confidence: skellycode_core::Confidence::HeuristicName
            };
            valid_edges
        ];
        let mut in_sources = vec![0u32; valid_edges];
        let mut in_edges = vec![
            CompactEdge {
                kind: EdgeKind::Imports,
                confidence: skellycode_core::Confidence::HeuristicName
            };
            valid_edges
        ];
        let mut out_cur = out_offsets[..n].to_vec();
        let mut in_cur = in_offsets[..n].to_vec();

        for (u, v, e) in edges {
            let (ui, vi) = (u as usize, v as usize);
            if ui < n && vi < n {
                let op = out_cur[ui];
                out_targets[op] = v;
                out_edges[op] = e;
                out_cur[ui] = op + 1;

                let ip = in_cur[vi];
                in_sources[ip] = u;
                in_edges[ip] = e;
                in_cur[vi] = ip + 1;
            }
        }
        let deg_penalties: Vec<f64> = in_degrees
            .iter()
            .map(|&d| 0.65 * (1.0 + d as f64).ln())
            .collect();
        Self {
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

    pub fn from_parts(nodes: Vec<BridgeNodeLite>, edges: Vec<(u32, u32, CompactEdge)>) -> Self {
        Self::from_bridge_snapshot(nodes, edges)
    }

    pub fn load_from_store(store: &SkellyStore) -> Result<Self> {
        let (nodes, edges) = store.export_bridge_snapshot()?;
        Ok(Self::from_bridge_snapshot(nodes, edges))
    }

    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

/// Compact CSR PageRank on raw `(u32, u32)` non-contains edges.
fn compute_pagerank_csr(
    n: usize,
    edges: &[(u32, u32)],
    hub_damps: &[f64],
    iterations: usize,
) -> Vec<f64> {
    if n == 0 {
        return Vec::new();
    }
    let mut out_deg = vec![0u32; n];
    let mut valid = 0usize;
    for &(u, v) in edges {
        if (u as usize) < n && (v as usize) < n {
            out_deg[u as usize] += 1;
            valid += 1;
        }
    }
    let mut offsets = Vec::with_capacity(n + 1);
    offsets.push(0usize);
    for &d in &out_deg {
        offsets.push(offsets.last().unwrap() + d as usize);
    }
    let mut targets = vec![0u32; valid];
    let mut cursor = offsets[..n].to_vec();
    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui < n && vi < n {
            let pos = cursor[ui];
            targets[pos] = v;
            cursor[ui] = pos + 1;
        }
    }
    let mut out_w = vec![0.0f64; n];
    for i in 0..n {
        let mut wsum = 0.0;
        for &t in &targets[offsets[i]..offsets[i + 1]] {
            wsum += hub_damps[t as usize];
        }
        out_w[i] = wsum;
    }

    let (damping, base) = (0.85, 0.15 / n as f64);
    let (mut scores, mut next) = (vec![1.0 / n as f64; n], vec![0.0; n]);
    for _ in 0..iterations {
        next.fill(base);
        let mut dangling = 0.0;
        for i in 0..n {
            let wsum = out_w[i];
            if wsum <= 0.0 {
                dangling += scores[i];
                continue;
            }
            let share = damping * scores[i] / wsum;
            for &t in &targets[offsets[i]..offsets[i + 1]] {
                let ti = t as usize;
                next[ti] += share * hub_damps[ti];
            }
        }
        let d_add = damping * dangling / n as f64;
        for v in &mut next {
            *v += d_add;
        }
        std::mem::swap(&mut scores, &mut next);
    }
    let max_s = scores.iter().copied().fold(0.0f64, f64::max);
    if max_s > 0.0 {
        let inv = 1.0 / max_s;
        for s in &mut scores {
            *s *= inv;
        }
    }
    scores
}

fn compute_k_core_compact(n: usize, edges: &[(u32, u32)]) -> Vec<u32> {
    if n == 0 {
        return Vec::new();
    }
    let mut adj: Vec<Vec<u32>> = vec![Vec::new(); n];
    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui < n && vi < n && u != v {
            adj[ui].push(v);
            adj[vi].push(u);
        }
    }
    for nb in &mut adj {
        nb.sort_unstable();
        nb.dedup();
    }
    let mut deg: Vec<usize> = adj.iter().map(Vec::len).collect();
    let max_deg = deg.iter().copied().max().unwrap_or(0);
    let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); max_deg + 1];
    for (u, &d) in deg.iter().enumerate() {
        buckets[d].push(u);
    }

    let (mut core, mut removed, mut cur_k) = (vec![0u32; n], vec![false; n], 0usize);
    for d in 0..=max_deg {
        while let Some(u) = buckets[d].pop() {
            if removed[u] || deg[u] != d {
                continue;
            }
            removed[u] = true;
            cur_k = cur_k.max(d);
            core[u] = cur_k as u32;
            for &v_u32 in &adj[u] {
                let v = v_u32 as usize;
                if !removed[v] && deg[v] > d {
                    deg[v] -= 1;
                    buckets[deg[v]].push(v);
                }
            }
        }
    }
    core
}

pub fn run_transient_analytics(store: &mut SkellyStore) -> Result<AnalyticsSummary> {
    let (nodes, non_contains_edges, total_edges) = store.export_compact_analytics_snapshot()?;
    let nodes_analyzed = nodes.len();
    if nodes_analyzed == 0 {
        return Ok(AnalyticsSummary {
            nodes_analyzed: 0,
            edges_analyzed: 0,
            clusters_count: 0,
            max_k_core: 0,
            top_hubs: Vec::new(),
        });
    }
    let mut in_degrees = vec![0u32; nodes_analyzed];
    for &(_, v) in &non_contains_edges {
        if (v as usize) < nodes_analyzed {
            in_degrees[v as usize] += 1;
        }
    }
    let hub_damps: Vec<f64> = in_degrees
        .iter()
        .map(|&d| 1.0 / (std::f64::consts::E + d as f64).ln())
        .collect();

    let pr = compute_pagerank_csr(nodes_analyzed, &non_contains_edges, &hub_damps, 20);
    let kcore = compute_k_core_compact(nodes_analyzed, &non_contains_edges);
    let max_k_core = kcore.iter().copied().max().unwrap_or(0);

    let mut updates = Vec::new();
    let mut top_hub_idxs: Vec<(usize, f64)> = Vec::with_capacity(9);
    let inv_k = if max_k_core > 0 {
        0.25 / max_k_core as f64
    } else {
        0.0
    };
    for (i, node) in nodes.iter().enumerate() {
        let mut score = (0.75 * pr[i] + kcore[i] as f64 * inv_k).clamp(0.0, 1.0);
        if node.is_test {
            score *= 0.15;
        }
        if (score - node.rank_score).abs() >= 1e-3 {
            updates.push((node.rowid, score));
        }
        if node.is_hub_kind {
            if top_hub_idxs.len() < 8 {
                top_hub_idxs.push((i, score));
                if top_hub_idxs.len() == 8 {
                    top_hub_idxs.sort_by(|a, b| b.1.total_cmp(&a.1));
                }
            } else if score > top_hub_idxs[7].1 {
                top_hub_idxs[7] = (i, score);
                let mut j = 7;
                while j > 0 && top_hub_idxs[j].1 > top_hub_idxs[j - 1].1 {
                    top_hub_idxs.swap(j, j - 1);
                    j -= 1;
                }
            }
        }
    }
    if top_hub_idxs.len() < 8 {
        top_hub_idxs.sort_by(|a, b| b.1.total_cmp(&a.1));
    }
    let hubs: Vec<(String, String, f64)> = top_hub_idxs
        .into_iter()
        .map(|(i, s)| (nodes[i].id.clone(), nodes[i].name.clone(), s))
        .collect();
    drop(non_contains_edges);
    drop(nodes);
    store.persist_rank_scores_by_rowid(&updates)?;
    let clusters_count = store.subsystem_count()?;
    Ok(AnalyticsSummary {
        nodes_analyzed,
        edges_analyzed: total_edges,
        clusters_count,
        max_k_core,
        top_hubs: hubs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use skellycode_core::{
        Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord,
        resolve_project_identity,
    };

    #[test]
    fn preserves_defining_subsystem_and_deprioritizes_test_nodes() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("g.db")).unwrap();
        let files = vec![
            FileRecord {
                path: "crates/cli/src/ops.rs".into(),
                language: "rust".into(),
                content_hash: "h1".into(),
                size_bytes: 50,
                line_count: 10,
                mtime_secs: 0,
            },
            FileRecord {
                path: "crates/core/src/store.rs".into(),
                language: "rust".into(),
                content_hash: "h2".into(),
                size_bytes: 50,
                line_count: 10,
                mtime_secs: 0,
            },
        ];
        let mut test_fn = NodeRecord::simple(
            "sym:crates/cli/src/ops.rs#test_runner",
            NodeKind::Callable,
            "test_runner",
            "crates/cli/src/ops.rs",
            "rust",
            "ht",
            0.25,
            "crates/cli",
        );
        test_fn.is_test = true;
        let nodes = vec![
            NodeRecord::simple(
                "file:crates/cli/src/ops.rs",
                NodeKind::File,
                "ops.rs",
                "crates/cli/src/ops.rs",
                "rust",
                "h1",
                0.7,
                "crates/cli",
            ),
            NodeRecord::simple(
                "sym:crates/cli/src/ops.rs#run_cmd",
                NodeKind::Callable,
                "run_cmd",
                "crates/cli/src/ops.rs",
                "rust",
                "hc",
                0.6,
                "crates/cli",
            ),
            test_fn,
            NodeRecord::simple(
                "file:crates/core/src/store.rs",
                NodeKind::File,
                "store.rs",
                "crates/core/src/store.rs",
                "rust",
                "h2",
                0.7,
                "crates/core",
            ),
            NodeRecord::simple(
                "sym:crates/core/src/store.rs#open_db",
                NodeKind::Callable,
                "open_db",
                "crates/core/src/store.rs",
                "rust",
                "ho",
                0.6,
                "crates/core",
            ),
            NodeRecord::simple(
                "sym:crates/core/src/store.rs#query_db",
                NodeKind::Callable,
                "query_db",
                "crates/core/src/store.rs",
                "rust",
                "hq",
                0.6,
                "crates/core",
            ),
        ];
        let edges = vec![
            EdgeRecord::new(
                "file:crates/cli/src/ops.rs",
                "sym:crates/cli/src/ops.rs#run_cmd",
                EdgeKind::Contains,
                Confidence::ResolvedAst,
                "",
            ),
            EdgeRecord::new(
                "file:crates/cli/src/ops.rs",
                "sym:crates/cli/src/ops.rs#test_runner",
                EdgeKind::Contains,
                Confidence::ResolvedAst,
                "",
            ),
            EdgeRecord::new(
                "file:crates/core/src/store.rs",
                "sym:crates/core/src/store.rs#open_db",
                EdgeKind::Contains,
                Confidence::ResolvedAst,
                "",
            ),
            EdgeRecord::new(
                "file:crates/core/src/store.rs",
                "sym:crates/core/src/store.rs#query_db",
                EdgeKind::Contains,
                Confidence::ResolvedAst,
                "",
            ),
            EdgeRecord::new(
                "sym:crates/cli/src/ops.rs#run_cmd",
                "sym:crates/core/src/store.rs#open_db",
                EdgeKind::Calls,
                Confidence::HeuristicName,
                "open_db",
            ),
            EdgeRecord::new(
                "sym:crates/cli/src/ops.rs#run_cmd",
                "sym:crates/core/src/store.rs#query_db",
                EdgeKind::Calls,
                Confidence::HeuristicName,
                "query_db",
            ),
            EdgeRecord::new(
                "sym:crates/cli/src/ops.rs#test_runner",
                "sym:crates/core/src/store.rs#open_db",
                EdgeKind::Calls,
                Confidence::HeuristicName,
                "open_db",
            ),
            EdgeRecord::new(
                "sym:crates/cli/src/ops.rs#test_runner",
                "sym:crates/core/src/store.rs#query_db",
                EdgeKind::Calls,
                Confidence::HeuristicName,
                "query_db",
            ),
        ];
        store
            .apply_incremental_update(&id, &[], &files, &nodes, &edges)
            .unwrap();
        run_transient_analytics(&mut store).unwrap();

        let (snap, _) = store.export_graph_snapshot().unwrap();
        let run_cmd = snap
            .iter()
            .find(|n| n.id == "sym:crates/cli/src/ops.rs#run_cmd")
            .unwrap();
        let open_db = snap
            .iter()
            .find(|n| n.id == "sym:crates/core/src/store.rs#open_db")
            .unwrap();
        let runner = snap
            .iter()
            .find(|n| n.id == "sym:crates/cli/src/ops.rs#test_runner")
            .unwrap();
        assert_eq!(run_cmd.subsystem, "crates/cli");
        assert_eq!(open_db.subsystem, "crates/core");
        assert!(
            runner.rank_score < run_cmd.rank_score,
            "test rank {} >= prod rank {}",
            runner.rank_score,
            run_cmd.rank_score
        );
    }
}

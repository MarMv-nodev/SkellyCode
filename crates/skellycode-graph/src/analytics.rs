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

/// Flat-CSR Batagelj–Zaveršnik O(V + E) k-core decomposition (zero per-node Vec allocations).
fn compute_k_core_compact(n: usize, edges: &[(u32, u32)]) -> Vec<u32> {
    if n == 0 {
        return Vec::new();
    }
    let mut raw_deg = vec![0usize; n];
    let mut total_half_edges = 0usize;
    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui < n && vi < n && u != v {
            raw_deg[ui] += 1;
            raw_deg[vi] += 1;
            total_half_edges += 2;
        }
    }
    let mut offsets = Vec::with_capacity(n + 1);
    offsets.push(0usize);
    for &d in &raw_deg {
        offsets.push(offsets.last().unwrap() + d);
    }
    drop(raw_deg);

    let mut neighbors = vec![0u32; total_half_edges];
    let mut cursor = offsets[..n].to_vec();
    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui < n && vi < n && u != v {
            let pu = cursor[ui];
            neighbors[pu] = v;
            cursor[ui] = pu + 1;

            let pv = cursor[vi];
            neighbors[pv] = u;
            cursor[vi] = pv + 1;
        }
    }
    drop(cursor);

    // Deduplicate each vertex's undirected adjacency slice in-place without reallocating.
    let mut deg = vec![0u32; n];
    let mut max_deg = 0usize;
    for u in 0..n {
        let start = offsets[u];
        let end = offsets[u + 1];
        if start < end {
            let slice = &mut neighbors[start..end];
            slice.sort_unstable();
            let mut write = 1usize;
            for read in 1..slice.len() {
                if slice[read] != slice[write - 1] {
                    slice[write] = slice[read];
                    write += 1;
                }
            }
            deg[u] = write as u32;
            max_deg = max_deg.max(write);
        }
    }
    let init_deg = deg.clone();

    // Flat bin-sort ordering of vertices by degree.
    let mut bin = vec![0usize; max_deg + 1];
    for &d in &deg {
        bin[d as usize] += 1;
    }
    let mut start = 0usize;
    for b in &mut bin {
        let count = *b;
        *b = start;
        start += count;
    }
    let mut pos = vec![0usize; n];
    let mut vert = vec![0u32; n];
    for v in 0..n {
        let d = deg[v] as usize;
        let p = bin[d];
        pos[v] = p;
        vert[p] = v as u32;
        bin[d] = p + 1;
    }
    for d in (1..=max_deg).rev() {
        bin[d] = bin[d - 1];
    }
    bin[0] = 0;

    // Peel vertices in non-decreasing degree order; final `deg[v]` is the exact core number.
    for i in 0..n {
        let v = vert[i] as usize;
        let dv = deg[v];
        let n_start = offsets[v];
        let n_end = n_start + init_deg[v] as usize;
        for &u_u32 in &neighbors[n_start..n_end] {
            let u = u_u32 as usize;
            if deg[u] > dv {
                let du = deg[u] as usize;
                let pu = pos[u];
                let pw = bin[du];
                let w = vert[pw] as usize;
                if u != w {
                    pos[u] = pw;
                    pos[w] = pu;
                    vert[pu] = w as u32;
                    vert[pw] = u as u32;
                }
                bin[du] += 1;
                deg[u] -= 1;
            }
        }
    }
    deg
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

    fn reference_k_core(n: usize, edges: &[(u32, u32)]) -> Vec<u32> {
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

    #[test]
    fn k_core_csr_matches_reference_across_cliques_bridges_and_disconnected_components() {
        // Component 1: K4 clique (nodes 0..4, core 3) bridged via (3, 4) to K3 (nodes 4..7, core 2)
        // with a pendant tail 6 -> 7 -> 8 (core 1).
        // Component 2: isolated node 9 (core 0).
        // Component 3: 4-cycle 10-11-12-13 (core 2).
        let edges = vec![
            // K4
            (0, 1),
            (0, 2),
            (0, 3),
            (1, 2),
            (1, 3),
            (2, 3),
            // Bridge to K3
            (3, 4),
            // K3
            (4, 5),
            (5, 6),
            (6, 4),
            // Pendant tail
            (6, 7),
            (7, 8),
            // Disconnected 4-cycle
            (10, 11),
            (11, 12),
            (12, 13),
            (13, 10),
        ];
        let got = compute_k_core_compact(14, &edges);
        let expected = vec![3, 3, 3, 3, 2, 2, 2, 1, 1, 0, 2, 2, 2, 2];
        assert_eq!(got, expected);
        assert_eq!(got, reference_k_core(14, &edges));

        // Deterministic medium pseudo-random graph (250 nodes, ~1,200 edges) must match reference exactly.
        let n = 250usize;
        let mut med_edges = Vec::new();
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        for _ in 0..1_200 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let u = ((seed >> 16) as usize % n) as u32;
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let v = ((seed >> 16) as usize % n) as u32;
            med_edges.push((u, v));
        }
        assert_eq!(
            compute_k_core_compact(n, &med_edges),
            reference_k_core(n, &med_edges)
        );
    }

    #[test]
    fn k_core_csr_deduplicates_parallel_edges_and_ignores_self_loops_and_oob() {
        // Repeated directed/reverse edges between 0 and 1 must count as a single undirected edge (core 1),
        // self-loops (0, 0) and out-of-bounds endpoints (1, 99) must be ignored cleanly.
        let edges = vec![
            (0, 1),
            (0, 1),
            (1, 0),
            (1, 0),
            (0, 0),
            (1, 1),
            (1, 99),
            (99, 0),
            (500, 600),
        ];
        let got = compute_k_core_compact(3, &edges);
        assert_eq!(got, vec![1, 1, 0]);
        assert_eq!(got, reference_k_core(3, &edges));
    }

    #[test]
    fn k_core_csr_handles_empty_graph_and_edgeless_nodes() {
        assert!(compute_k_core_compact(0, &[]).is_empty());
        assert!(compute_k_core_compact(0, &[(0, 1)]).is_empty());
        assert_eq!(compute_k_core_compact(5, &[]), vec![0, 0, 0, 0, 0]);
    }
}

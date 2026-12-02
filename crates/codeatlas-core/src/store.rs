use crate::identity::ProjectIdentity;
use crate::model::{
    Confidence, DirectorySummary, EdgeKind, EdgeRecord, FileOutline, FileRecord, NodeKind,
    NodeRecord, OverviewReport, ScaleTier, SearchHit, SemanticAnnotation, TraverseDirection,
    TraverseItem, TraverseReport,
};
use crate::tokenizer::{build_fts_query, tokenize_code};
use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

const SCHEMA_VERSION: &str = "1";

pub struct AtlasStore {
    conn: Connection,
}

impl AtlasStore {
    /// Opens (or creates) a project-isolated SQLite WAL+FTS5 store with concurrency-safe PRAGMAs.
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;

        // Mandatory SQLite WAL concurrency and low-RAM settings:
        // - WAL: concurrent readers don't block writers
        // - synchronous=NORMAL: crash-safe in WAL mode, fast writes
        // - busy_timeout=5000: waits cleanly for concurrent writer
        // - cache_size=-16000: caps SQLite RAM cache to ~16 MiB
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            PRAGMA cache_size = -16000;
            ",
        )?;

        let mut store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&mut self) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                path TEXT PRIMARY KEY,
                language TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                line_count INTEGER NOT NULL,
                mtime_secs INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                language TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                signature TEXT NOT NULL,
                doc TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                rank_score REAL NOT NULL DEFAULT 0.0,
                subsystem TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_nodes_path ON nodes(path);
            CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
            CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name);
            CREATE INDEX IF NOT EXISTS idx_nodes_subsystem ON nodes(subsystem);

            CREATE TABLE IF NOT EXISTS edges (
                src_id TEXT NOT NULL,
                dst_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                confidence TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (src_id, dst_id, kind)
            );
            CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_id);
            CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_id);
            CREATE INDEX IF NOT EXISTS idx_edges_kind ON edges(kind);

            CREATE TABLE IF NOT EXISTS annotations_index (
                target_id TEXT PRIMARY KEY,
                source_layer TEXT NOT NULL,
                summary TEXT NOT NULL,
                tags TEXT NOT NULL,
                invariants TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                lamport INTEGER NOT NULL,
                machine_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                stale INTEGER NOT NULL DEFAULT 0
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
                entity_id UNINDEXED,
                kind UNINDEXED,
                path UNINDEXED,
                name_tokens,
                path_tokens,
                doc_tokens,
                annotation_tokens,
                tokenize = 'unicode61'
            );

            CREATE TABLE IF NOT EXISTS embeddings (
                entity_id TEXT PRIMARY KEY,
                model_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                dims INTEGER NOT NULL,
                vector BLOB NOT NULL
            );
            ",
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
            params![SCHEMA_VERSION],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_indexed_file_hashes(&self) -> Result<HashMap<String, String>> {
        let mut stmt = self.conn.prepare("SELECT path, content_hash FROM files")?;
        let mut map = HashMap::new();
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        for r in rows {
            let (p, h) = r?;
            map.insert(p, h);
        }
        Ok(map)
    }

    pub fn file_count(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?;
        Ok(count as usize)
    }

    /// Applies an incremental file diff inside a single short `BEGIN IMMEDIATE` transaction.
    pub fn apply_incremental_update(
        &mut self,
        identity: &ProjectIdentity,
        removed_paths: &[String],
        files: &[FileRecord],
        nodes: &[NodeRecord],
        edges: &[EdgeRecord],
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Delete removed and changed file entries + their nodes/edges/FTS rows
        let mut dirty_paths: HashSet<&str> = HashSet::new();
        for p in removed_paths {
            dirty_paths.insert(p.as_str());
        }
        for f in files {
            dirty_paths.insert(f.path.as_str());
        }

        for p in &dirty_paths {
            tx.execute(
                "DELETE FROM edges WHERE src_id IN (SELECT id FROM nodes WHERE path = ?1)
                 OR (dst_id IN (SELECT id FROM nodes WHERE path = ?1) AND kind = 'configures' AND src_id LIKE 'chan:%')",
                params![p],
            )?;
            tx.execute("DELETE FROM search_fts WHERE path = ?1", params![p])?;
            tx.execute("DELETE FROM nodes WHERE path = ?1", params![p])?;
            tx.execute("DELETE FROM files WHERE path = ?1", params![p])?;
        }

        {
            let mut f_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO files (path, language, content_hash, size_bytes, line_count, mtime_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for f in files {
                f_stmt.execute(params![
                    f.path,
                    f.language,
                    f.content_hash,
                    f.size_bytes as i64,
                    f.line_count as i64,
                    f.mtime_secs
                ])?;
            }
        }

        {
            let mut n_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO nodes
                 (id, kind, name, path, language, start_line, end_line, signature, doc, content_hash, rank_score, subsystem)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            let mut fts_stmt = tx.prepare_cached(
                "INSERT INTO search_fts (entity_id, kind, path, name_tokens, path_tokens, doc_tokens, annotation_tokens)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, '')",
            )?;
            for n in nodes {
                n_stmt.execute(params![
                    n.id,
                    n.kind.as_str(),
                    n.name,
                    n.path,
                    n.language,
                    n.start_line as i64,
                    n.end_line as i64,
                    n.signature,
                    n.doc,
                    n.content_hash,
                    n.rank_score,
                    n.subsystem
                ])?;
                let name_tok = tokenize_code(&format!("{} {}", n.name, n.signature));
                let path_tok = tokenize_code(&n.path);
                let doc_tok = tokenize_code(&n.doc);
                fts_stmt.execute(params![
                    n.id,
                    n.kind.as_str(),
                    n.path,
                    name_tok,
                    path_tok,
                    doc_tok
                ])?;
            }
        }

        {
            let mut e_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO edges (src_id, dst_id, kind, confidence, metadata)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for e in edges {
                e_stmt.execute(params![
                    e.src_id,
                    e.dst_id,
                    e.kind.as_str(),
                    e.confidence.as_str(),
                    e.metadata
                ])?;
            }
        }

        // Refresh directory nodes from current files table
        tx.execute("DELETE FROM nodes WHERE kind IN ('directory', 'repo')", [])?;
        tx.execute(
            "DELETE FROM search_fts WHERE kind IN ('directory', 'repo')",
            [],
        )?;

        // Garbage-collect orphaned DataChannel nodes whose referencing files were removed
        tx.execute(
            "DELETE FROM search_fts WHERE entity_id IN (
                 SELECT id FROM nodes
                 WHERE kind = 'data_channel'
                   AND id NOT IN (SELECT src_id FROM edges UNION SELECT dst_id FROM edges)
             )",
            [],
        )?;
        tx.execute(
            "DELETE FROM nodes
             WHERE kind = 'data_channel'
               AND id NOT IN (SELECT src_id FROM edges UNION SELECT dst_id FROM edges)",
            [],
        )?;

        let total_files: i64 = tx.query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?;
        let tier = ScaleTier::from_file_count(total_files as usize);

        // Insert repo root node
        let repo_name = identity
            .worktree_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("repo")
            .to_string();
        tx.execute(
            "INSERT OR REPLACE INTO nodes (id, kind, name, path, language, start_line, end_line, signature, doc, content_hash, rank_score, subsystem)
             VALUES ('repo:root', 'repo', ?1, '.', 'multi', 0, 0, ?2, '', '', 1.0, 'root')",
            params![repo_name, format!("{} files ({})", total_files, tier.as_str())],
        )?;

        // Collect unique directories and compute Merkle-like directory content hashes
        let mut dir_hashes: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        {
            let mut stmt = tx.prepare("SELECT path, content_hash FROM files ORDER BY path")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for r in rows {
                let (path, hash) = r?;
                let dir = Path::new(&path)
                    .parent()
                    .map(|p| p.to_string_lossy().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| ".".to_string());
                dir_hashes.entry(dir).or_default().push((path, hash));
            }
        }

        {
            let mut n_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO nodes (id, kind, name, path, language, start_line, end_line, signature, doc, content_hash, rank_score, subsystem)
                 VALUES (?1, 'directory', ?2, ?3, 'dir', 0, 0, ?4, '', ?5, 0.5, ?6)",
            )?;
            let mut fts_stmt = tx.prepare_cached(
                "INSERT INTO search_fts (entity_id, kind, path, name_tokens, path_tokens, doc_tokens, annotation_tokens)
                 VALUES (?1, 'directory', ?2, ?3, ?4, '', '')",
            )?;
            for (dir, items) in &dir_hashes {
                let mut hasher = blake3::Hasher::new();
                for (p, h) in items {
                    hasher.update(p.as_bytes());
                    hasher.update(b":");
                    hasher.update(h.as_bytes());
                    hasher.update(b"\n");
                }
                let dir_hash = hasher.finalize().to_hex()[..16].to_string();
                let dir_id = format!("dir:{dir}");
                let dir_name = Path::new(dir)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(dir)
                    .to_string();
                let dir_parts: Vec<&str> = dir.split('/').collect();
                let subsystem = if dir == "." {
                    "root".to_string()
                } else if dir_parts.len() >= 2
                    && matches!(
                        dir_parts[0],
                        "crates" | "packages" | "services" | "apps" | "libs" | "engine" | "src"
                    )
                {
                    format!("{}/{}", dir_parts[0], dir_parts[1])
                } else {
                    dir_parts[0].to_string()
                };
                n_stmt.execute(params![
                    dir_id,
                    dir_name,
                    dir,
                    format!("{} files", items.len()),
                    dir_hash,
                    subsystem
                ])?;
                let tok = tokenize_code(dir);
                fts_stmt.execute(params![dir_id, dir, tok, tok])?;
            }
        }

        // Update metadata
        let now = Utc::now().to_rfc3339();
        let meta_entries = [
            ("project_id", identity.project_id.as_str()),
            ("canonical_root", identity.worktree_root.to_str().unwrap_or("")),
            ("worktree_hash", identity.worktree_hash.as_str()),
            ("indexed_at", now.as_str()),
            ("scale_tier", tier.as_str()),
        ];
        for (k, v) in meta_entries {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Computes the current content hash of a target node (file, directory, symbol, or repo).
    pub fn current_content_hash(&self, target_id: &str) -> Result<String> {
        if let Some(hash) = self
            .conn
            .query_row(
                "SELECT content_hash FROM nodes WHERE id = ?1",
                params![target_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            if !hash.is_empty() {
                return Ok(hash);
            }
        }
        // Fallback: if target_id is a file path without prefix
        if let Some(hash) = self
            .conn
            .query_row(
                "SELECT content_hash FROM files WHERE path = ?1",
                params![target_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(hash);
        }
        // Prefix hash across matching paths (e.g., subsystem or directory)
        let prefix = target_id
            .strip_prefix("dir:")
            .or_else(|| target_id.strip_prefix("subsystem:"))
            .unwrap_or(target_id);
        let mut stmt = self
            .conn
            .prepare("SELECT path, content_hash FROM files WHERE path LIKE ?1 ORDER BY path")?;
        let like = if prefix == "." || prefix == "repo:root" {
            "%".to_string()
        } else {
            format!("{prefix}%")
        };
        let mut hasher = blake3::Hasher::new();
        let mut found = false;
        let rows = stmt.query_map(params![like], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for r in rows {
            let (p, h) = r?;
            hasher.update(p.as_bytes());
            hasher.update(b":");
            hasher.update(h.as_bytes());
            found = true;
        }
        if found {
            Ok(hasher.finalize().to_hex()[..16].to_string())
        } else {
            Ok("untracked".to_string())
        }
    }

    /// Synchronizes merged Solo/Team semantic annotations into SQLite & FTS5,
    /// marking any annotation whose underlying `content_hash` drifted as `stale = true`.
    pub fn sync_annotations(&mut self, annotations: &[SemanticAnnotation]) -> Result<()> {
        let mut resolved_stale = Vec::with_capacity(annotations.len());
        for ann in annotations {
            let current = self.current_content_hash(&ann.target_id)?;
            let is_stale = !ann.content_hash.is_empty()
                && ann.content_hash != "untracked"
                && current != "untracked"
                && ann.content_hash != current;
            resolved_stale.push((ann, is_stale));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM annotations_index", [])?;
        tx.execute(
            "DELETE FROM search_fts WHERE kind = 'annotation'",
            [],
        )?;

        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO annotations_index
                 (target_id, source_layer, summary, tags, invariants, content_hash, lamport, machine_id, updated_at, stale)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            let mut fts_upd = tx.prepare_cached(
                "UPDATE search_fts SET annotation_tokens = ?1 WHERE entity_id = ?2",
            )?;
            let mut fts_ins = tx.prepare_cached(
                "INSERT INTO search_fts (entity_id, kind, path, name_tokens, path_tokens, doc_tokens, annotation_tokens)
                 VALUES (?1, 'annotation', ?2, ?3, '', '', ?4)",
            )?;

            for (ann, is_stale) in resolved_stale {
                let tags_json = serde_json::to_string(&ann.tags)?;
                let inv_json = serde_json::to_string(&ann.invariants)?;
                stmt.execute(params![
                    ann.target_id,
                    ann.source_layer,
                    ann.summary,
                    tags_json,
                    inv_json,
                    ann.content_hash,
                    ann.lamport as i64,
                    ann.machine_id,
                    ann.updated_at,
                    if is_stale { 1 } else { 0 }
                ])?;
                let ann_tokens = tokenize_code(&format!(
                    "{} {} {}",
                    ann.summary,
                    ann.tags.join(" "),
                    ann.invariants.join(" ")
                ));
                let updated = fts_upd.execute(params![ann_tokens, ann.target_id])?;
                if updated == 0 {
                    fts_ins.execute(params![
                        ann.target_id,
                        ann.target_id,
                        tokenize_code(&ann.target_id),
                        ann_tokens
                    ])?;
                }
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// Hybrid lexical/annotation BM25 search with exact-name boost and token-budget capping.
    pub fn search(
        &self,
        query: &str,
        scope: Option<&str>,
        kind: Option<NodeKind>,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        let Some(fts_q) = build_fts_query(query) else {
            return Ok(Vec::new());
        };
        let query_lower = query.trim().to_ascii_lowercase();
        let kind_filter = kind.map(|k| k.as_str().to_string());
        let scope_like = scope.map(|s| format!("{}%", s.trim_start_matches("./")));
        let fetch_limit = (limit.max(1) * 4).min(200) as i64;

        let mut stmt = self.conn.prepare(
            "SELECT
                f.entity_id,
                COALESCE(n.kind, f.kind) AS k,
                COALESCE(n.name, f.entity_id) AS name,
                COALESCE(n.path, f.path) AS path,
                COALESCE(n.start_line, 0),
                COALESCE(n.end_line, 0),
                COALESCE(n.signature, ''),
                COALESCE(n.subsystem, ''),
                bm25(search_fts, 6.0, 3.0, 1.5, 5.0) AS bm,
                a.summary,
                COALESCE(a.stale, 0)
             FROM search_fts f
             LEFT JOIN nodes n ON n.id = f.entity_id
             LEFT JOIN annotations_index a ON a.target_id = f.entity_id
             WHERE search_fts MATCH ?1
               AND (?2 IS NULL OR COALESCE(n.kind, f.kind) = ?2)
               AND (?3 IS NULL OR COALESCE(n.path, f.path) LIKE ?3)
             ORDER BY bm ASC
             LIMIT ?4",
        )?;

        let rows = stmt.query_map(params![fts_q, kind_filter, scope_like, fetch_limit], |r| {
            let name: String = r.get(2)?;
            let bm: f64 = r.get(8)?;
            // FTS5 bm25 returns more negative = better match; invert to positive score
            let mut score = -bm;
            let name_l = name.to_ascii_lowercase();
            if name_l == query_lower {
                score += 20.0;
            } else if name_l.contains(&query_lower) {
                score += 6.0;
            }
            Ok(SearchHit {
                id: r.get(0)?,
                kind: r.get(1)?,
                name,
                path: r.get(3)?,
                start_line: r.get::<_, i64>(4)? as u32,
                end_line: r.get::<_, i64>(5)? as u32,
                signature: r.get(6)?,
                subsystem: r.get(7)?,
                score,
                annotation_summary: r.get(9)?,
                annotation_stale: r.get::<_, i64>(10)? != 0,
            })
        })?;

        let mut hits: Vec<SearchHit> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for r in rows {
            let hit = r?;
            if seen.insert(hit.id.clone()) {
                hits.push(hit);
            }
        }
        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        hits.truncate(limit);
        Ok(hits)
    }

    /// Resolves a user/agent entity reference (exact ID, file path, or symbol name) to a canonical node ID.
    pub fn resolve_entity_id(&self, query: &str) -> Result<Option<(String, String, String)>> {
        // 1. Exact ID match
        if let Some(row) = self
            .conn
            .query_row(
                "SELECT id, name, path FROM nodes WHERE id = ?1",
                params![query],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        {
            return Ok(Some(row));
        }
        // 2. File path match
        let file_id = format!("file:{}", query.trim_start_matches("./"));
        if let Some(row) = self
            .conn
            .query_row(
                "SELECT id, name, path FROM nodes WHERE id = ?1 OR path = ?2 ORDER BY CASE kind WHEN 'file' THEN 0 ELSE 1 END LIMIT 1",
                params![file_id, query.trim_start_matches("./")],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        {
            return Ok(Some(row));
        }
        // 3. Exact symbol name match
        if let Some(row) = self
            .conn
            .query_row(
                "SELECT id, name, path FROM nodes WHERE name = ?1 ORDER BY rank_score DESC LIMIT 1",
                params![query],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        {
            return Ok(Some(row));
        }
        // 4. Fallback to top FTS hit
        let hits = self.search(query, None, None, 1)?;
        Ok(hits.into_iter().next().map(|h| (h.id, h.name, h.path)))
    }

    /// Bounded disk-backed graph traversal (BFS up to `max_hops`) with hub-damping prioritization
    /// and epistemic confidence tracking.
    pub fn traverse(
        &self,
        entity_query: &str,
        direction: TraverseDirection,
        edge_kinds: Option<&[EdgeKind]>,
        max_hops: u32,
        limit: usize,
    ) -> Result<Option<TraverseReport>> {
        let Some((root_id, root_name, root_path)) = self.resolve_entity_id(entity_query)? else {
            return Ok(None);
        };

        let hops = max_hops.clamp(1, 4);
        let allowed_kinds: Option<HashSet<&str>> =
            edge_kinds.map(|ks| ks.iter().map(|k| k.as_str()).collect());

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(root_id.clone());
        let mut frontier: Vec<String> = vec![root_id.clone()];
        let mut collected: Vec<TraverseItem> = Vec::new();
        let mut has_uncertain = false;

        let mut out_stmt = self.conn.prepare(
            "SELECT e.dst_id, e.kind, e.confidence,
                    COALESCE(n.kind, 'external'), COALESCE(n.name, e.dst_id),
                    COALESCE(n.path, ''), COALESCE(n.start_line, 0), COALESCE(n.signature, ''),
                    (SELECT COUNT(*) FROM edges e2 WHERE e2.dst_id = e.dst_id) AS in_deg
             FROM edges e
             LEFT JOIN nodes n ON n.id = e.dst_id
             WHERE e.src_id = ?1",
        )?;
        let mut in_stmt = self.conn.prepare(
            "SELECT e.src_id, e.kind, e.confidence,
                    COALESCE(n.kind, 'external'), COALESCE(n.name, e.src_id),
                    COALESCE(n.path, ''), COALESCE(n.start_line, 0), COALESCE(n.signature, ''),
                    (SELECT COUNT(*) FROM edges e2 WHERE e2.dst_id = e.src_id) AS in_deg
             FROM edges e
             LEFT JOIN nodes n ON n.id = e.src_id
             WHERE e.dst_id = ?1",
        )?;

        for depth in 1..=hops {
            let mut next_frontier: Vec<String> = Vec::new();
            for current in &frontier {
                if matches!(direction, TraverseDirection::Outgoing | TraverseDirection::Both) {
                    let rows = out_stmt.query_map(params![current], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, i64>(6)? as u32,
                            r.get::<_, String>(7)?,
                            r.get::<_, i64>(8)? as u32,
                        ))
                    })?;
                    for row in rows {
                        let (nid, ek, conf, nk, name, path, line, sig, in_deg) = row?;
                        if let Some(ref set) = allowed_kinds {
                            if !set.contains(ek.as_str()) {
                                continue;
                            }
                        }
                        if matches!(
                            Confidence::from_str_lossy(&conf),
                            Confidence::HeuristicName | Confidence::DynamicUncertain
                        ) {
                            has_uncertain = true;
                        }
                        if visited.insert(nid.clone()) {
                            next_frontier.push(nid.clone());
                            collected.push(TraverseItem {
                                depth,
                                direction: "out".to_string(),
                                edge_kind: ek,
                                confidence: conf,
                                node_id: nid,
                                node_kind: nk,
                                name,
                                path,
                                start_line: line,
                                signature: sig,
                                in_degree: in_deg,
                            });
                        }
                    }
                }

                if matches!(direction, TraverseDirection::Incoming | TraverseDirection::Both) {
                    let rows = in_stmt.query_map(params![current], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, i64>(6)? as u32,
                            r.get::<_, String>(7)?,
                            r.get::<_, i64>(8)? as u32,
                        ))
                    })?;
                    for row in rows {
                        let (nid, ek, conf, nk, name, path, line, sig, in_deg) = row?;
                        if let Some(ref set) = allowed_kinds {
                            if !set.contains(ek.as_str()) {
                                continue;
                            }
                        }
                        if matches!(
                            Confidence::from_str_lossy(&conf),
                            Confidence::HeuristicName | Confidence::DynamicUncertain
                        ) {
                            has_uncertain = true;
                        }
                        if visited.insert(nid.clone()) {
                            next_frontier.push(nid.clone());
                            collected.push(TraverseItem {
                                depth,
                                direction: "in".to_string(),
                                edge_kind: ek,
                                confidence: conf,
                                node_id: nid,
                                node_kind: nk,
                                name,
                                path,
                                start_line: line,
                                signature: sig,
                                in_degree: in_deg,
                            });
                        }
                    }
                }
            }
            if next_frontier.is_empty() || collected.len() >= limit * 4 {
                break;
            }
            frontier = next_frontier;
        }

        // Hub-damping sort: prefer closer depth and non-utility nodes (lower in_degree)
        collected.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.in_degree.cmp(&b.in_degree))
                .then_with(|| a.path.cmp(&b.path))
        });

        let omitted_count = collected.len().saturating_sub(limit);
        collected.truncate(limit);

        Ok(Some(TraverseReport {
            root_id,
            root_name,
            root_path,
            items: collected,
            omitted_count,
            has_uncertain_edges: has_uncertain,
        }))
    }

    /// Generates an adaptive-scale overview report (Tier 0 micro vs Tier 1/2 medium/massive).
    pub fn overview(
        &self,
        identity: &ProjectIdentity,
        persistence_mode: &str,
        max_dirs: usize,
        include_outlines: bool,
    ) -> Result<OverviewReport> {
        let file_count = self.file_count()?;
        let node_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))?;
        let edge_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM edges", [], |r| r.get(0))?;
        let scale_tier = ScaleTier::from_file_count(file_count);

        // Languages breakdown
        let mut lang_stmt = self.conn.prepare(
            "SELECT language, COUNT(*) AS cnt FROM files GROUP BY language ORDER BY cnt DESC",
        )?;
        let languages: Vec<(String, usize)> = lang_stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        // Annotations stats
        let annotated_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM annotations_index", [], |r| r.get(0))?;
        let mut stale_stmt = self
            .conn
            .prepare("SELECT target_id FROM annotations_index WHERE stale = 1 ORDER BY target_id")?;
        let stale_annotations: Vec<String> = stale_stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        // Group files by directory
        let mut dir_files: BTreeMap<String, Vec<(String, String, u32)>> = BTreeMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT path, language, line_count FROM files ORDER BY path")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as u32,
                ))
            })?;
            for r in rows {
                let (p, lang, lines) = r?;
                let dir = Path::new(&p)
                    .parent()
                    .map(|d| d.to_string_lossy().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| ".".to_string());
                dir_files.entry(dir).or_default().push((p, lang, lines));
            }
        }

        // Load symbol outlines per file when Micro tier or explicitly requested
        let show_outlines = include_outlines || scale_tier == ScaleTier::Micro;
        let mut file_symbols: HashMap<String, Vec<String>> = HashMap::new();
        let mut dir_symbol_counts: HashMap<String, usize> = HashMap::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT path, kind, name, signature FROM nodes
                 WHERE kind IN ('type', 'callable', 'data_channel')
                 ORDER BY path, start_line",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for r in rows {
                let (path, kind, name, sig) = r?;
                let dir = Path::new(&path)
                    .parent()
                    .map(|d| d.to_string_lossy().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| ".".to_string());
                *dir_symbol_counts.entry(dir).or_insert(0) += 1;
                if show_outlines {
                    let entry = file_symbols.entry(path).or_default();
                    if entry.len() < 8 {
                        let label = if !sig.is_empty() && sig.len() <= 64 {
                            sig
                        } else {
                            format!("{kind}:{name}")
                        };
                        entry.push(label);
                    }
                }
            }
        }

        // Load directory annotations
        let mut dir_anns: HashMap<String, (String, bool)> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT target_id, summary, stale FROM annotations_index")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                ))
            })?;
            for r in rows {
                let (tid, sum, st) = r?;
                dir_anns.insert(tid, (sum, st));
            }
        }

        let mut directories = Vec::new();
        let total_dirs = dir_files.len();
        let truncated = total_dirs > max_dirs;
        for (dir, files) in dir_files.into_iter().take(max_dirs) {
            let sym_count = dir_symbol_counts.get(&dir).copied().unwrap_or(0);
            let dir_id = format!("dir:{dir}");
            let (annotation, stale) = dir_anns
                .get(&dir_id)
                .or_else(|| dir_anns.get(&dir))
                .map(|(s, st)| (Some(s.clone()), *st))
                .unwrap_or((None, false));

            let key_files = if show_outlines {
                files
                    .iter()
                    .take(12)
                    .map(|(p, lang, lines)| FileOutline {
                        path: p.clone(),
                        language: lang.clone(),
                        line_count: *lines,
                        symbols: file_symbols.remove(p).unwrap_or_default(),
                    })
                    .collect()
            } else {
                Vec::new()
            };

            directories.push(DirectorySummary {
                path: dir,
                file_count: files.len(),
                symbol_count: sym_count,
                annotation,
                stale,
                key_files,
            });
        }

        Ok(OverviewReport {
            project_id: identity.project_id.clone(),
            root_path: identity.worktree_root.to_string_lossy().to_string(),
            scale_tier,
            persistence_mode: persistence_mode.to_string(),
            file_count,
            node_count: node_count as usize,
            edge_count: edge_count as usize,
            languages,
            directories,
            total_dirs,
            annotated_count: annotated_count as usize,
            stale_annotations,
            truncated,
        })
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Clears derived indexed graph data (`files`, `nodes`, `edges`, `search_fts`, `embeddings`)
    /// while preserving `annotations_index` and `meta` — used automatically when `parser_version` bumps.
    pub fn clear_indexed_graph(&mut self) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM edges", [])?;
        tx.execute("DELETE FROM nodes", [])?;
        tx.execute("DELETE FROM files", [])?;
        tx.execute("DELETE FROM search_fts WHERE kind != 'annotation'", [])?;
        tx.execute("DELETE FROM embeddings", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn journal_mode(&self) -> Result<String> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        Ok(mode)
    }

    /// Exports a compact snapshot of nodes and edges for transient `petgraph` analytics.
    pub fn export_graph_snapshot(&self) -> Result<(Vec<GraphNodeLite>, Vec<GraphEdgeLite>)> {
        let mut nodes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, kind, name, path, language, start_line, signature, subsystem, rank_score
                 FROM nodes
                 WHERE kind IN ('file', 'type', 'callable', 'data_channel', 'directory')",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(GraphNodeLite {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    name: r.get(2)?,
                    path: r.get(3)?,
                    language: r.get(4)?,
                    start_line: r.get::<_, i64>(5)? as u32,
                    signature: r.get(6)?,
                    subsystem: r.get(7)?,
                    rank_score: r.get(8)?,
                })
            })?;
            for r in rows {
                nodes.push(r?);
            }
        }

        let mut edges = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT src_id, dst_id, kind, confidence FROM edges")?;
            let rows = stmt.query_map([], |r| {
                Ok(GraphEdgeLite {
                    src_id: r.get(0)?,
                    dst_id: r.get(1)?,
                    kind: r.get(2)?,
                    confidence: r.get(3)?,
                })
            })?;
            for r in rows {
                edges.push(r?);
            }
        }
        Ok((nodes, edges))
    }

    /// Persists transient graph analytics (PPR rank_score + stabilized subsystem cluster IDs)
    /// back into SQLite inside a single `BEGIN IMMEDIATE` transaction.
    pub fn persist_graph_analytics(&mut self, updates: &[(String, f64, String)]) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE nodes SET rank_score = ?1, subsystem = ?2 WHERE id = ?3",
            )?;
            for (id, score, subsystem) in updates {
                stmt.execute(params![score, subsystem, id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Loads multi-candidate symbol metadata keyed by short symbol name so the resolver
    /// can scope `Calls` edges strictly by file/import/language instead of global first-win.
    pub fn load_symbol_candidates(&self) -> Result<HashMap<String, Vec<SymbolCandidate>>> {
        let mut map: HashMap<String, Vec<SymbolCandidate>> = HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT name, id, path, language, subsystem FROM nodes WHERE kind IN ('callable', 'type')",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                SymbolCandidate {
                    id: r.get(1)?,
                    file_path: r.get(2)?,
                    language: r.get(3)?,
                    subsystem: r.get(4)?,
                },
            ))
        })?;
        for r in rows {
            let (name, cand) = r?;
            let short = name.rsplit("::").next().unwrap_or(&name).to_string();
            map.entry(short).or_default().push(cand);
        }
        Ok(map)
    }

    /// Looks up all known `(short_symbol_name -> node_id)` pairs already persisted in SQLite.
    pub fn load_symbol_lookup(&self) -> Result<HashMap<String, String>> {
        let mut map = HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT name, id FROM nodes WHERE kind IN ('callable', 'type')",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for r in rows {
            let (name, id) = r?;
            let short = name.rsplit("::").next().unwrap_or(&name).to_string();
            map.entry(short).or_insert(id);
        }
        Ok(map)
    }

    /// Incrementally embeds only file/subsystem semantic cards whose `content_hash` changed
    /// (never embeds raw code lines), persisting compact f32 BLOBs inside `graph.db`.
    pub fn sync_semantic_card_embeddings(
        &mut self,
        embedder: &crate::embeddings::LocalEmbedder,
    ) -> Result<usize> {
        let mut existing: HashMap<String, (String, String)> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT entity_id, model_id, content_hash FROM embeddings")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for r in rows {
                let (id, mid, ch) = r?;
                existing.insert(id, (mid, ch));
            }
        }

        // Gather compact file cards (path + subsystem + top symbol names + annotation)
        let mut file_syms: HashMap<String, Vec<String>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT path, name FROM nodes WHERE kind IN ('type', 'callable') ORDER BY rank_score DESC",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for r in rows {
                let (p, n) = r?;
                let e = file_syms.entry(p).or_default();
                if e.len() < 12 {
                    e.push(n);
                }
            }
        }
        let anns = self.load_indexed_annotations()?;

        let mut pending: Vec<(String, String, String)> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, path, subsystem, content_hash FROM nodes WHERE kind = 'file'",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for r in rows {
                let (id, path, _sub, hash) = r?;
                let up_to_date = existing
                    .get(&id)
                    .map(|(m, h)| m == &embedder.model_id && h == &hash)
                    .unwrap_or(false);
                if up_to_date {
                    continue;
                }
                let syms = file_syms
                    .get(&path)
                    .map(|v| v.join(" "))
                    .unwrap_or_default();
                let ann_txt = anns
                    .get(&id)
                    .map(|a| format!(" {} {}", a.summary, a.tags.join(" ")))
                    .unwrap_or_default();
                let raw_card = crate::tokenizer::tokenize_code(&format!("{path} {syms}{ann_txt}"));
                let card = raw_card
                    .split_whitespace()
                    .filter(|w| !matches!(*w, "src" | "rs" | "py" | "js" | "ts" | "tsx" | "cpp" | "hpp" | "hlsl" | "go" | "java" | "cs" | "rb" | "php" | "sh" | "md" | "toml" | "json" | "yaml"))
                    .collect::<Vec<_>>()
                    .join(" ");
                pending.push((id, hash, card));
            }
        }

        if pending.is_empty() {
            return Ok(0);
        }

        let texts: Vec<String> = pending.iter().map(|(_, _, t)| t.clone()).collect();
        let vectors = embedder.embed_batch(&texts);
        let count = vectors.len();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO embeddings (entity_id, model_id, content_hash, dims, vector)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for ((id, hash, _), vec) in pending.into_iter().zip(vectors.into_iter()) {
                let blob = crate::embeddings::encode_f32_blob(&vec);
                stmt.execute(params![id, embedder.model_id, hash, vec.len() as i64, blob])?;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    /// Scans project-isolated embeddings in SQLite and returns top-K `(entity_id, cosine_sim)`.
    pub fn vector_search(
        &self,
        query_vec: &[f32],
        model_id: &str,
        limit: usize,
    ) -> Result<Vec<(String, f32)>> {
        let mut stmt = self.conn.prepare(
            "SELECT entity_id, vector FROM embeddings WHERE model_id = ?1",
        )?;
        let rows = stmt.query_map(params![model_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut scored: Vec<(String, f32)> = Vec::new();
        for r in rows {
            let (id, blob) = r?;
            let vec = crate::embeddings::decode_f32_blob(&blob);
            let sim = crate::embeddings::cosine_similarity(query_vec, &vec);
            if sim > 0.08 {
                scored.push((id, sim));
            }
        }
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(limit);
        Ok(scored)
    }

    pub fn lookup_node_as_hit(&self, entity_id: &str) -> Result<Option<SearchHit>> {
        self.conn
            .query_row(
                "SELECT n.id, n.kind, n.name, n.path, n.start_line, n.end_line, n.signature, n.subsystem, a.summary, COALESCE(a.stale, 0)
                 FROM nodes n
                 LEFT JOIN annotations_index a ON a.target_id = n.id
                 WHERE n.id = ?1",
                params![entity_id],
                |r| {
                    Ok(SearchHit {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        name: r.get(2)?,
                        path: r.get(3)?,
                        start_line: r.get::<_, i64>(4)? as u32,
                        end_line: r.get::<_, i64>(5)? as u32,
                        signature: r.get(6)?,
                        subsystem: r.get(7)?,
                        score: 0.0,
                        annotation_summary: r.get(8)?,
                        annotation_stale: r.get::<_, i64>(9)? != 0,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Loads all indexed semantic annotations keyed by target_id.
    pub fn load_indexed_annotations(&self) -> Result<HashMap<String, SemanticAnnotation>> {
        let mut map = HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT target_id, source_layer, summary, tags, invariants, content_hash, lamport, machine_id, updated_at, stale
             FROM annotations_index",
        )?;
        let rows = stmt.query_map([], |r| {
            let tags_raw: String = r.get(3)?;
            let inv_raw: String = r.get(4)?;
            Ok(SemanticAnnotation {
                target_id: r.get(0)?,
                source_layer: r.get(1)?,
                summary: r.get(2)?,
                tags: serde_json::from_str(&tags_raw).unwrap_or_default(),
                invariants: serde_json::from_str(&inv_raw).unwrap_or_default(),
                content_hash: r.get(5)?,
                lamport: r.get::<_, i64>(6)? as u64,
                machine_id: r.get(7)?,
                updated_at: r.get(8)?,
                stale: r.get::<_, i64>(9)? != 0,
            })
        })?;
        for r in rows {
            let ann = r?;
            map.insert(ann.target_id.clone(), ann);
        }
        Ok(map)
    }

    /// Returns top architectural hubs ranked by PageRank score.
    pub fn top_hubs(&self, limit: usize) -> Result<Vec<(String, String, String, f64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, path, rank_score FROM nodes
             WHERE kind IN ('file', 'type', 'callable', 'data_channel')
             ORDER BY rank_score DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, f64>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

#[derive(Debug, Clone)]
pub struct SymbolCandidate {
    pub id: String,
    pub file_path: String,
    pub language: String,
    pub subsystem: String,
}

#[derive(Debug, Clone)]
pub struct GraphNodeLite {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub path: String,
    pub language: String,
    pub start_line: u32,
    pub signature: String,
    pub subsystem: String,
    pub rank_score: f64,
}

#[derive(Debug, Clone)]
pub struct GraphEdgeLite {
    pub src_id: String,
    pub dst_id: String,
    pub kind: String,
    pub confidence: String,
}

/// Formats an OverviewReport as compact narrow-screen Unicode text (<= 72 chars wide)
/// suitable for agents, CLI, SSH, and mobile harnesses, bounded by a rough token budget.
pub fn format_overview_compact(report: &OverviewReport, token_budget: usize) -> String {
    let char_budget = token_budget.saturating_mul(4).max(400);
    let mut out = String::new();
    let langs = report
        .languages
        .iter()
        .take(6)
        .map(|(l, c)| format!("{l}:{c}"))
        .collect::<Vec<_>>()
        .join(", ");

    out.push_str(&format!(
        "ATLAS {} [{}] mode={}\n",
        report.project_id,
        report.scale_tier.as_str(),
        report.persistence_mode
    ));
    out.push_str(&format!(
        "stats: {} files, {} nodes, {} edges | langs: {}\n",
        report.file_count, report.node_count, report.edge_count, langs
    ));
    if report.annotated_count > 0 || !report.stale_annotations.is_empty() {
        out.push_str(&format!(
            "notes: {} active, {} stale\n",
            report.annotated_count,
            report.stale_annotations.len()
        ));
    }
    out.push_str("tree:\n");

    let mut omitted_dirs = 0usize;
    for (idx, d) in report.directories.iter().enumerate() {
        let branch = if idx + 1 == report.directories.len() {
            "└─"
        } else {
            "├─"
        };
        let mut block = format!(
            "{branch} {}/ ({}f, {}s)",
            d.path, d.file_count, d.symbol_count
        );
        if let Some(ref ann) = d.annotation {
            let first_line = ann.lines().next().unwrap_or("");
            let trimmed: String = first_line.chars().take(48).collect();
            let flag = if d.stale { " [STALE]" } else { "" };
            block.push_str(&format!(" — {trimmed}{flag}"));
        }
        block.push('\n');

        for f in &d.key_files {
            let fname = Path::new(&f.path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&f.path);
            let syms = if f.symbols.is_empty() {
                String::new()
            } else {
                let joined = f.symbols.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
                let short: String = joined.chars().take(54).collect();
                format!(" [{short}]")
            };
            block.push_str(&format!("   · {fname} ({}L){syms}\n", f.line_count));
        }

        if out.len() + block.len() > char_budget {
            omitted_dirs = report.directories.len().saturating_sub(idx);
            break;
        }
        out.push_str(&block);
    }

    let total_omitted = report.total_dirs.saturating_sub(report.directories.len()) + omitted_dirs;
    if total_omitted > 0 || report.truncated {
        out.push_str(&format!(
            "... (+{total_omitted} more dirs omitted; pass scope/search to drill down)\n"
        ));
    }
    out
}

pub fn format_search_compact(query: &str, hits: &[SearchHit], token_budget: usize) -> String {
    let char_budget = token_budget.saturating_mul(4).max(400);
    let mut out = format!("SEARCH \"{query}\" ({} hits)\n", hits.len());
    let mut shown = 0usize;
    for h in hits {
        let loc = if h.start_line > 0 {
            format!("{}:{}", h.path, h.start_line)
        } else {
            h.path.clone()
        };
        let mut line = format!("• [{}] {} ({loc})\n", h.kind, h.name);
        if !h.signature.is_empty() {
            let sig: String = h.signature.chars().take(66).collect();
            line.push_str(&format!("  sig: {sig}\n"));
        }
        if let Some(ref ann) = h.annotation_summary {
            let first = ann.lines().next().unwrap_or("");
            let short: String = first.chars().take(60).collect();
            let flag = if h.annotation_stale { " [STALE]" } else { "" };
            line.push_str(&format!("  note: {short}{flag}\n"));
        }
        line.push_str(&format!("  id: {}\n", h.id));
        if out.len() + line.len() > char_budget {
            break;
        }
        out.push_str(&line);
        shown += 1;
    }
    if shown < hits.len() {
        out.push_str(&format!(
            "... (+{} more hits omitted by token budget)\n",
            hits.len() - shown
        ));
    }
    out
}

pub fn format_traverse_compact(report: &TraverseReport, token_budget: usize) -> String {
    let char_budget = token_budget.saturating_mul(4).max(400);
    let mut out = format!(
        "TRAVERSE {} ({}) [{}]\n",
        report.root_name, report.root_path, report.root_id
    );
    if report.has_uncertain_edges {
        out.push_str("! note: includes heuristic/dynamic edges (lower bound)\n");
    }
    let mut shown = 0usize;
    for item in &report.items {
        let arrow = if item.direction == "out" { "->" } else { "<-" };
        let loc = if item.start_line > 0 {
            format!("{}:{}", item.path, item.start_line)
        } else {
            item.path.clone()
        };
        let line = format!(
            "  d{} {} [{}|{}] {} ({loc})\n",
            item.depth, arrow, item.edge_kind, item.confidence, item.name
        );
        if out.len() + line.len() > char_budget {
            break;
        }
        out.push_str(&line);
        shown += 1;
    }
    let total_omitted = report.omitted_count + (report.items.len() - shown);
    if total_omitted > 0 {
        out.push_str(&format!(
            "... (+{total_omitted} more edges omitted; filter edge_kinds or reduce hops)\n"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::resolve_project_identity;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn sqlite_wal_handles_concurrent_immediate_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();

        let _init = AtlasStore::open(&db_path).unwrap();
        assert_eq!(_init.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        drop(_init);

        let db_arc = Arc::new(db_path);
        let id_arc = Arc::new(id);
        let mut handles = Vec::new();
        for t in 0..4 {
            let p = Arc::clone(&db_arc);
            let i = Arc::clone(&id_arc);
            handles.push(thread::spawn(move || {
                let mut store = AtlasStore::open(&p).unwrap();
                let path = format!("src/mod_{t}.rs");
                let file = FileRecord {
                    path: path.clone(),
                    language: "rust".into(),
                    content_hash: format!("hash_{t}"),
                    size_bytes: 100,
                    line_count: 10,
                    mtime_secs: 0,
                };
                let node = NodeRecord {
                    id: format!("file:{path}"),
                    kind: NodeKind::File,
                    name: format!("mod_{t}.rs"),
                    path: path.clone(),
                    language: "rust".into(),
                    start_line: 1,
                    end_line: 10,
                    signature: String::new(),
                    doc: String::new(),
                    content_hash: format!("hash_{t}"),
                    rank_score: 0.5,
                    subsystem: "src".into(),
                };
                store
                    .apply_incremental_update(&i, &[], &[file], &[node], &[])
                    .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let store = AtlasStore::open(&db_arc).unwrap();
        assert_eq!(store.file_count().unwrap(), 4);
    }

    #[test]
    fn marks_annotation_stale_when_content_hash_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&db_path).unwrap();

        let f1 = FileRecord {
            path: "src/foliage.rs".into(),
            language: "rust".into(),
            content_hash: "hash_v1".into(),
            size_bytes: 50,
            line_count: 5,
            mtime_secs: 0,
        };
        let n1 = NodeRecord {
            id: "file:src/foliage.rs".into(),
            kind: NodeKind::File,
            name: "foliage.rs".into(),
            path: "src/foliage.rs".into(),
            language: "rust".into(),
            start_line: 1,
            end_line: 5,
            signature: "fn bend_grass()".into(),
            doc: String::new(),
            content_hash: "hash_v1".into(),
            rank_score: 1.0,
            subsystem: "src".into(),
        };
        store
            .apply_incremental_update(&id, &[], &[f1], &[n1], &[])
            .unwrap();

        let ann = SemanticAnnotation {
            target_id: "file:src/foliage.rs".into(),
            source_layer: "solo".into(),
            summary: "Controls grass movement from vehicle velocity".into(),
            tags: vec!["pasto".into(), "grass".into()],
            invariants: vec![],
            content_hash: "hash_v1".into(),
            lamport: 1,
            machine_id: "m1".into(),
            updated_at: "2026-11-29T00:00:00Z".into(),
            stale: false,
        };
        store.sync_annotations(&[ann.clone()]).unwrap();
        let hits = store.search("pasto", None, None, 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].annotation_stale);

        // Mutate file hash -> v2
        let f2 = FileRecord {
            path: "src/foliage.rs".into(),
            language: "rust".into(),
            content_hash: "hash_v2".into(),
            size_bytes: 60,
            line_count: 6,
            mtime_secs: 1,
        };
        let n2 = NodeRecord {
            id: "file:src/foliage.rs".into(),
            kind: NodeKind::File,
            name: "foliage.rs".into(),
            path: "src/foliage.rs".into(),
            language: "rust".into(),
            start_line: 1,
            end_line: 6,
            signature: "fn bend_grass_v2()".into(),
            doc: String::new(),
            content_hash: "hash_v2".into(),
            rank_score: 1.0,
            subsystem: "src".into(),
        };
        store
            .apply_incremental_update(&id, &[], &[f2], &[n2], &[])
            .unwrap();
        store.sync_annotations(&[ann]).unwrap();
        let hits2 = store.search("pasto", None, None, 5).unwrap();
        assert_eq!(hits2.len(), 1);
        assert!(hits2[0].annotation_stale);
    }

    #[test]
    fn prunes_orphaned_data_channels_when_source_file_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("graph.db");
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = AtlasStore::open(&db_path).unwrap();

        let file = FileRecord {
            path: "viewer/app.js".into(),
            language: "javascript".into(),
            content_hash: "h1".into(),
            size_bytes: 40,
            line_count: 3,
            mtime_secs: 0,
        };
        let nodes = vec![
            NodeRecord {
                id: "file:viewer/app.js".into(),
                kind: NodeKind::File,
                name: "app.js".into(),
                path: "viewer/app.js".into(),
                language: "javascript".into(),
                start_line: 1,
                end_line: 3,
                signature: String::new(),
                doc: String::new(),
                content_hash: "h1".into(),
                rank_score: 0.7,
                subsystem: "viewer".into(),
            },
            NodeRecord {
                id: "chan:event:zoom".into(),
                kind: NodeKind::DataChannel,
                name: "event:zoom".into(),
                path: "channel/event/zoom".into(),
                language: "channel".into(),
                start_line: 1,
                end_line: 1,
                signature: "event channel \"zoom\"".into(),
                doc: String::new(),
                content_hash: String::new(),
                rank_score: 0.75,
                subsystem: "channel/event".into(),
            },
        ];
        let edges = vec![EdgeRecord {
            src_id: "file:viewer/app.js".into(),
            dst_id: "chan:event:zoom".into(),
            kind: EdgeKind::Subscribes,
            confidence: Confidence::HeuristicName,
            metadata: "zoom".into(),
        }];
        store
            .apply_incremental_update(&id, &[], &[file], &nodes, &edges)
            .unwrap();

        // Now remove viewer/app.js -> orphan chan:event:zoom must be pruned too
        store
            .apply_incremental_update(&id, &["viewer/app.js".to_string()], &[], &[], &[])
            .unwrap();
        let (snap_nodes, _) = store.export_graph_snapshot().unwrap();
        assert!(
            !snap_nodes.iter().any(|n| n.id == "chan:event:zoom"),
            "Orphaned DataChannel node must be pruned when its last referencing file is removed"
        );
    }
}

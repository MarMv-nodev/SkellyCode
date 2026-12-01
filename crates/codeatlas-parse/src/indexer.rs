use crate::config_parse::parse_config_file;
use crate::languages::{FileCategory, classify_file};
use crate::treesitter::parse_code_file;
use anyhow::Result;
use codeatlas_core::{
    AtlasStore, Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord,
    ProjectIdentity, ProjectPaths, load_merged_annotations,
};
use ignore::WalkBuilder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const STREAMING_CHUNK_SIZE: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStats {
    pub total_files: usize,
    pub updated_files: usize,
    pub removed_files: usize,
    pub skipped_unchanged: usize,
    pub elapsed_ms: u128,
}

struct DiscoveredFile {
    abs_path: PathBuf,
    rel_path: String,
    category: FileCategory,
    size_bytes: u64,
    mtime_secs: i64,
}

struct ParsedFileBundle {
    file: FileRecord,
    nodes: Vec<NodeRecord>,
    edges: Vec<EdgeRecord>,
    raw_imports: Vec<String>,
    raw_calls: Vec<(String, String)>,
}

fn discover_files(root: &Path) -> Vec<DiscoveredFile> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".venv" | "__pycache__" | ".codeatlas"
            )
        })
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let abs = entry.path().to_path_buf();
        let Some(category) = classify_file(&abs) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_path = rel.to_string_lossy().replace('\\', "/");
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(DiscoveredFile {
            abs_path: abs,
            rel_path,
            category,
            size_bytes: meta.len(),
            mtime_secs,
        });
    }
    out
}

fn subsystem_of(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() >= 3
        && matches!(
            parts[0],
            "crates" | "packages" | "services" | "apps" | "libs" | "engine" | "src"
        )
    {
        format!("{}/{}", parts[0], parts[1])
    } else if parts.len() >= 2 {
        parts[0].to_string()
    } else {
        "root".to_string()
    }
}

/// Runs streaming incremental indexing on `identity.worktree_root`, updating only
/// new/changed/removed files in bounded chunks (`STREAMING_CHUNK_SIZE`) to keep
/// peak RAM low even on massive Tier 2 repositories.
pub fn index_repository(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut AtlasStore,
) -> Result<IndexStats> {
    let started = Instant::now();
    let discovered = discover_files(&identity.worktree_root);
    let existing_hashes = store.get_indexed_file_hashes()?;

    let current_set: HashSet<&str> = discovered.iter().map(|d| d.rel_path.as_str()).collect();
    let removed_paths: Vec<String> = existing_hashes
        .keys()
        .filter(|p| !current_set.contains(p.as_str()))
        .cloned()
        .collect();

    // Lightweight global lookup tables (file stems + already-indexed symbols)
    let mut stem_to_file: HashMap<String, String> = HashMap::with_capacity(discovered.len());
    for df in &discovered {
        if let Some(stem) = Path::new(&df.rel_path).file_stem().and_then(|s| s.to_str()) {
            stem_to_file
                .entry(stem.to_string())
                .or_insert_with(|| format!("file:{}", df.rel_path));
        }
    }
    let mut symbol_lookup: HashMap<String, String> = store.load_symbol_lookup()?;

    // Cap rayon thread pool gently for modest laptops (max 4 workers)
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get().min(4))
        .unwrap_or(2);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .build()?;

    let mut total_updated = 0usize;
    let mut pending_removed = removed_paths.clone();

    // Process discovered files in bounded streaming chunks so ASTs & parsed vectors
    // are flushed to SQLite and dropped immediately.
    for chunk in discovered.chunks(STREAMING_CHUNK_SIZE) {
        let parsed_opt: Vec<Option<ParsedFileBundle>> = pool.install(|| {
            chunk
                .par_iter()
                .map(|df| {
                    let Ok(bytes) = fs::read(&df.abs_path) else {
                        return None;
                    };
                    if bytes.iter().take(4096).any(|&b| b == 0) {
                        return None;
                    }
                    let hash = blake3::hash(&bytes).to_hex()[..16].to_string();
                    if existing_hashes.get(&df.rel_path).map(String::as_str) == Some(hash.as_str())
                    {
                        return None;
                    }

                    let source = String::from_utf8_lossy(&bytes);
                    let line_count = source.lines().count() as u32;
                    // Skip generated/minified single-line bundles (e.g. webpack/esbuild outputs)
                    if bytes.len() > 8_192 && (bytes.len() / (line_count.max(1) as usize)) > 400 {
                        return None;
                    }
                    let lang_name = df.category.language_name().to_string();
                    let subsystem = subsystem_of(&df.rel_path);
                    let file_id = format!("file:{}", df.rel_path);
                    let file_name = Path::new(&df.rel_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&df.rel_path)
                        .to_string();

                    let mut nodes = vec![NodeRecord {
                        id: file_id.clone(),
                        kind: NodeKind::File,
                        name: file_name,
                        path: df.rel_path.clone(),
                        language: lang_name.clone(),
                        start_line: 1,
                        end_line: line_count.max(1),
                        signature: String::new(),
                        doc: String::new(),
                        content_hash: hash.clone(),
                        rank_score: 0.7,
                        subsystem: subsystem.clone(),
                    }];
                    let mut edges = Vec::new();
                    let mut raw_imports = Vec::new();
                    let mut raw_calls = Vec::new();

                    match df.category {
                        FileCategory::Code(cl) => {
                            let parsed =
                                parse_code_file(cl, &df.rel_path, &source, &hash, &subsystem);
                            nodes.extend(parsed.nodes);
                            edges.extend(parsed.edges);
                            raw_imports = parsed.raw_imports;
                            raw_calls = parsed.raw_calls;
                        }
                        FileCategory::Config(cfg) => {
                            let parsed =
                                parse_config_file(cfg, &df.rel_path, &source, &hash, &subsystem);
                            nodes.extend(parsed.nodes);
                            edges.extend(parsed.edges);
                        }
                    }

                    Some(ParsedFileBundle {
                        file: FileRecord {
                            path: df.rel_path.clone(),
                            language: lang_name,
                            content_hash: hash,
                            size_bytes: df.size_bytes,
                            line_count,
                            mtime_secs: df.mtime_secs,
                        },
                        nodes,
                        edges,
                        raw_imports,
                        raw_calls,
                    })
                })
                .collect()
        });

        let changed_bundles: Vec<ParsedFileBundle> = parsed_opt.into_iter().flatten().collect();
        if changed_bundles.is_empty() && pending_removed.is_empty() {
            continue;
        }

        total_updated += changed_bundles.len();
        for b in &changed_bundles {
            for n in &b.nodes {
                if matches!(n.kind, NodeKind::Callable | NodeKind::Type) {
                    let short = n.name.rsplit("::").next().unwrap_or(&n.name).to_string();
                    symbol_lookup.entry(short).or_insert_with(|| n.id.clone());
                }
            }
        }

        let mut all_files = Vec::with_capacity(changed_bundles.len());
        let mut all_nodes = Vec::new();
        let mut all_edges = Vec::new();

        for b in changed_bundles {
            let file_id = format!("file:{}", b.file.path);
            for imp in &b.raw_imports {
                let mut linked = false;
                for tok in imp
                    .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
                    .filter(|t| t.len() >= 3)
                {
                    if let Some(target_file_id) = stem_to_file.get(tok) {
                        if target_file_id != &file_id {
                            all_edges.push(EdgeRecord {
                                src_id: file_id.clone(),
                                dst_id: target_file_id.clone(),
                                kind: EdgeKind::Imports,
                                confidence: Confidence::HeuristicName,
                                metadata: imp.chars().take(80).collect(),
                            });
                            linked = true;
                        }
                    }
                }
                if !linked {
                    all_edges.push(EdgeRecord {
                        src_id: file_id.clone(),
                        dst_id: format!(
                            "ext:import:{}",
                            imp.chars().take(60).collect::<String>()
                        ),
                        kind: EdgeKind::Imports,
                        confidence: Confidence::ResolvedAst,
                        metadata: String::new(),
                    });
                }
            }

            for (caller_id, callee_name) in &b.raw_calls {
                if let Some(target_id) = symbol_lookup.get(callee_name) {
                    if target_id != caller_id {
                        all_edges.push(EdgeRecord {
                            src_id: caller_id.clone(),
                            dst_id: target_id.clone(),
                            kind: EdgeKind::Calls,
                            confidence: Confidence::HeuristicName,
                            metadata: callee_name.clone(),
                        });
                    }
                }
            }

            all_files.push(b.file);
            all_nodes.extend(b.nodes);
            all_edges.extend(b.edges);
        }

        store.apply_incremental_update(
            identity,
            &pending_removed,
            &all_files,
            &all_nodes,
            &all_edges,
        )?;
        pending_removed.clear();
    }

    // Handle case where repo has 0 files remaining but some were removed
    if !pending_removed.is_empty() {
        store.apply_incremental_update(identity, &pending_removed, &[], &[], &[])?;
    }

    let merged_annotations = load_merged_annotations(paths);
    store.sync_annotations(&merged_annotations)?;

    let total_files = store.file_count()?;
    Ok(IndexStats {
        total_files,
        updated_files: total_updated,
        removed_files: removed_paths.len(),
        skipped_unchanged: total_files.saturating_sub(total_updated),
        elapsed_ms: started.elapsed().as_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeatlas_core::{resolve_project_identity, resolve_project_paths};

    #[test]
    fn indexes_polyglot_repo_incrementally() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("demo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/foliage.rs"),
            "/// Controls grass bending\npub struct FoliageSystem;\nimpl FoliageSystem {\n    pub fn bend_grass(&self) { update_wind(); }\n}\nfn update_wind() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/helper.py"),
            "class VehicleTracker:\n    def compute_speed(self):\n        return 42\n",
        )
        .unwrap();
        fs::write(
            root.join("src/engine.cpp"),
            "#include \"foliage.h\"\nclass VehiclePhysics {\npublic:\n    void UpdateVelocity() { Emit(\"VehicleNearFoliage\"); }\n};\n",
        )
        .unwrap();
        fs::write(
            root.join("src/grass_bend.hlsl"),
            "uniform float4 FoliageBendVector;\nvoid BendGrassMain() {}\n",
        )
        .unwrap();

        let id = resolve_project_identity(&root).unwrap();
        let mut paths = resolve_project_paths(&id).unwrap();
        paths.db_path = tmp.path().join("graph.db");
        paths.solo_data_dir = tmp.path().join("solo");

        let mut store = AtlasStore::open(&paths.db_path).unwrap();
        let s1 = index_repository(&id, &paths, &mut store).unwrap();
        assert_eq!(s1.total_files, 5);
        assert_eq!(s1.updated_files, 5);

        let s2 = index_repository(&id, &paths, &mut store).unwrap();
        assert_eq!(s2.updated_files, 0);
        assert_eq!(s2.skipped_unchanged, 5);

        assert!(!store.search("VehiclePhysics", None, None, 5).unwrap().is_empty());
        assert!(!store.search("VehicleNearFoliage", None, None, 5).unwrap().is_empty());
        assert!(!store.search("FoliageBendVector", None, None, 5).unwrap().is_empty());

        // Minified bundles must be skipped so vendor code never pollutes the graph
        fs::write(root.join("src/vendor.bundle.js"), "function noise(){}").unwrap();
        let minified_line = format!("function minNoise(){{}} {}", "a=1;".repeat(3000));
        fs::write(root.join("src/packed.js"), minified_line).unwrap();
        let s3 = index_repository(&id, &paths, &mut store).unwrap();
        assert_eq!(s3.total_files, 5);
        assert!(store.search("minNoise", None, None, 5).unwrap().is_empty());
    }
}

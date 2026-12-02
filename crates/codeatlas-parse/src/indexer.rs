use crate::config_parse::parse_config_file;
use crate::languages::{FileCategory, classify_file};
use crate::resolver::{CargoDepRaw, RepoResolutionContext};
use crate::treesitter::parse_code_file;
use anyhow::Result;
use codeatlas_core::{
    AtlasStore, Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord,
    ProjectIdentity, ProjectPaths, SymbolCandidate, load_merged_annotations,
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
/// Bumped whenever import/call/subsystem resolution rules change so stale cached graphs auto-rebuild.
pub const PARSER_VERSION: &str = "3";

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
    subsystem: String,
    nodes: Vec<NodeRecord>,
    edges: Vec<EdgeRecord>,
    raw_imports: Vec<String>,
    raw_calls: Vec<(String, String)>,
    cargo_deps: Vec<CargoDepRaw>,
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

    // Auto-rebuild derived index cleanly when parser/resolver semantics upgrade
    if store.get_meta("parser_version")?.as_deref() != Some(PARSER_VERSION) {
        store.clear_indexed_graph()?;
    }

    let discovered = discover_files(&identity.worktree_root);
    let existing_hashes = store.get_indexed_file_hashes()?;

    let current_set: HashSet<&str> = discovered.iter().map(|d| d.rel_path.as_str()).collect();
    let removed_paths: Vec<String> = existing_hashes
        .keys()
        .filter(|p| !current_set.contains(p.as_str()))
        .cloned()
        .collect();

    // Build O(F) workspace/module resolver once for exact import & scoped call linking
    let discovered_meta: Vec<(String, String, String)> = discovered
        .iter()
        .map(|d| {
            (
                d.rel_path.clone(),
                d.category.language_name().to_string(),
                subsystem_of(&d.rel_path),
            )
        })
        .collect();
    let resolver = RepoResolutionContext::build(&identity.worktree_root, &discovered_meta);
    let mut symbol_candidates: HashMap<String, Vec<SymbolCandidate>> =
        store.load_symbol_candidates()?;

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
                    let mut cargo_deps = Vec::new();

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
                            cargo_deps = parsed.cargo_deps;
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
                        subsystem,
                        nodes,
                        edges,
                        raw_imports,
                        raw_calls,
                        cargo_deps,
                    })
                })
                .collect()
        });

        let changed_bundles: Vec<ParsedFileBundle> = parsed_opt.into_iter().flatten().collect();
        if changed_bundles.is_empty() && pending_removed.is_empty() {
            continue;
        }

        total_updated += changed_bundles.len();
        // Refresh candidate entries for changed files before resolving calls
        let changed_file_paths: HashSet<&str> =
            changed_bundles.iter().map(|b| b.file.path.as_str()).collect();
        for cands in symbol_candidates.values_mut() {
            cands.retain(|c| !changed_file_paths.contains(c.file_path.as_str()));
        }
        for b in &changed_bundles {
            for n in &b.nodes {
                if matches!(n.kind, NodeKind::Callable | NodeKind::Type) {
                    let short = n.name.rsplit("::").next().unwrap_or(&n.name).to_string();
                    symbol_candidates
                        .entry(short)
                        .or_default()
                        .push(SymbolCandidate {
                            id: n.id.clone(),
                            file_path: b.file.path.clone(),
                            language: b.file.language.clone(),
                            subsystem: b.subsystem.clone(),
                        });
                }
            }
        }

        let mut all_files = Vec::with_capacity(changed_bundles.len());
        let mut all_nodes = Vec::new();
        let mut all_edges = Vec::new();

        for b in changed_bundles {
            let file_id = format!("file:{}", b.file.path);
            let mut imported_files: HashSet<String> = HashSet::new();
            let mut imported_subsystems: HashSet<String> = HashSet::new();

            // 1. Workspace/path Cargo.toml dependencies -> real target crate entry files
            for dep in &b.cargo_deps {
                if let Some(target_rel) = resolver.resolve_cargo_dep(&b.file.path, dep) {
                    let edge_kind = if dep.section == "dev-dependencies" {
                        EdgeKind::Configures
                    } else {
                        EdgeKind::Imports
                    };
                    all_edges.push(EdgeRecord {
                        src_id: file_id.clone(),
                        dst_id: format!("file:{target_rel}"),
                        kind: edge_kind,
                        confidence: Confidence::ResolvedAst,
                        metadata: format!("cargo {} {}", dep.section, dep.dep_name),
                    });
                } else {
                    all_edges.push(EdgeRecord {
                        src_id: file_id.clone(),
                        dst_id: format!("ext:crate:{}", dep.dep_name),
                        kind: EdgeKind::Imports,
                        confidence: Confidence::ResolvedAst,
                        metadata: format!("cargo {} {}", dep.section, dep.dep_name),
                    });
                }
            }

            // 2. Language-aware imports / mods / includes
            for imp in &b.raw_imports {
                let resolved = resolver.resolve_import(&b.file.path, &b.file.language, imp);
                if resolved.is_empty() {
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
                } else {
                    for (target_rel, conf) in resolved {
                        imported_files.insert(target_rel.clone());
                        if let Some(sub) = resolver.file_subsystem.get(&target_rel) {
                            imported_subsystems.insert(sub.clone());
                        }
                        all_edges.push(EdgeRecord {
                            src_id: file_id.clone(),
                            dst_id: format!("file:{target_rel}"),
                            kind: EdgeKind::Imports,
                            confidence: conf,
                            metadata: imp.chars().take(80).collect(),
                        });
                    }
                }
            }

            // 3. Strictly scoped Calls (language family + imported scope + generic stoplist)
            for (caller_id, callee_name) in &b.raw_calls {
                if let Some(cands) = symbol_candidates.get(callee_name) {
                    if let Some(target_id) = resolver.resolve_call(
                        caller_id,
                        &b.file.path,
                        &b.file.language,
                        &b.subsystem,
                        &imported_files,
                        &imported_subsystems,
                        callee_name,
                        cands,
                    ) {
                        all_edges.push(EdgeRecord {
                            src_id: caller_id.clone(),
                            dst_id: target_id,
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

    store.set_meta("parser_version", PARSER_VERSION)?;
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

    #[test]
    fn resolves_rust_workspace_multiline_js_and_blocks_bogus_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("ws_demo");
        fs::create_dir_all(root.join("crates/core-lib/src")).unwrap();
        fs::create_dir_all(root.join("crates/cli-app/src")).unwrap();
        fs::create_dir_all(root.join("web/src")).unwrap();

        // Workspace root Cargo.toml with workspace.dependencies
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core-lib\", \"crates/cli-app\"]\n[workspace.dependencies]\ncore-lib = { path = \"crates/core-lib\" }\n",
        )
        .unwrap();

        // core-lib crate (has Store::open and helper mod; NEVER depends on cli-app)
        fs::write(
            root.join("crates/core-lib/Cargo.toml"),
            "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/core-lib/src/lib.rs"),
            "pub mod store;\npub use store::Store;\npub fn boot() { run(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/core-lib/src/store.rs"),
            "pub struct Store;\nimpl Store {\n    pub fn open() -> Self { Self }\n    pub fn render(&self) {}\n}\n",
        )
        .unwrap();

        // cli-app crate depends on core-lib via workspace = true and uses core_lib::Store
        fs::write(
            root.join("crates/cli-app/Cargo.toml"),
            "[package]\nname = \"cli-app\"\nversion = \"0.1.0\"\n[dependencies]\ncore-lib = { workspace = true }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/cli-app/src/main.rs"),
            "use core_lib::Store;\npub fn run() {\n    let s = Store::open();\n    s.render();\n}\n",
        )
        .unwrap();

        // Standalone JS frontend with multi-line import and generic calls matching Rust names
        fs::write(
            root.join("web/src/util.js"),
            "export function formatLabel(x) { return String(x); }\n",
        )
        .unwrap();
        fs::write(
            root.join("web/src/app.js"),
            "import {\n  formatLabel\n} from './util';\nfunction init() {\n  open();\n  render();\n  formatLabel('hi');\n}\n",
        )
        .unwrap();

        let id = resolve_project_identity(&root).unwrap();
        let mut paths = resolve_project_paths(&id).unwrap();
        paths.db_path = tmp.path().join("graph.db");
        paths.solo_data_dir = tmp.path().join("solo");

        let mut store = AtlasStore::open(&paths.db_path).unwrap();
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, edges) = store.export_graph_snapshot().unwrap();

        // 1. Rust workspace Cargo.toml dep resolves to real core-lib file (not dep:...)
        assert!(
            edges.iter().any(|e| {
                e.src_id == "file:crates/cli-app/Cargo.toml"
                    && e.dst_id == "file:crates/core-lib/src/lib.rs"
                    && e.kind == "imports"
            }),
            "Expected cli-app/Cargo.toml -> core-lib/src/lib.rs; got edges: {edges:?}"
        );

        // 2. Rust `use core_lib::Store;` resolves to real core-lib file
        assert!(
            edges.iter().any(|e| {
                e.src_id == "file:crates/cli-app/src/main.rs"
                    && (e.dst_id == "file:crates/core-lib/src/lib.rs"
                        || e.dst_id == "file:crates/core-lib/src/store.rs")
                    && e.kind == "imports"
            }),
            "Expected cli-app/src/main.rs -> core-lib import edge"
        );

        // 3. Rust `pub mod store;` resolves to core-lib/src/store.rs
        assert!(
            edges.iter().any(|e| {
                e.src_id == "file:crates/core-lib/src/lib.rs"
                    && e.dst_id == "file:crates/core-lib/src/store.rs"
                    && e.kind == "imports"
            }),
            "Expected mod store -> core-lib/src/store.rs"
        );

        // 4. Multi-line JS import resolves to web/src/util.js
        assert!(
            edges.iter().any(|e| {
                e.src_id == "file:web/src/app.js"
                    && e.dst_id == "file:web/src/util.js"
                    && e.kind == "imports"
            }),
            "Expected multi-line JS import -> web/src/util.js"
        );

        // 5. NO bogus reverse call from core-lib -> cli-app
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id.contains("core-lib") && e.dst_id.contains("cli-app")),
            "core-lib must NOT have any bogus reverse edge to cli-app"
        );

        // 6. NO bogus cross-language calls from JS web/ -> Rust crates/
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id.contains("web/") && e.dst_id.contains("crates/")),
            "JS web/ must NOT have any bogus edges into Rust crates/"
        );
    }
}

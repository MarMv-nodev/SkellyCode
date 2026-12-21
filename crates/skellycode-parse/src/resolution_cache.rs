use crate::resolver::RepoResolutionContextInner;
use skellycode_core::read_bounded_no_follow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_CACHED_REPOS: usize = 8;
const MAX_FINGERPRINT_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

/// Returns `true` if `rel_path` is a manifest/config file whose contents are read
/// by `RepoResolutionContextInner::build_uncached`.
#[inline]
fn is_resolution_manifest(rel_path: &str) -> bool {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    matches!(
        fname,
        "Cargo.toml" | "package.json" | "tsconfig.json" | "jsconfig.json"
    )
}

fn hash_optional_file(hasher: &mut blake3::Hasher, abs_path: &Path) {
    match read_bounded_no_follow(abs_path, MAX_FINGERPRINT_MANIFEST_BYTES) {
        Ok(bytes) => {
            hasher.update(&[1u8]);
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        Err(_) => {
            hasher.update(&[0u8]);
        }
    }
}

/// Computes an order-independent structural fingerprint covering every input that
/// `RepoResolutionContextInner::build_uncached` depends on:
/// - The full set of discovered `(rel_path, language, subsystem)` triples.
/// - The exact bytes of all resolution manifests (`Cargo.toml`, `package.json`,
///   `tsconfig.json`, `jsconfig.json`) present in the repository.
/// - The sorted `go_mods` list and exact bytes of each `go.mod` (plus the root
///   `go.mod` fallback checked by `RepoResolutionContextInner::build_uncached`).
pub(crate) fn compute_structure_fingerprint(
    root: &Path,
    files: &[(String, String, String)],
    go_mods: &[String],
) -> [u8; 32] {
    let mut entries: Vec<(&str, &str, &str)> = files
        .iter()
        .map(|(p, l, s)| (p.as_str(), l.as_str(), s.as_str()))
        .collect();
    entries.sort_unstable();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"skelly-res-ctx-v1\0");
    hasher.update(&(entries.len() as u64).to_le_bytes());

    let mut manifests: Vec<&str> = Vec::new();
    let mut root_go_mod_is_symlink = false;
    for (rel, lang, sub) in &entries {
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(lang.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(sub.as_bytes());
        hasher.update(&[0u8]);
        if *lang != "symlink_ref" {
            if is_resolution_manifest(rel) {
                manifests.push(rel);
            }
        } else if *rel == "go.mod" {
            root_go_mod_is_symlink = true;
        }
    }

    hasher.update(&(manifests.len() as u64).to_le_bytes());
    for rel in manifests {
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        hash_optional_file(&mut hasher, &root.join(rel));
    }

    let mut sorted_go_mods: Vec<&str> = go_mods.iter().map(String::as_str).collect();
    sorted_go_mods.sort_unstable();
    hasher.update(&(sorted_go_mods.len() as u64).to_le_bytes());
    let mut has_root_go_mod = false;
    for rel in sorted_go_mods {
        if rel == "go.mod" {
            has_root_go_mod = true;
        }
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        hash_optional_file(&mut hasher, &root.join(rel));
    }

    // Matches `RepoResolutionContextInner::build_uncached`: skip `/go.mod` fallback on OS profiles (`root == "/"`).
    if !has_root_go_mod && root != Path::new("/") && !root_go_mod_is_symlink {
        hasher.update(b"root:go.mod\0");
        hash_optional_file(&mut hasher, &root.join("go.mod"));
    }

    *hasher.finalize().as_bytes()
}

struct CachedContext {
    fingerprint: [u8; 32],
    ctx: Arc<RepoResolutionContextInner>,
    last_used: u64,
}

struct ResolutionCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<PathBuf, CachedContext>,
}

impl ResolutionCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    fn get(
        &mut self,
        key: &Path,
        fingerprint: &[u8; 32],
    ) -> Option<Arc<RepoResolutionContextInner>> {
        let entry = self.entries.get_mut(key)?;
        if &entry.fingerprint != fingerprint {
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        entry.last_used = self.tick;
        Some(Arc::clone(&entry.ctx))
    }

    fn insert(
        &mut self,
        key: PathBuf,
        fingerprint: [u8; 32],
        ctx: Arc<RepoResolutionContextInner>,
    ) {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.capacity
            && let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&evict_key);
        }
        self.entries.insert(
            key,
            CachedContext {
                fingerprint,
                ctx,
                last_used: tick,
            },
        );
    }
}

static GLOBAL_CACHE: OnceLock<Mutex<ResolutionCache>> = OnceLock::new();

fn global_cache() -> &'static Mutex<ResolutionCache> {
    GLOBAL_CACHE.get_or_init(|| Mutex::new(ResolutionCache::new(MAX_CACHED_REPOS)))
}

fn canonical_key(root: &Path) -> PathBuf {
    dunce::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

fn get_or_build_inner<F>(
    cache: &Mutex<ResolutionCache>,
    root: &Path,
    files: &[(String, String, String)],
    go_mods: &[String],
    build_ctx: F,
) -> (Arc<RepoResolutionContextInner>, bool)
where
    F: FnOnce() -> RepoResolutionContextInner,
{
    let key = canonical_key(root);
    let fingerprint = compute_structure_fingerprint(root, files, go_mods);

    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = guard.get(&key, &fingerprint) {
            return (hit, true);
        }
    }

    let built = Arc::new(build_ctx());
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(key, fingerprint, Arc::clone(&built));
    }
    (built, false)
}

/// Returns a cached `Arc<RepoResolutionContextInner>` when the repository
/// structure and resolution manifests are unchanged, otherwise builds and caches
/// a fresh context.
pub(crate) fn get_or_build(
    root: &Path,
    files: &[(String, String, String)],
    go_mods: &[String],
) -> Arc<RepoResolutionContextInner> {
    get_or_build_inner(global_cache(), root, files, go_mods, || {
        RepoResolutionContextInner::build_uncached(root, files, go_mods)
    })
    .0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indexer::index_repository;
    use skellycode_core::{SkellyStore, resolve_project_identity, resolve_project_paths};
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    fn write_file(root: &Path, rel: &str, content: &str) {
        let abs = root.join(rel);
        if let Some(parent) = abs.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(abs, content).unwrap();
    }

    fn meta_from(pairs: &[(&str, &str)]) -> Vec<(String, String, String)> {
        pairs
            .iter()
            .map(|(p, l)| ((*p).to_string(), (*l).to_string(), "src".to_string()))
            .collect()
    }

    #[test]
    fn content_only_source_edit_hits_cache_and_skips_rebuild() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_file(
            root,
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            root,
            "src/lib.rs",
            "mod util;\npub fn run() { util::a(); }\n",
        );
        write_file(root, "src/util.rs", "pub fn a() {}\n");

        let cache = Mutex::new(ResolutionCache::new(4));
        let builds = AtomicUsize::new(0);
        let files = meta_from(&[
            ("Cargo.toml", "cargo_toml"),
            ("src/lib.rs", "rust"),
            ("src/util.rs", "rust"),
        ]);

        let (ctx1, hit1) = get_or_build_inner(&cache, root, &files, &[], || {
            builds.fetch_add(1, Ordering::SeqCst);
            RepoResolutionContextInner::build_uncached(root, &files, &[])
        });
        assert!(!hit1);
        assert_eq!(builds.load(Ordering::SeqCst), 1);

        // Edit a source file (non-manifest) and shuffle discovery order.
        write_file(root, "src/util.rs", "pub fn a() {}\npub fn b() {}\n");
        let shuffled = meta_from(&[
            ("src/util.rs", "rust"),
            ("Cargo.toml", "cargo_toml"),
            ("src/lib.rs", "rust"),
        ]);

        let (ctx2, hit2) = get_or_build_inner(&cache, root, &shuffled, &[], || {
            builds.fetch_add(1, Ordering::SeqCst);
            unreachable!("cache should hit on content-only source edit")
        });
        assert!(hit2);
        assert!(Arc::ptr_eq(&ctx1, &ctx2));
        assert_eq!(builds.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn adding_or_removing_file_invalidates_cache() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_file(root, "src/lib.rs", "pub fn main() {}\n");

        let cache = Mutex::new(ResolutionCache::new(4));
        let files_v1 = meta_from(&[("src/lib.rs", "rust")]);
        let (ctx1, hit1) = get_or_build_inner(&cache, root, &files_v1, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files_v1, &[])
        });
        assert!(!hit1);
        assert!(!ctx1.file_set.contains("src/extra.rs"));

        // Adding a new file must miss and rebuild.
        write_file(root, "src/extra.rs", "pub fn extra() {}\n");
        let files_v2 = meta_from(&[("src/lib.rs", "rust"), ("src/extra.rs", "rust")]);
        let (ctx2, hit2) = get_or_build_inner(&cache, root, &files_v2, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files_v2, &[])
        });
        assert!(!hit2);
        assert!(ctx2.file_set.contains("src/extra.rs"));

        // Removing the file must miss again.
        let (ctx3, hit3) = get_or_build_inner(&cache, root, &files_v1, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files_v1, &[])
        });
        assert!(!hit3);
        assert!(!ctx3.file_set.contains("src/extra.rs"));
    }

    #[test]
    fn manifest_edit_with_same_byte_length_invalidates_cache() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_file(
            root,
            "tsconfig.json",
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@app/*":["src/aaa/*"]}}}"#,
        );
        write_file(root, "src/aaa/mod.ts", "export const x = 1;\n");
        write_file(root, "src/bbb/mod.ts", "export const x = 2;\n");
        write_file(root, "src/main.ts", "import { x } from '@app/mod';\n");

        let files = meta_from(&[
            ("tsconfig.json", "json"),
            ("src/aaa/mod.ts", "typescript"),
            ("src/bbb/mod.ts", "typescript"),
            ("src/main.ts", "typescript"),
        ]);
        let cache = Mutex::new(ResolutionCache::new(4));

        let (ctx1, hit1) = get_or_build_inner(&cache, root, &files, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files, &[])
        });
        assert!(!hit1);
        let res1 =
            ctx1.resolve_import("src/main.ts", "typescript", "import { x } from '@app/mod';");
        assert!(res1.iter().any(|(t, _)| t == "src/aaa/mod.ts"));

        // Same-second, same-byte-length edit to tsconfig.json ("aaa" -> "bbb").
        write_file(
            root,
            "tsconfig.json",
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@app/*":["src/bbb/*"]}}}"#,
        );

        let (ctx2, hit2) = get_or_build_inner(&cache, root, &files, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files, &[])
        });
        assert!(!hit2, "manifest byte change must invalidate cache");
        let res2 =
            ctx2.resolve_import("src/main.ts", "typescript", "import { x } from '@app/mod';");
        assert!(res2.iter().any(|(t, _)| t == "src/bbb/mod.ts"));
        assert!(!res2.iter().any(|(t, _)| t == "src/aaa/mod.ts"));
    }

    #[test]
    fn go_mod_edit_invalidates_cache_even_with_empty_go_mods_list() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_file(root, "go.mod", "module example.com/alpha\n");
        write_file(root, "pkg/util.go", "package pkg\nfunc Help() {}\n");

        let files = vec![("pkg/util.go".into(), "go".into(), "pkg".into())];
        let cache = Mutex::new(ResolutionCache::new(4));

        let (ctx1, hit1) = get_or_build_inner(&cache, root, &files, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files, &[])
        });
        assert!(!hit1);
        let r1 = ctx1.resolve_import("main.go", "go", "\"example.com/alpha/pkg\"");
        assert!(r1.iter().any(|(t, _)| t == "pkg/util.go"));

        write_file(root, "go.mod", "module example.com/bravo\n");
        let (ctx2, hit2) = get_or_build_inner(&cache, root, &files, &[], || {
            RepoResolutionContextInner::build_uncached(root, &files, &[])
        });
        assert!(!hit2, "root go.mod fallback edit must invalidate cache");
        let r2 = ctx2.resolve_import("main.go", "go", "\"example.com/bravo/pkg\"");
        assert!(r2.iter().any(|(t, _)| t == "pkg/util.go"));
    }

    #[test]
    fn lru_eviction_and_missing_root_are_handled_safely() {
        let cache = Mutex::new(ResolutionCache::new(2));
        let r1 = PathBuf::from("/nonexistent-skelly-test-repo-1");
        let r2 = PathBuf::from("/nonexistent-skelly-test-repo-2");
        let r3 = PathBuf::from("/nonexistent-skelly-test-repo-3");

        let (_, h1) = get_or_build_inner(&cache, &r1, &[], &[], || {
            RepoResolutionContextInner::build_uncached(&r1, &[], &[])
        });
        let (_, h2) = get_or_build_inner(&cache, &r2, &[], &[], || {
            RepoResolutionContextInner::build_uncached(&r2, &[], &[])
        });
        assert!(!h1 && !h2);

        // Touch r1 so r2 becomes the least recently used.
        let (_, h1_again) = get_or_build_inner(&cache, &r1, &[], &[], || {
            unreachable!("r1 should still be cached")
        });
        assert!(h1_again);

        // Inserting r3 must evict r2, keeping r1 and r3.
        let (_, h3) = get_or_build_inner(&cache, &r3, &[], &[], || {
            RepoResolutionContextInner::build_uncached(&r3, &[], &[])
        });
        assert!(!h3);

        let guard = cache.lock().unwrap();
        assert_eq!(guard.entries.len(), 2);
        assert!(guard.entries.contains_key(&r1));
        assert!(guard.entries.contains_key(&r3));
        assert!(!guard.entries.contains_key(&r2));
    }

    #[test]
    fn incremental_index_repository_preserves_edges_across_cached_and_invalidated_runs() {
        let tmp = TempDir::new().unwrap();
        let root_buf = tmp.path().join("repo");
        let root = root_buf.as_path();
        write_file(
            root,
            "Cargo.toml",
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            root,
            "src/lib.rs",
            "mod helper;\npub fn entry() { helper::ping(); }\n",
        );
        write_file(root, "src/helper.rs", "pub fn ping() {}\n");

        let identity = resolve_project_identity(root).unwrap();
        let mut paths = resolve_project_paths(&identity).unwrap();
        paths.db_path = tmp.path().join("cache_e2e.db");
        paths.data_dir = tmp.path().join("cache_e2e_solo");
        let mut store = SkellyStore::open(&paths.db_path).unwrap();

        let s1 = index_repository(&identity, &paths, &mut store).unwrap();
        assert_eq!(s1.total_files, 3);

        // Content-only edit of an existing source file (should hit global resolution cache).
        write_file(
            root,
            "src/helper.rs",
            "pub fn ping() {}\npub fn pong() {}\n",
        );
        let s2 = index_repository(&identity, &paths, &mut store).unwrap();
        assert_eq!(s2.updated_files, 1);

        let (_, edges) = store.export_graph_snapshot().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:src/lib.rs" && e.dst_id == "file:src/helper.rs"),
            "import edge from lib.rs to helper.rs must remain intact after cached incremental reindex"
        );

        // Add a brand-new module file and import it (must invalidate cache and resolve new edge).
        write_file(root, "src/extra.rs", "pub fn bonus() {}\n");
        write_file(
            root,
            "src/lib.rs",
            "mod helper;\nmod extra;\npub fn entry() { helper::ping(); extra::bonus(); }\n",
        );
        let s3 = index_repository(&identity, &paths, &mut store).unwrap();
        assert_eq!(s3.total_files, 4);

        let (_, edges_after) = store.export_graph_snapshot().unwrap();
        assert!(
            edges_after
                .iter()
                .any(|e| e.src_id == "file:src/lib.rs" && e.dst_id == "file:src/extra.rs"),
            "new module edge must resolve after cache invalidation on file addition"
        );
    }
}

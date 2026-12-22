use crate::config_parse::{AbsRef, parse_config_file_with_home, parse_symlink_ref};
#[cfg(unix)]
use crate::languages::shebang_lang;
use crate::languages::{ClassifyMode, CodeLang, ConfigLang, FileCategory, classify_path};
use crate::resolver::{CargoDepRaw, RepoResolutionContext};
use crate::treesitter::parse_code_file;
use anyhow::{Context, Result, bail};
use ignore::WalkBuilder;
use ignore::gitignore::GitignoreBuilder;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use skellycode_core::{
    Confidence, DiscoveryStats, EdgeKind, EdgeRecord, FileRecord, MAX_SNAPSHOT_BYTES, NodeKind,
    NodeRecord, OS_HOME_DENY_PREFIXES, OS_SYSTEM_DENY_PREFIXES, ProjectIdentity, ProjectPaths,
    SkellyStore, SnapshotKind, SnapshotMetaEntry, SymbolCandidate, ValidatedProfile, VfsMode,
    annotations_fingerprint, cache_root_commit, current_home_dir, is_builtin_os_noise_dir,
    is_builtin_os_noise_file, is_os_sensitive_abs, is_test_entity, list_snapshot_files,
    load_annotations, normalize_path_key, normalize_path_separators,
    read_private_owned_file_bounded, redact_sensitive, sanitize_untrusted_text, subsystem_of,
};
#[cfg(unix)]
use skellycode_core::{entry_dev_matches, read_prefix_no_follow};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SHEBANG_FILE_BYTES: u64 = 256 * 1024;
#[cfg(unix)]
const SHEBANG_PREFIX_BYTES: usize = 256;
const STREAMING_CHUNK_SIZE: usize = 4000;
pub const PARSER_VERSION: &str = "13";

fn normalize_idl_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn build_idl_token_map(channels: &[(String, String)]) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (id, _name) in channels {
        let Some(rest) = id.strip_prefix("chan:idl:") else {
            continue;
        };
        let Some((_, key)) = rest.split_once(':') else {
            continue;
        };
        let mut push = |tok: String| {
            if tok.len() >= 4 {
                let entry = map.entry(tok).or_default();
                if !entry.contains(id) {
                    entry.push(id.clone());
                }
            }
        };
        if let Some(op) = key.strip_prefix("op:") {
            push(normalize_idl_token(op));
        } else if let Some((_, method)) = key.rsplit_once('.') {
            push(normalize_idl_token(method));
            push(normalize_idl_token(key));
        }
    }
    map
}

static PARSE_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();

fn parse_pool() -> &'static rayon::ThreadPool {
    PARSE_POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("rayon thread pool")
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStats {
    pub total_files: usize,
    pub updated_files: usize,
    pub removed_files: usize,
    pub skipped_unchanged: usize,
    pub elapsed_ms: u128,
    #[serde(default)]
    pub skipped: DiscoveryStats,
}

enum DiscoverySource<'a> {
    Tree,
    Vcs,
    Profile(&'a ValidatedProfile),
}

struct DiscoveredFile {
    abs_path: PathBuf,
    rel_path: String,
    category: FileCategory,
    size_bytes: u64,
    mtime_secs: i64,
    symlink_target: Option<String>,
}
struct ParsedBundle {
    file: FileRecord,
    subsystem: String,
    nodes: Vec<NodeRecord>,
    edges: Vec<EdgeRecord>,
    raw_imports: Vec<String>,
    raw_calls: Vec<(String, String)>,
    raw_qualified_calls: Vec<String>,
    raw_impls: Vec<(String, String)>,
    cargo_deps: Vec<CargoDepRaw>,
    npm_deps: Vec<(String, String)>,
    file_refs: Vec<(String, String)>,
    abs_refs: Vec<AbsRef>,
}

fn is_permission_denied_err(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|ioe| ioe.kind() == ErrorKind::PermissionDenied)
    })
}

fn probe_shebang_category(abs: &Path, meta: &fs::Metadata) -> Result<Option<FileCategory>, bool> {
    if abs.extension().is_some() || meta.len() > MAX_SHEBANG_FILE_BYTES {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o111) == 0 {
            return Ok(None);
        }
        match read_prefix_no_follow(abs, SHEBANG_PREFIX_BYTES) {
            Ok(pref) => Ok(shebang_lang(&pref).map(FileCategory::Code)),
            Err(e) => Err(is_permission_denied_err(&e)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(None)
    }
}

fn extract_polkit_js_edges(rel_path: &str, source: &str) -> (Vec<NodeRecord>, Vec<EdgeRecord>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"action\.id\s*===?\s*["']([^"']+)["']"#).expect("polkit regex")
    });
    let file_id = format!("file:{rel_path}");
    let mut seen = HashSet::new();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for cap in re.captures_iter(source) {
        let raw_id = cap[1].trim();
        let bounded: String = raw_id.chars().take(1024).collect();
        let action_id: String = sanitize_untrusted_text(&redact_sensitive(&bounded))
            .chars()
            .take(200)
            .collect();
        if action_id.is_empty() {
            continue;
        }
        let chan_id = format!("chan:sys:polkit:{action_id}");
        if seen.insert(chan_id.clone()) {
            let mut n = NodeRecord::simple(
                &chan_id,
                NodeKind::DataChannel,
                &action_id,
                format!("channel/sys/polkit/{action_id}"),
                "channel",
                "",
                0.85,
                "channel/sys",
            );
            n.signature = format!("polkit action {action_id}")
                .chars()
                .take(120)
                .collect();
            nodes.push(n);
            edges.push(EdgeRecord::new(
                &file_id,
                chan_id,
                EdgeKind::Configures,
                Confidence::HeuristicName,
                "polkit rule",
            ));
        }
    }
    (nodes, edges)
}

fn push_abs_ref_edges(
    edges: &mut Vec<EdgeRecord>,
    file_id: &str,
    abs_refs: &[AbsRef],
    resolver: &RepoResolutionContext,
) {
    for aref in abs_refs {
        let dst = if let Some(target_rel) = resolver.resolve_abs_ref(&aref.path) {
            format!("file:{target_rel}")
        } else {
            let prefix = if aref.kind == EdgeKind::Calls {
                "ext:bin:"
            } else {
                "ext:path:"
            };
            format!("{prefix}{}", aref.path)
        };
        edges.push(EdgeRecord::new(
            file_id,
            dst,
            aref.kind,
            Confidence::ResolvedAst,
            &aref.label,
        ));
    }
}

#[derive(Default)]
struct AtomicSkipCounters {
    sensitive: AtomicUsize,
    excluded: AtomicUsize,
}

/// Default pre-read denylist for sensitive credential/key files (executed BEFORE opening or reading bytes).
pub fn is_sensitive_file(rel_path: &str) -> bool {
    let norm = normalize_path_separators(rel_path).to_ascii_lowercase();
    let fname = norm.rsplit('/').next().unwrap_or(norm.as_str());
    if fname == ".env" || fname == ".envrc" || fname.starts_with(".env.") || fname.ends_with(".env")
    {
        return true;
    }
    if matches!(
        fname,
        ".netrc"
            | "_netrc"
            | ".npmrc"
            | ".pypirc"
            | ".yarnrc.yml"
            | ".dockercfg"
            | ".htpasswd"
            | ".git-credentials"
            | ".pgpass"
            | ".my.cnf"
            | ".s3cfg"
            | ".boto"
            | "credentials.json"
            | "application_default_credentials.json"
            | "secrets.json"
            | "secrets.yml"
            | "secrets.yaml"
            | "secrets.toml"
            | "secret.json"
            | "secret.yml"
            | "secret.yaml"
            | "secret.toml"
            | "auth.json"
            | "token.json"
            | "tokens.json"
            | "appsettings.secrets.json"
            | "local.settings.json"
            | "terraform.tfvars"
            | "shadow"
            | "shadow-"
            | "gshadow"
            | "gshadow-"
            | "sudoers"
            | "crypttab"
            | "opasswd"
            | "chap-secrets"
            | "pap-secrets"
            | "ipsec.secrets"
            | "wpa_supplicant.conf"
            | "key3.db"
            | "key4.db"
            | "logins.json"
            | "signons.sqlite"
            | "cookies.sqlite"
            | "cookies"
            | "login data"
            | "login data for account"
            | "web data"
    ) {
        return true;
    }
    if [
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "id_ed25519_sk",
        "id_ecdsa_sk",
    ]
    .iter()
    .any(|k| fname == *k || fname.starts_with(&format!("{k}.")))
    {
        return true;
    }
    if [
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".p8",
        ".jks",
        ".keystore",
        ".kdbx",
        ".ppk",
        ".asc",
        ".gpg",
        ".tfvars",
        ".tfstate",
        ".tfstate.backup",
        ".kubeconfig",
        ".nmconnection",
    ]
    .iter()
    .any(|ext| fname.ends_with(ext))
        || fname.contains(".sops.")
    {
        return true;
    }
    if (fname.contains("service-account")
        || fname.contains("service_account")
        || fname.contains("credentials")
        || fname.starts_with("firebase-adminsdk"))
        && fname.ends_with(".json")
    {
        return true;
    }
    if fname.starts_with("ssh_host_") && fname.ends_with("_key") {
        return true;
    }
    if norm.contains(".aws/credentials")
        || norm.contains(".aws/config")
        || norm.contains(".cargo/credentials")
        || norm.contains(".docker/config.json")
        || norm.contains(".kube/config")
        || norm.starts_with(".ssh/")
        || norm.contains("/.ssh/")
    {
        return true;
    }
    // Mirror the hard OS `/etc/` denylist for anchor repos that snapshot system directories.
    // Skip `/root` because a repo-relative `root/` directory (e.g. `src/root/...`) is ordinary code.
    if OS_SYSTEM_DENY_PREFIXES
        .iter()
        .filter(|p| **p != "/root")
        .any(|p| {
            let low = p.trim_start_matches('/').to_ascii_lowercase();
            let dir_pat = format!("{low}/");
            norm == low
                || norm.starts_with(&dir_pat)
                || norm.contains(&format!("/{dir_pat}"))
                || norm.ends_with(&format!("/{low}"))
        })
    {
        return true;
    }
    if OS_HOME_DENY_PREFIXES.iter().any(|p| {
        let low = p.to_ascii_lowercase();
        let dir_pat = format!("{low}/");
        norm == low
            || norm.starts_with(&dir_pat)
            || norm.contains(&format!("/{dir_pat}"))
            || norm.ends_with(&format!("/{low}"))
    }) {
        return true;
    }
    false
}

fn discover_files(root: &Path) -> (Vec<DiscoveredFile>, Vec<String>) {
    let mut files = Vec::new();
    let mut go_mods = Vec::new();
    let canon_root = dunce::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut parent_ok_cache: HashMap<PathBuf, bool> = HashMap::new();
    for e in WalkBuilder::new(root)
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .add_custom_ignore_filename(".skellyignore")
        .filter_entry(|e| {
            !matches!(
                e.file_name().to_string_lossy().as_ref(),
                ".git"
                    | "target"
                    | "node_modules"
                    | ".venv"
                    | "__pycache__"
                    | ".skellycode"
                    | "vendor"
                    | "thirdparty"
                    | "third_party"
            )
        })
        .build()
        .flatten()
    {
        if e.path_is_symlink() {
            continue;
        }
        if e.file_type().is_none_or(|ft| !ft.is_file()) {
            continue;
        }
        let abs = e.path().to_path_buf();
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_path = normalize_path_separators(&rel.to_string_lossy()).into_owned();
        if is_sensitive_file(&rel_path) {
            continue;
        }
        let is_go_mod = e.file_name() == "go.mod";
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            continue;
        }
        if let Some(parent) = abs.parent() {
            let ok = *parent_ok_cache
                .entry(parent.to_path_buf())
                .or_insert_with(|| {
                    dunce::canonicalize(parent).is_ok_and(|c| c.starts_with(&canon_root))
                });
            if !ok {
                continue;
            }
        }
        let category = if is_go_mod {
            None
        } else {
            match classify_path(&abs, ClassifyMode::Code) {
                Some(cat) => Some(cat),
                None => match probe_shebang_category(&abs, &meta) {
                    Ok(Some(cat)) => Some(cat),
                    _ => continue,
                },
            }
        };
        if is_go_mod {
            go_mods.push(rel_path);
            continue;
        }
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        files.push(DiscoveredFile {
            abs_path: abs,
            rel_path,
            category: category.unwrap(),
            size_bytes: meta.len(),
            mtime_secs,
            symlink_target: None,
        });
    }
    (files, go_mods)
}

fn discover_files_profile(
    profile: &ValidatedProfile,
    home: &Path,
) -> Result<(Vec<DiscoveredFile>, Vec<String>, DiscoveryStats)> {
    let mut files = Vec::new();
    let mut go_mods = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut stats = DiscoveryStats::default();
    let max_file_bytes = profile.profile.limits.max_file_bytes;

    for root in &profile.roots {
        let mut ig_builder = GitignoreBuilder::new(&root.canon_path);
        for pat in &root.exclude {
            ig_builder.add_line(None, pat).with_context(|| {
                format!(
                    "invalid exclude pattern '{pat}' for root '{}' in profile '{}'",
                    root.raw_path, profile.name
                )
            })?;
        }
        let ig = Arc::new(ig_builder.build()?);
        let counters = Arc::new(AtomicSkipCounters::default());
        let counters_filter = Arc::clone(&counters);
        let ig_filter = Arc::clone(&ig);
        let home_filter = home.to_path_buf();
        let root_path_filter = root.canon_path.clone();
        let mut parent_ok_cache: HashMap<PathBuf, bool> = HashMap::new();

        let walker = WalkBuilder::new(&root.canon_path)
            .hidden(false)
            .follow_links(false)
            .same_file_system(true)
            .git_ignore(root.is_anchor)
            .git_global(false)
            .git_exclude(root.is_anchor)
            .add_custom_ignore_filename(".skellyignore")
            .filter_entry(move |e| {
                if e.depth() == 0 || e.path() == root_path_filter {
                    return true;
                }
                let p = e.path();
                // Hard non-overridable OS denylist executes BEFORE user exclude/negation.
                if is_os_sensitive_abs(p, &home_filter) {
                    counters_filter.sensitive.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
                let matched = ig_filter.matched(p, is_dir);
                if matched.is_ignore() {
                    counters_filter.excluded.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                let name = e.file_name().to_string_lossy();
                if !matched.is_whitelist() {
                    if is_dir && is_builtin_os_noise_dir(name.as_ref()) {
                        counters_filter.excluded.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    if !is_dir && is_builtin_os_noise_file(name.as_ref()) {
                        counters_filter.excluded.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                }
                true
            })
            .build();

        for entry_res in walker {
            let e = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    if err
                        .io_error()
                        .is_some_and(|ioe| ioe.kind() == ErrorKind::PermissionDenied)
                    {
                        stats.permission_dirs += 1;
                    }
                    continue;
                }
            };
            if e.depth() == 0 || e.file_type().is_some_and(|ft| ft.is_dir()) {
                continue;
            }
            let abs = e.path().to_path_buf();
            let sym_meta = match fs::symlink_metadata(&abs) {
                Ok(m) => m,
                Err(ioe) => {
                    if ioe.kind() == ErrorKind::PermissionDenied {
                        stats.permission_files += 1;
                    }
                    continue;
                }
            };
            if sym_meta.file_type().is_dir() {
                continue;
            }

            let key = normalize_path_key(&abs).trim_start_matches('/').to_string();
            if key.is_empty() {
                continue;
            }

            // Defense in depth: re-check both hard OS denylist and universal basename denylist before reading/linking.
            if is_os_sensitive_abs(&abs, home) || is_sensitive_file(&key) {
                stats.sensitive += 1;
                continue;
            }

            if let Some(parent) = abs.parent() {
                let ok = *parent_ok_cache
                    .entry(parent.to_path_buf())
                    .or_insert_with(|| {
                        dunce::canonicalize(parent).is_ok_and(|c| c.starts_with(&root.canon_path))
                    });
                if !ok {
                    continue;
                }
            }

            let mtime_secs = sym_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            if sym_meta.file_type().is_symlink() {
                let target_pb = match fs::read_link(&abs) {
                    Ok(t) => t,
                    Err(ioe) => {
                        if ioe.kind() == ErrorKind::PermissionDenied {
                            stats.permission_files += 1;
                        }
                        continue;
                    }
                };
                if !seen.insert(key.clone()) {
                    continue;
                }
                let target_str = target_pb.to_string_lossy().into_owned();
                let target_len = target_str.len() as u64;
                stats.symlinks += 1;
                files.push(DiscoveredFile {
                    abs_path: abs,
                    rel_path: key,
                    category: FileCategory::Config(ConfigLang::SymlinkRef),
                    size_bytes: target_len,
                    mtime_secs,
                    symlink_target: Some(target_str),
                });
                continue;
            }

            if !sym_meta.is_file() {
                stats.special += 1;
                continue;
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if !entry_dev_matches(sym_meta.dev(), root.dev) {
                    stats.xdev += 1;
                    continue;
                }
            }

            if sym_meta.len() > max_file_bytes {
                stats.too_large += 1;
                continue;
            }

            if root.is_anchor && e.file_name() == "go.mod" {
                go_mods.push(key);
                continue;
            }

            let category = match classify_path(&abs, ClassifyMode::Os) {
                Some(cat) => cat,
                None => match probe_shebang_category(&abs, &sym_meta) {
                    Ok(Some(cat)) => cat,
                    Ok(None) | Err(false) => {
                        stats.unclassified += 1;
                        continue;
                    }
                    Err(true) => {
                        stats.permission_files += 1;
                        continue;
                    }
                },
            };

            if !seen.insert(key.clone()) {
                continue;
            }
            files.push(DiscoveredFile {
                abs_path: abs,
                rel_path: key,
                category,
                size_bytes: sym_meta.len(),
                mtime_secs,
                symlink_target: None,
            });
        }

        stats.sensitive += counters.sensitive.load(Ordering::Relaxed);
        stats.excluded += counters.excluded.load(Ordering::Relaxed);
    }

    let max_files = profile.profile.limits.max_files;
    if files.len() > max_files {
        let mut dir_counts: HashMap<String, usize> = HashMap::new();
        for f in &files {
            let dir = f
                .rel_path
                .rfind('/')
                .map(|i| &f.rel_path[..i])
                .unwrap_or("/");
            *dir_counts.entry(dir.to_string()).or_default() += 1;
        }
        let mut top: Vec<(String, usize)> = dir_counts.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let summary = top
            .into_iter()
            .take(5)
            .map(|(d, c)| format!("/{d} ({c})"))
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "OS profile '{}' discovered {} files, exceeding limits.max_files ({max_files}); heaviest dirs: {summary}",
            profile.name,
            files.len()
        );
    }

    Ok((files, go_mods, stats))
}

fn parse_one(
    df: &DiscoveredFile,
    existing: &HashMap<String, (String, u64, i64)>,
    home: Option<&str>,
    max_file_bytes: u64,
    perm_errors: Option<&AtomicUsize>,
    is_os_profile: bool,
) -> Option<ParsedBundle> {
    if let Some(ref target) = df.symlink_target {
        let hash = blake3::hash(target.as_bytes()).to_hex()[..16].to_string();
        if existing
            .get(&df.rel_path)
            .is_some_and(|(h, _, _)| h == &hash)
        {
            return None;
        }
        let subsystem = subsystem_of(&df.rel_path, false);
        let file_id = format!("file:{}", df.rel_path);
        let fname = df.rel_path.rsplit('/').next().unwrap_or(&df.rel_path);
        let mut fnode = NodeRecord::simple(
            &file_id,
            NodeKind::File,
            fname,
            &df.rel_path,
            "symlink_ref",
            &hash,
            0.5,
            &subsystem,
        );
        fnode.end_line = 1;
        let bounded_target: String = target.chars().take(1024).collect();
        fnode.signature = format!(
            "→ {}",
            sanitize_untrusted_text(&redact_sensitive(&bounded_target))
                .chars()
                .take(118)
                .collect::<String>()
        );
        let p = parse_symlink_ref(&df.rel_path, target, &hash, &subsystem);
        let mut nodes = vec![fnode];
        nodes.extend(p.nodes);
        return Some(ParsedBundle {
            file: FileRecord {
                path: df.rel_path.clone(),
                language: "symlink_ref".into(),
                content_hash: hash,
                size_bytes: df.size_bytes,
                line_count: 1,
                mtime_secs: df.mtime_secs,
            },
            subsystem,
            nodes,
            edges: p.edges,
            raw_imports: Vec::new(),
            raw_calls: Vec::new(),
            raw_qualified_calls: Vec::new(),
            raw_impls: Vec::new(),
            cargo_deps: Vec::new(),
            npm_deps: Vec::new(),
            file_refs: Vec::new(),
            abs_refs: p.abs_refs,
        });
    }

    let is_snapshot = df.category == FileCategory::Config(ConfigLang::OsSnapshot);
    let read_limit = if is_snapshot {
        MAX_SNAPSHOT_BYTES
    } else {
        max_file_bytes
    };
    let bytes = if is_snapshot {
        if !is_os_profile {
            return None;
        }
        match read_private_owned_file_bounded(&df.abs_path, read_limit) {
            Ok(b) => b,
            Err(_) => return None,
        }
    } else {
        match skellycode_core::read_bounded_no_follow(&df.abs_path, read_limit) {
            Ok(b) => b,
            Err(e) => {
                if is_permission_denied_err(&e)
                    && let Some(c) = perm_errors
                {
                    c.fetch_add(1, Ordering::Relaxed);
                }
                return None;
            }
        }
    };
    if bytes.iter().take(4096).any(|&b| b == 0) {
        return None;
    }
    let hash = blake3::hash(&bytes).to_hex()[..16].to_string();
    if existing
        .get(&df.rel_path)
        .is_some_and(|(h, _, _)| h == &hash)
    {
        return None;
    }
    let source = String::from_utf8_lossy(&bytes);
    let line_count = source.bytes().filter(|&b| b == b'\n').count() as u32
        + u32::from(!source.is_empty() && !source.ends_with('\n'));
    if bytes.len() > 8_192 && (bytes.len() / (line_count.max(1) as usize)) > 400 {
        return None;
    }

    let (lang, subsystem, file_id) = (
        df.category.language_name().to_string(),
        subsystem_of(&df.rel_path, false),
        format!("file:{}", df.rel_path),
    );
    let fname = df.rel_path.rsplit('/').next().unwrap_or(&df.rel_path);
    let mut fnode = NodeRecord::simple(
        &file_id,
        NodeKind::File,
        fname,
        &df.rel_path,
        &lang,
        &hash,
        0.7,
        &subsystem,
    );
    fnode.end_line = line_count.max(1);
    fnode.is_test = is_test_entity(&df.rel_path, "file", "");
    let (
        mut nodes,
        mut edges,
        mut raw_imports,
        mut raw_calls,
        mut raw_qualified_calls,
        mut raw_impls,
        mut cargo_deps,
        mut npm_deps,
        mut file_refs,
        mut abs_refs,
    ) = (
        vec![fnode],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );

    match df.category {
        FileCategory::Code(cl) => {
            let p = parse_code_file(cl, &df.rel_path, &source, &hash, &subsystem);
            nodes.extend(p.nodes);
            edges.extend(p.edges);
            raw_imports = p.raw_imports;
            raw_calls = p.raw_calls;
            raw_qualified_calls = p.raw_qualified_calls;
            raw_impls = p.raw_impls;
            if cl == CodeLang::JavaScript
                && df.rel_path.contains("polkit-1/rules.d/")
                && df.rel_path.ends_with(".rules")
            {
                let (pk_nodes, pk_edges) = extract_polkit_js_edges(&df.rel_path, &source);
                nodes.extend(pk_nodes);
                edges.extend(pk_edges);
            }
            if is_os_profile {
                let (os_nodes, os_edges) =
                    crate::os_parse::extract_os_script_channels(&df.rel_path, cl, &source);
                nodes.extend(os_nodes);
                edges.extend(os_edges);
            }
        }
        FileCategory::Config(ConfigLang::OsSnapshot) => {
            if is_os_profile && let Some(kind) = SnapshotKind::from_virtual_path(&df.rel_path) {
                let p = crate::snapshot::parse_snapshot_file(kind, &df.rel_path, &source);
                nodes.extend(p.nodes);
                edges.extend(p.edges);
            }
        }
        FileCategory::Config(cfg) => {
            let p =
                parse_config_file_with_home(cfg, &df.rel_path, &source, &hash, &subsystem, home);
            nodes.extend(p.nodes);
            edges.extend(p.edges);
            cargo_deps = p.cargo_deps;
            npm_deps = p.npm_deps;
            file_refs = p.file_refs;
            abs_refs = p.abs_refs;
        }
    }
    Some(ParsedBundle {
        file: FileRecord {
            path: df.rel_path.clone(),
            language: lang,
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
        raw_qualified_calls,
        raw_impls,
        cargo_deps,
        npm_deps,
        file_refs,
        abs_refs,
    })
}

fn resolve_bundle(
    b: ParsedBundle,
    resolver: &RepoResolutionContext,
    symbol_candidates: &HashMap<String, Vec<SymbolCandidate>>,
    idl_tokens: &HashMap<String, Vec<String>>,
) -> (FileRecord, Vec<NodeRecord>, Vec<EdgeRecord>) {
    let file_id = format!("file:{}", b.file.path);
    let mut edges = b.edges;
    edges.reserve(b.cargo_deps.len() + b.raw_imports.len() + b.raw_calls.len());
    let (mut imp_files, mut imp_subs) = (HashSet::new(), HashSet::new());

    for dep in &b.cargo_deps {
        let meta = format!("cargo {} {}", dep.section, dep.dep_name);
        if let Some(target) = resolver.resolve_cargo_dep(&b.file.path, dep) {
            edges.push(EdgeRecord::new(
                &file_id,
                format!("file:{target}"),
                EdgeKind::Imports,
                Confidence::ResolvedAst,
                meta,
            ));
        } else {
            edges.push(EdgeRecord::new(
                &file_id,
                format!("ext:crate:{}", dep.dep_name),
                EdgeKind::Imports,
                Confidence::ResolvedAst,
                meta,
            ));
        }
    }
    for (section, dep) in &b.npm_deps {
        if let Some(target) = resolver.resolve_npm_dep(dep) {
            edges.push(EdgeRecord::new(
                &file_id,
                format!("file:{target}"),
                EdgeKind::Imports,
                Confidence::ResolvedAst,
                section,
            ));
        } else {
            edges.push(EdgeRecord::new(
                &file_id,
                format!("ext:npm:{dep}"),
                EdgeKind::Imports,
                Confidence::ResolvedAst,
                section,
            ));
        }
    }
    for (target_rel, label) in &b.file_refs {
        if let Some(target) = resolver.resolve_config_file_ref(&b.file.path, target_rel) {
            edges.push(EdgeRecord::new(
                &file_id,
                format!("file:{target}"),
                EdgeKind::Configures,
                Confidence::ResolvedAst,
                label,
            ));
        }
    }
    push_abs_ref_edges(&mut edges, &file_id, &b.abs_refs, resolver);
    let mut resolved_targets: Vec<String> = Vec::new();
    let rust_aliases = if b.file.language == "rust" {
        crate::resolver::collect_rust_use_aliases(&b.raw_imports)
    } else {
        HashMap::new()
    };
    let mut seen_ext: HashSet<String> = HashSet::new();
    for imp in &b.raw_imports {
        let res = resolver.resolve_import(&b.file.path, &b.file.language, imp);
        if res.is_empty() {
            for ext in resolver.external_import_targets(&b.file.language, imp) {
                let canon = if b.file.language == "rust" {
                    let mapped = rust_aliases.get(&ext).cloned().unwrap_or(ext);
                    if matches!(mapped.as_str(), "crate" | "super" | "self" | "*")
                        || resolver.is_internal_rust_crate(&mapped)
                    {
                        continue;
                    }
                    mapped
                } else {
                    ext
                };
                if seen_ext.insert(canon.clone()) {
                    edges.push(EdgeRecord::new(
                        &file_id,
                        format!("ext:import:{canon}"),
                        EdgeKind::Imports,
                        Confidence::ResolvedAst,
                        "",
                    ));
                }
            }
        } else {
            let meta: String = imp.chars().take(80).collect();
            for (t, conf) in res {
                edges.push(EdgeRecord::new(
                    &file_id,
                    format!("file:{t}"),
                    EdgeKind::Imports,
                    conf,
                    &meta,
                ));
                resolved_targets.push(t);
            }
        }
    }
    for q in &b.raw_qualified_calls {
        let (q_res, q_ext) = resolver.resolve_rust_qualified_path(&b.file.path, q);
        for (t, conf) in q_res {
            if !resolved_targets.contains(&t) {
                edges.push(EdgeRecord::new(
                    &file_id,
                    format!("file:{t}"),
                    EdgeKind::Imports,
                    conf,
                    q,
                ));
                resolved_targets.push(t);
            }
        }
        if let Some(ext_crate) = q_ext {
            let canon = rust_aliases.get(&ext_crate).cloned().unwrap_or(ext_crate);
            if !resolver.is_internal_rust_crate(&canon) && seen_ext.insert(canon.clone()) {
                edges.push(EdgeRecord::new(
                    &file_id,
                    format!("ext:import:{canon}"),
                    EdgeKind::Imports,
                    Confidence::ResolvedAst,
                    "",
                ));
            }
        }
    }
    for t in &resolved_targets {
        if let Some(sub) = resolver.file_subsystem.get(t) {
            imp_subs.insert(sub.as_str());
        }
        imp_files.insert(t.as_str());
    }
    let caller_is_test = b.nodes.first().is_some_and(|n| n.is_test);
    for (caller, callee) in &b.raw_calls {
        if let Some(target) = symbol_candidates.get(callee).and_then(|c| {
            resolver.resolve_call(
                caller,
                &b.file.path,
                &b.file.language,
                &b.subsystem,
                caller_is_test,
                &imp_files,
                &imp_subs,
                callee,
                c,
            )
        }) {
            edges.push(EdgeRecord::new(
                caller,
                target,
                EdgeKind::Calls,
                Confidence::HeuristicName,
                callee,
            ));
        }
        if !idl_tokens.is_empty() {
            let tok = normalize_idl_token(callee);
            if let Some(chans) = idl_tokens.get(&tok) {
                for cid in chans {
                    edges.push(EdgeRecord::new(
                        caller,
                        cid,
                        EdgeKind::Calls,
                        Confidence::HeuristicName,
                        "idl contract",
                    ));
                }
            }
        }
    }
    for (ty_name, tr_name) in &b.raw_impls {
        if let Some(src_id) = symbol_candidates.get(ty_name).and_then(|c| {
            resolver.resolve_call(
                "",
                &b.file.path,
                &b.file.language,
                &b.subsystem,
                caller_is_test,
                &imp_files,
                &imp_subs,
                ty_name,
                c,
            )
        }) {
            let dst_id = symbol_candidates
                .get(tr_name)
                .and_then(|c| {
                    resolver.resolve_call(
                        src_id,
                        &b.file.path,
                        &b.file.language,
                        &b.subsystem,
                        caller_is_test,
                        &imp_files,
                        &imp_subs,
                        tr_name,
                        c,
                    )
                })
                .map(str::to_string)
                .unwrap_or_else(|| format!("ext:trait:{tr_name}"));
            edges.push(EdgeRecord::new(
                src_id,
                dst_id,
                EdgeKind::Implements,
                Confidence::ResolvedAst,
                format!("impl {tr_name} for {ty_name}"),
            ));
        }
    }
    if !idl_tokens.is_empty() {
        for n in &b.nodes {
            if n.kind == NodeKind::Callable {
                let short = n.name.rsplit("::").next().unwrap_or(&n.name);
                let tok = normalize_idl_token(short);
                if let Some(chans) = idl_tokens.get(&tok) {
                    for cid in chans {
                        edges.push(EdgeRecord::new(
                            &n.id,
                            cid,
                            EdgeKind::Implements,
                            Confidence::HeuristicName,
                            "idl contract",
                        ));
                    }
                }
            }
        }
    }
    (b.file, b.nodes, edges)
}

fn build_skellyignore(root: &Path) -> Option<ignore::gitignore::Gitignore> {
    let p = root.join(".skellyignore");
    if !p.is_file() {
        return None;
    }
    let mut b = GitignoreBuilder::new(root);
    b.add(&p);
    b.build().ok()
}

fn push_checked_vcs_file(
    root: &Path,
    canon_root: &Path,
    skelly_ign: Option<&ignore::gitignore::Gitignore>,
    rel_raw: &str,
    files: &mut Vec<DiscoveredFile>,
    go_mods: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    let rel_path = normalize_path_separators(rel_raw)
        .trim_start_matches("./")
        .to_string();
    if rel_path.is_empty() || !seen.insert(rel_path.clone()) {
        return;
    }
    if rel_path.split('/').any(|seg| {
        matches!(
            seg,
            ".git"
                | "target"
                | "node_modules"
                | ".venv"
                | "__pycache__"
                | ".skellycode"
                | "vendor"
                | "thirdparty"
                | "third_party"
        )
    }) {
        return;
    }
    if is_sensitive_file(&rel_path) {
        return;
    }
    let abs = root.join(&rel_path);
    if skelly_ign.is_some_and(|ig| ig.matched_path_or_any_parents(&abs, false).is_ignore()) {
        return;
    }
    let Ok(sym_meta) = fs::symlink_metadata(&abs) else {
        return;
    };
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return;
    }
    let Ok(canon_abs) = dunce::canonicalize(&abs) else {
        return;
    };
    if !canon_abs.starts_with(canon_root) {
        return;
    }
    if abs.file_name().is_some_and(|n| n == "go.mod") {
        go_mods.push(rel_path);
        return;
    }
    let category = match classify_path(&abs, ClassifyMode::Code) {
        Some(cat) => cat,
        None => match probe_shebang_category(&abs, &sym_meta) {
            Ok(Some(cat)) => cat,
            _ => return,
        },
    };
    if sym_meta.len() > MAX_FILE_BYTES {
        return;
    }
    let mtime_secs = sym_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    files.push(DiscoveredFile {
        abs_path: abs,
        rel_path,
        category,
        size_bytes: sym_meta.len(),
        mtime_secs,
        symlink_target: None,
    });
}

/// Git-driven file discovery for `core.sparseCheckout = true` repositories.
/// NEVER walks the full directory tree; reads only materialized sparse-cone files and working-tree changes.
fn discover_files_vcs(root: &Path) -> (Vec<DiscoveredFile>, Vec<String>, Vec<String>) {
    let canon_root = dunce::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let skelly_ign = build_skellyignore(root);
    let (mut files, mut go_mods, mut deleted, mut seen) =
        (Vec::new(), Vec::new(), Vec::new(), HashSet::new());

    if root.join(".git").exists() {
        {
            // Tracked materialized files ONLY (`git ls-files -v` prefixes skip-worktree files outside sparse cone with `S ` / `s `).
            if let Ok(out) = skellycode_core::git_command(Some(root))
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.untrackedCache=false",
                    "--no-optional-locks",
                    "ls-files",
                    "-v",
                    "-z",
                ])
                .output()
                && out.status.success()
            {
                for entry in out.stdout.split(|&b| b == 0) {
                    if entry.len() < 3 {
                        continue;
                    }
                    let tag = entry[0];
                    // Skip unmaterialized sparse-checkout entries (`S` / `s`) so we NEVER hydrate outside the cone!
                    if matches!(tag, b'S' | b's') || entry[1] != b' ' {
                        continue;
                    }
                    if let Ok(rel) = std::str::from_utf8(&entry[2..]) {
                        push_checked_vcs_file(
                            root,
                            &canon_root,
                            skelly_ign.as_ref(),
                            rel,
                            &mut files,
                            &mut go_mods,
                            &mut seen,
                        );
                    }
                }
            }
        }
        // Working-tree modified, added, deleted, and untracked files.
        if let Ok(out) = skellycode_core::git_command(Some(root))
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "--no-optional-locks",
                "status",
                "--porcelain=v1",
                "-z",
                "-uall",
            ])
            .output()
            && out.status.success()
        {
            let mut parts = out.stdout.split(|&b| b == 0);
            while let Some(entry) = parts.next() {
                if entry.len() < 4 {
                    continue;
                }
                let (x, y) = (entry[0], entry[1]);
                let Ok(rel) = std::str::from_utf8(&entry[3..]) else {
                    continue;
                };
                if matches!(x, b'R' | b'C') {
                    // Rename/copy in `-z` emits `new_path\0old_path\0`; only `R` deletes `old_path`.
                    if let Some(old_raw) = parts.next()
                        && x == b'R'
                        && let Ok(old_rel) = std::str::from_utf8(old_raw)
                        && !old_rel.is_empty()
                    {
                        deleted.push(normalize_path_separators(old_rel).into_owned());
                    }
                }
                if x == b'D' || y == b'D' {
                    deleted.push(normalize_path_separators(rel).into_owned());
                } else {
                    push_checked_vcs_file(
                        root,
                        &canon_root,
                        skelly_ign.as_ref(),
                        rel,
                        &mut files,
                        &mut go_mods,
                        &mut seen,
                    );
                }
            }
        }
    }

    (files, go_mods, deleted)
}

pub fn index_repository(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
) -> Result<IndexStats> {
    let source = if identity.vfs_mode == VfsMode::Standard {
        DiscoverySource::Tree
    } else {
        DiscoverySource::Vcs
    };
    index_with_source(identity, paths, store, source, None)
}

/// Indexes a validated multi-root Linux OS profile with strict root containment, no recursive watcher,
/// symlink metadata recording (never following targets), and pre-read OS denylist enforcement.
pub fn index_os_profile(
    profile: &ValidatedProfile,
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
) -> Result<IndexStats> {
    let home = current_home_dir().unwrap_or_else(|| PathBuf::from("/nonexistent-home"));
    index_os_profile_with_home(profile, identity, paths, store, &home)
}

/// Helper accepting an explicit `home` directory (used by `index_os_profile` and tests).
fn index_os_profile_with_home(
    profile: &ValidatedProfile,
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
    home: &Path,
) -> Result<IndexStats> {
    let canon_home = dunce::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    index_with_source(
        identity,
        paths,
        store,
        DiscoverySource::Profile(profile),
        Some(&canon_home),
    )
}

fn sync_profile_snapshots_meta(
    store: &mut SkellyStore,
    entries: &[SnapshotMetaEntry],
) -> Result<()> {
    let snap_json = serde_json::to_string(entries)?;
    if store.get_meta("profile_snapshots")?.as_deref() != Some(snap_json.as_str()) {
        store.set_meta("profile_snapshots", &snap_json)?;
    }
    Ok(())
}

fn index_with_source(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    store: &mut SkellyStore,
    source: DiscoverySource<'_>,
    home_override: Option<&Path>,
) -> Result<IndexStats> {
    let started = Instant::now();
    let version_ok = store.get_meta("parser_version")?.as_deref() == Some(PARSER_VERSION);

    let (max_file_bytes, home_str, is_os_profile) = match source {
        DiscoverySource::Profile(p) => (
            p.profile.limits.max_file_bytes,
            home_override.map(|h| h.to_string_lossy().into_owned()),
            true,
        ),
        DiscoverySource::Tree | DiscoverySource::Vcs => (MAX_FILE_BYTES, None, false),
    };
    let perm_read_errors = AtomicUsize::new(0);

    // Discover BEFORE clearing the existing graph on parser_version mismatch so discovery errors never destroy a cached DB.
    let mut snapshot_meta_entries: Vec<SnapshotMetaEntry> = Vec::new();
    let (discovered, go_mods, vcs_deletions, mut skip_stats) = match source {
        DiscoverySource::Profile(p) => {
            let home = home_override.unwrap_or_else(|| Path::new("/nonexistent-home"));
            let (mut f, gm, st) = discover_files_profile(p, home)?;
            let snaps = list_snapshot_files(paths)?;
            for (kind, abs_path, size_bytes, mtime_secs) in snaps {
                let Ok(bytes) = read_private_owned_file_bounded(&abs_path, MAX_SNAPSHOT_BYTES)
                else {
                    continue;
                };
                let Ok(text) = String::from_utf8(bytes) else {
                    continue;
                };
                let items = crate::snapshot::count_snapshot_items(kind, &text);
                snapshot_meta_entries.push(SnapshotMetaEntry {
                    kind: kind.as_str().to_string(),
                    mtime_secs,
                    items,
                });
                f.push(DiscoveredFile {
                    abs_path,
                    rel_path: kind.virtual_path(),
                    category: FileCategory::Config(ConfigLang::OsSnapshot),
                    size_bytes,
                    mtime_secs,
                    symlink_target: None,
                });
            }
            (f, gm, Vec::new(), st)
        }
        DiscoverySource::Vcs => {
            let (f, gm, del) = discover_files_vcs(&identity.worktree_root);
            (f, gm, del, DiscoveryStats::default())
        }
        DiscoverySource::Tree => {
            let (f, gm) = discover_files(&identity.worktree_root);
            (f, gm, Vec::new(), DiscoveryStats::default())
        }
    };
    if !version_ok {
        store.clear_indexed_graph()?;
    }
    let existing = if version_ok {
        store.get_indexed_file_meta()?
    } else {
        HashMap::new()
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let current: HashSet<&str> = discovered.iter().map(|d| d.rel_path.as_str()).collect();
    let mut removed_paths: Vec<String> = existing
        .keys()
        .filter(|p| !current.contains(p.as_str()))
        .cloned()
        .collect();
    for d in vcs_deletions {
        if !removed_paths.contains(&d) {
            removed_paths.push(d);
        }
    }
    removed_paths.sort_unstable();
    removed_paths.dedup();

    // Racy-git safe stat cache: skip reading & hashing unchanged files whose mtime is >= 2s in the past.
    let candidates: Vec<&DiscoveredFile> = discovered.iter().filter(|df| {
        !matches!(
            existing.get(&df.rel_path),
            Some((_, sz, mt)) if *sz == df.size_bytes && *mt == df.mtime_secs && df.mtime_secs <= now_secs - 2
        )
    }).collect();

    // Fast path: 0 candidate changes, 0 removals, parser version already current -> ZERO disk reads, ZERO writes!
    if candidates.is_empty() && removed_paths.is_empty() && version_ok {
        if is_os_profile {
            sync_profile_snapshots_meta(store, &snapshot_meta_entries)?;
        }
        let ann_sig = annotations_fingerprint(paths);
        if store.get_meta("ann_sig")?.as_deref() != Some(ann_sig.as_str()) {
            store.sync_annotations(&load_annotations(paths))?;
            store.set_meta("ann_sig", &ann_sig)?;
        }
        let total_files = existing.len();
        return Ok(IndexStats {
            total_files,
            updated_files: 0,
            removed_files: 0,
            skipped_unchanged: total_files,
            elapsed_ms: started.elapsed().as_millis(),
            skipped: skip_stats,
        });
    }

    let is_cold = existing.is_empty();
    if is_cold && removed_paths.is_empty() {
        // True streaming 2-pass cold bulk load: drops secondary indexes once, parses and writes
        // files/nodes/FTS in 4,000-file chunks (freeing heavy NodeRecords after each chunk),
        // then resolves cross-file imports/calls against compact interned symbol candidates.
        let meta: Vec<(String, String, String)> = discovered
            .iter()
            .map(|d| {
                (
                    d.rel_path.clone(),
                    d.category.language_name().into(),
                    subsystem_of(&d.rel_path, false),
                )
            })
            .collect();
        let resolver = RepoResolutionContext::build(&identity.worktree_root, &meta, &go_mods);

        struct PendingResolve {
            file_idx: u32,
            caller_is_test: bool,
            raw_imports: Vec<String>,
            raw_calls: Vec<(String, String)>,
            raw_qualified_calls: Vec<String>,
            raw_impls: Vec<(String, String)>,
            cargo_deps: Vec<CargoDepRaw>,
            npm_deps: Vec<(String, String)>,
            file_refs: Vec<(String, String)>,
            abs_refs: Vec<AbsRef>,
            callables: Vec<(String, String)>,
        }

        let mut sym_candidates: HashMap<String, Vec<(String, u32, bool)>> =
            HashMap::with_capacity(discovered.len() * 3);
        let mut idl_channels: Vec<(String, String)> = Vec::new();
        let mut pending: Vec<PendingResolve> = Vec::with_capacity(discovered.len());
        let mut next_rid = 1i64;
        let mut seen_chan_ids: HashSet<String> = HashSet::new();
        let mut total_updated = 0usize;
        let empty_existing = HashMap::new();

        store.begin_cold_bulk_load()?;
        for (chunk_idx, chunk_dfs) in discovered.chunks(STREAMING_CHUNK_SIZE).enumerate() {
            let base_idx = chunk_idx * STREAMING_CHUNK_SIZE;
            let parsed_chunk: Vec<(u32, ParsedBundle)> = if chunk_dfs.len() >= 8 {
                parse_pool().install(|| {
                    chunk_dfs
                        .par_iter()
                        .enumerate()
                        .filter_map(|(i, df)| {
                            parse_one(
                                df,
                                &empty_existing,
                                home_str.as_deref(),
                                max_file_bytes,
                                Some(&perm_read_errors),
                                is_os_profile,
                            )
                            .map(|b| ((base_idx + i) as u32, b))
                        })
                        .collect()
                })
            } else {
                chunk_dfs
                    .iter()
                    .enumerate()
                    .filter_map(|(i, df)| {
                        parse_one(
                            df,
                            &empty_existing,
                            home_str.as_deref(),
                            max_file_bytes,
                            Some(&perm_read_errors),
                            is_os_profile,
                        )
                        .map(|b| ((base_idx + i) as u32, b))
                    })
                    .collect()
            };
            if parsed_chunk.is_empty() {
                continue;
            }
            let (mut files_c, mut nodes_c, mut edges_c) = (
                Vec::with_capacity(parsed_chunk.len()),
                Vec::new(),
                Vec::new(),
            );
            for (fidx, b) in parsed_chunk {
                total_updated += 1;
                let caller_is_test = b.nodes.first().is_some_and(|n| n.is_test);
                let mut callables = Vec::new();
                for n in &b.nodes {
                    if matches!(n.kind, NodeKind::Callable | NodeKind::Type) {
                        let short = n.name.rsplit("::").next().unwrap_or(&n.name).to_string();
                        if n.kind == NodeKind::Callable {
                            callables.push((n.id.clone(), short.clone()));
                        }
                        if n.name.contains("::") && n.name != short {
                            sym_candidates.entry(n.name.clone()).or_default().push((
                                n.id.clone(),
                                fidx,
                                n.is_test,
                            ));
                        }
                        sym_candidates.entry(short).or_default().push((
                            n.id.clone(),
                            fidx,
                            n.is_test,
                        ));
                    } else if n.id.starts_with("chan:idl:") {
                        idl_channels.push((n.id.clone(), n.name.clone()));
                    }
                }
                if !b.cargo_deps.is_empty()
                    || !b.npm_deps.is_empty()
                    || !b.file_refs.is_empty()
                    || !b.abs_refs.is_empty()
                    || !b.raw_imports.is_empty()
                    || !b.raw_calls.is_empty()
                    || !b.raw_qualified_calls.is_empty()
                    || !b.raw_impls.is_empty()
                    || !callables.is_empty()
                {
                    pending.push(PendingResolve {
                        file_idx: fidx,
                        caller_is_test,
                        raw_imports: b.raw_imports,
                        raw_calls: b.raw_calls,
                        raw_qualified_calls: b.raw_qualified_calls,
                        raw_impls: b.raw_impls,
                        cargo_deps: b.cargo_deps,
                        npm_deps: b.npm_deps,
                        file_refs: b.file_refs,
                        abs_refs: b.abs_refs,
                        callables,
                    });
                }
                files_c.push(b.file);
                nodes_c.extend(b.nodes);
                edges_c.extend(b.edges);
            }
            store.insert_cold_nodes_chunk(
                &files_c,
                &nodes_c,
                &edges_c,
                &mut next_rid,
                &mut seen_chan_ids,
            )?;
        }

        let idl_tokens = build_idl_token_map(&idl_channels);

        let resolve_pending = |p: &PendingResolve| -> Vec<EdgeRecord> {
            let (rel_path, lang, sub) = &meta[p.file_idx as usize];
            let file_id = format!("file:{rel_path}");
            let mut edges =
                Vec::with_capacity(p.cargo_deps.len() + p.raw_imports.len() + p.raw_calls.len());
            let (mut imp_files, mut imp_subs) = (HashSet::new(), HashSet::new());
            for dep in &p.cargo_deps {
                let m = format!("cargo {} {}", dep.section, dep.dep_name);
                if let Some(target) = resolver.resolve_cargo_dep(rel_path, dep) {
                    edges.push(EdgeRecord::new(
                        &file_id,
                        format!("file:{target}"),
                        EdgeKind::Imports,
                        Confidence::ResolvedAst,
                        m,
                    ));
                } else {
                    edges.push(EdgeRecord::new(
                        &file_id,
                        format!("ext:crate:{}", dep.dep_name),
                        EdgeKind::Imports,
                        Confidence::ResolvedAst,
                        m,
                    ));
                }
            }
            for (section, dep) in &p.npm_deps {
                if let Some(target) = resolver.resolve_npm_dep(dep) {
                    edges.push(EdgeRecord::new(
                        &file_id,
                        format!("file:{target}"),
                        EdgeKind::Imports,
                        Confidence::ResolvedAst,
                        section,
                    ));
                } else {
                    edges.push(EdgeRecord::new(
                        &file_id,
                        format!("ext:npm:{dep}"),
                        EdgeKind::Imports,
                        Confidence::ResolvedAst,
                        section,
                    ));
                }
            }
            for (target_rel, label) in &p.file_refs {
                if let Some(target) = resolver.resolve_config_file_ref(rel_path, target_rel) {
                    edges.push(EdgeRecord::new(
                        &file_id,
                        format!("file:{target}"),
                        EdgeKind::Configures,
                        Confidence::ResolvedAst,
                        label,
                    ));
                }
            }
            push_abs_ref_edges(&mut edges, &file_id, &p.abs_refs, &resolver);
            let mut resolved_targets: Vec<String> = Vec::new();
            let rust_aliases = if lang == "rust" {
                crate::resolver::collect_rust_use_aliases(&p.raw_imports)
            } else {
                HashMap::new()
            };
            let mut seen_ext: HashSet<String> = HashSet::new();
            for imp in &p.raw_imports {
                let res = resolver.resolve_import(rel_path, lang, imp);
                if res.is_empty() {
                    for ext in resolver.external_import_targets(lang, imp) {
                        let canon = if lang == "rust" {
                            let mapped = rust_aliases.get(&ext).cloned().unwrap_or(ext);
                            if matches!(mapped.as_str(), "crate" | "super" | "self" | "*")
                                || resolver.is_internal_rust_crate(&mapped)
                            {
                                continue;
                            }
                            mapped
                        } else {
                            ext
                        };
                        if seen_ext.insert(canon.clone()) {
                            edges.push(EdgeRecord::new(
                                &file_id,
                                format!("ext:import:{canon}"),
                                EdgeKind::Imports,
                                Confidence::ResolvedAst,
                                "",
                            ));
                        }
                    }
                } else {
                    let m: String = imp.chars().take(80).collect();
                    for (t, conf) in res {
                        edges.push(EdgeRecord::new(
                            &file_id,
                            format!("file:{t}"),
                            EdgeKind::Imports,
                            conf,
                            &m,
                        ));
                        resolved_targets.push(t);
                    }
                }
            }
            for q in &p.raw_qualified_calls {
                let (q_res, q_ext) = resolver.resolve_rust_qualified_path(rel_path, q);
                for (t, conf) in q_res {
                    if !resolved_targets.contains(&t) {
                        edges.push(EdgeRecord::new(
                            &file_id,
                            format!("file:{t}"),
                            EdgeKind::Imports,
                            conf,
                            q,
                        ));
                        resolved_targets.push(t);
                    }
                }
                if let Some(ext_crate) = q_ext {
                    let canon = rust_aliases.get(&ext_crate).cloned().unwrap_or(ext_crate);
                    if !resolver.is_internal_rust_crate(&canon) && seen_ext.insert(canon.clone()) {
                        edges.push(EdgeRecord::new(
                            &file_id,
                            format!("ext:import:{canon}"),
                            EdgeKind::Imports,
                            Confidence::ResolvedAst,
                            "",
                        ));
                    }
                }
            }
            for t in &resolved_targets {
                if let Some(s) = resolver.file_subsystem.get(t) {
                    imp_subs.insert(s.as_str());
                }
                imp_files.insert(t.as_str());
            }
            for (caller, callee) in &p.raw_calls {
                if let Some(target) = sym_candidates.get(callee).and_then(|c| {
                    resolver.resolve_call_compact(
                        caller,
                        p.file_idx,
                        lang,
                        sub,
                        p.caller_is_test,
                        &imp_files,
                        &imp_subs,
                        callee,
                        c,
                        &meta,
                    )
                }) {
                    edges.push(EdgeRecord::new(
                        caller,
                        target,
                        EdgeKind::Calls,
                        Confidence::HeuristicName,
                        callee,
                    ));
                }
                if !idl_tokens.is_empty() {
                    let tok = normalize_idl_token(callee);
                    if let Some(chans) = idl_tokens.get(&tok) {
                        for cid in chans {
                            edges.push(EdgeRecord::new(
                                caller,
                                cid,
                                EdgeKind::Calls,
                                Confidence::HeuristicName,
                                "idl contract",
                            ));
                        }
                    }
                }
            }
            for (ty_name, tr_name) in &p.raw_impls {
                if let Some(src_id) = sym_candidates.get(ty_name).and_then(|c| {
                    resolver.resolve_call_compact(
                        "",
                        p.file_idx,
                        lang,
                        sub,
                        p.caller_is_test,
                        &imp_files,
                        &imp_subs,
                        ty_name,
                        c,
                        &meta,
                    )
                }) {
                    let dst_id = sym_candidates
                        .get(tr_name)
                        .and_then(|c| {
                            resolver.resolve_call_compact(
                                src_id,
                                p.file_idx,
                                lang,
                                sub,
                                p.caller_is_test,
                                &imp_files,
                                &imp_subs,
                                tr_name,
                                c,
                                &meta,
                            )
                        })
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("ext:trait:{tr_name}"));
                    edges.push(EdgeRecord::new(
                        src_id,
                        dst_id,
                        EdgeKind::Implements,
                        Confidence::ResolvedAst,
                        format!("impl {tr_name} for {ty_name}"),
                    ));
                }
            }
            if !idl_tokens.is_empty() {
                for (cid_node, short_name) in &p.callables {
                    let tok = normalize_idl_token(short_name);
                    if let Some(chans) = idl_tokens.get(&tok) {
                        for cid in chans {
                            edges.push(EdgeRecord::new(
                                cid_node,
                                cid,
                                EdgeKind::Implements,
                                Confidence::HeuristicName,
                                "idl contract",
                            ));
                        }
                    }
                }
            }
            edges
        };

        for p_chunk in pending.chunks(STREAMING_CHUNK_SIZE) {
            let chunk_edges: Vec<EdgeRecord> = if p_chunk.len() >= 16 {
                parse_pool()
                    .install(|| p_chunk.par_iter().flat_map_iter(&resolve_pending).collect())
            } else {
                p_chunk.iter().flat_map(&resolve_pending).collect()
            };
            store.insert_cold_edges_chunk(&chunk_edges)?;
        }
        drop(pending);
        drop(sym_candidates);
        store.finish_cold_bulk_load(identity, PARSER_VERSION)?;
        if is_os_profile {
            sync_profile_snapshots_meta(store, &snapshot_meta_entries)?;
        }
        cache_root_commit(identity);

        let ann_sig = annotations_fingerprint(paths);
        let anns = load_annotations(paths);
        if !anns.is_empty() || store.get_meta("ann_sig")?.as_deref() != Some(ann_sig.as_str()) {
            store.sync_annotations(&anns)?;
            store.set_meta("ann_sig", &ann_sig)?;
        }
        skip_stats.permission_files += perm_read_errors.load(Ordering::Relaxed);
        let total_files = store.file_count()?;
        return Ok(IndexStats {
            total_files,
            updated_files: total_updated,
            removed_files: 0,
            skipped_unchanged: 0,
            elapsed_ms: started.elapsed().as_millis(),
            skipped: skip_stats,
        });
    }

    // Parse only candidate files (in parallel when >= 8 files, inline otherwise to avoid pool wake overhead).
    let changed_all: Vec<ParsedBundle> = if candidates.len() >= 8 {
        parse_pool().install(|| {
            candidates
                .par_iter()
                .filter_map(|df| {
                    parse_one(
                        df,
                        &existing,
                        home_str.as_deref(),
                        max_file_bytes,
                        Some(&perm_read_errors),
                        is_os_profile,
                    )
                })
                .collect()
        })
    } else {
        candidates
            .iter()
            .filter_map(|df| {
                parse_one(
                    df,
                    &existing,
                    home_str.as_deref(),
                    max_file_bytes,
                    Some(&perm_read_errors),
                    is_os_profile,
                )
            })
            .collect()
    };

    if changed_all.is_empty() && removed_paths.is_empty() && version_ok {
        if is_os_profile {
            sync_profile_snapshots_meta(store, &snapshot_meta_entries)?;
        }
        let ann_sig = annotations_fingerprint(paths);
        if store.get_meta("ann_sig")?.as_deref() != Some(ann_sig.as_str()) {
            store.sync_annotations(&load_annotations(paths))?;
            store.set_meta("ann_sig", &ann_sig)?;
        }
        skip_stats.permission_files += perm_read_errors.load(Ordering::Relaxed);
        let total_files = existing.len();
        return Ok(IndexStats {
            total_files,
            updated_files: 0,
            removed_files: 0,
            skipped_unchanged: total_files,
            elapsed_ms: started.elapsed().as_millis(),
            skipped: skip_stats,
        });
    }

    let total_updated = changed_all.len();
    let mut changed_all = changed_all;

    // Heal cross-file edges on incremental updates (removed targets, newly added modules, modified exports).
    if !is_cold {
        let already: HashSet<String> = changed_all
            .iter()
            .map(|b| b.file.path.clone())
            .chain(removed_paths.iter().cloned())
            .collect();
        let mut heal_paths: HashSet<String> = HashSet::new();

        if !removed_paths.is_empty() {
            for p in store
                .files_referencing_paths(&removed_paths)?
                .into_iter()
                .take(64)
            {
                if !already.contains(&p) {
                    heal_paths.insert(p);
                }
            }
        }
        let added_paths: Vec<String> = changed_all
            .iter()
            .filter(|b| !existing.contains_key(&b.file.path))
            .map(|b| b.file.path.clone())
            .collect();
        if !added_paths.is_empty() {
            let mut hints: Vec<String> = Vec::new();
            for ap in &added_paths {
                if let Some(stem) = Path::new(ap)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| s.len() >= 2)
                {
                    hints.push(stem.to_ascii_lowercase());
                }
                let parent = ap.rfind('/').map(|i| &ap[..i]).unwrap_or("");
                if let Some(pdir) = parent.rsplit('/').next().filter(|s| s.len() >= 2) {
                    hints.push(pdir.to_ascii_lowercase());
                }
                for entry in [
                    "lib.rs",
                    "main.rs",
                    "mod.rs",
                    "index.ts",
                    "index.js",
                    "__init__.py",
                ] {
                    let sib = if parent.is_empty() {
                        entry.to_string()
                    } else {
                        format!("{parent}/{entry}")
                    };
                    if existing.contains_key(&sib) && !already.contains(&sib) {
                        heal_paths.insert(sib);
                    }
                }
            }
            let added_set: HashSet<String> = added_paths.iter().cloned().collect();
            for (fpath, ext_dst) in store.files_with_external_abs_refs()? {
                if already.contains(&fpath) || heal_paths.contains(&fpath) {
                    continue;
                }
                let raw_abs = ext_dst
                    .strip_prefix("ext:bin:")
                    .or_else(|| ext_dst.strip_prefix("ext:path:"))
                    .unwrap_or("");
                let key = raw_abs.trim_start_matches('/');
                if added_set.contains(key) {
                    heal_paths.insert(fpath);
                }
            }
            if !hints.is_empty() {
                let mut added_ext = 0usize;
                for (fpath, ext_dst) in store.files_with_external_imports()? {
                    if already.contains(&fpath) || heal_paths.contains(&fpath) {
                        continue;
                    }
                    let low = ext_dst.to_ascii_lowercase();
                    if hints.iter().any(|h| low.contains(h.as_str())) {
                        heal_paths.insert(fpath);
                        added_ext += 1;
                        if added_ext >= 64 {
                            break;
                        }
                    }
                }
            }
        }
        let modified_paths: Vec<String> = changed_all
            .iter()
            .filter(|b| existing.contains_key(&b.file.path))
            .map(|b| b.file.path.clone())
            .collect();
        if !modified_paths.is_empty() {
            let importers = store.direct_importers_of(&modified_paths)?;
            if importers.len() <= 32 {
                for p in importers {
                    if !already.contains(&p) {
                        heal_paths.insert(p);
                    }
                }
            }
        }
        if !heal_paths.is_empty() {
            let empty_existing = HashMap::new();
            for df in discovered
                .iter()
                .filter(|d| heal_paths.contains(&d.rel_path))
            {
                if let Some(b) = parse_one(
                    df,
                    &empty_existing,
                    home_str.as_deref(),
                    max_file_bytes,
                    Some(&perm_read_errors),
                    is_os_profile,
                ) {
                    changed_all.push(b);
                }
            }
        }
    }
    let finalized = false;

    if !changed_all.is_empty() {
        let meta: Vec<(String, String, String)> = discovered
            .iter()
            .map(|d| {
                (
                    d.rel_path.clone(),
                    d.category.language_name().into(),
                    subsystem_of(&d.rel_path, false),
                )
            })
            .collect();
        let resolver = RepoResolutionContext::build(&identity.worktree_root, &meta, &go_mods);
        let mut symbol_candidates: HashMap<String, Vec<SymbolCandidate>> = if is_cold {
            HashMap::with_capacity(changed_all.len() * 4)
        } else if changed_all.len() <= 32 {
            // Fast indexed lookup ONLY for callee short names referenced by the small incremental edit.
            let callees: Vec<&str> = changed_all
                .iter()
                .flat_map(|b| b.raw_calls.iter().map(|(_, c)| c.as_str()))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            store.load_symbol_candidates_for(&callees)?
        } else {
            store.load_symbol_candidates()?
        };

        if !is_cold {
            let dirty: HashSet<&str> = changed_all
                .iter()
                .map(|b| b.file.path.as_str())
                .chain(removed_paths.iter().map(String::as_str))
                .collect();
            for cands in symbol_candidates.values_mut() {
                cands.retain(|c| !dirty.contains(c.file_path.as_str()));
            }
        }
        for b in &changed_all {
            for n in &b.nodes {
                if matches!(n.kind, NodeKind::Callable | NodeKind::Type) {
                    let short = n.name.rsplit("::").next().unwrap_or(&n.name).to_string();
                    let cand = SymbolCandidate {
                        id: n.id.clone(),
                        file_path: b.file.path.clone(),
                        language: b.file.language.clone(),
                        subsystem: b.subsystem.clone(),
                        is_test: n.is_test,
                    };
                    if n.name.contains("::") && n.name != short {
                        symbol_candidates
                            .entry(n.name.clone())
                            .or_default()
                            .push(cand.clone());
                    }
                    symbol_candidates.entry(short).or_default().push(cand);
                }
            }
        }
        let mut idl_channels = if is_cold {
            Vec::new()
        } else {
            store.list_idl_channels()?
        };
        for b in &changed_all {
            for n in &b.nodes {
                if n.id.starts_with("chan:idl:") {
                    idl_channels.push((n.id.clone(), n.name.clone()));
                }
            }
        }
        let idl_tokens = build_idl_token_map(&idl_channels);

        let mut iter = changed_all.into_iter();
        let mut removed_pending = removed_paths.clone();
        loop {
            let chunk: Vec<ParsedBundle> = iter.by_ref().take(STREAMING_CHUNK_SIZE).collect();
            if chunk.is_empty() {
                break;
            }

            let existing_dirty: Vec<String> = removed_pending
                .drain(..)
                .chain(
                    chunk
                        .iter()
                        .filter(|b| existing.contains_key(&b.file.path))
                        .map(|b| b.file.path.clone()),
                )
                .collect();
            let dirty_refs: Vec<&str> = existing_dirty.iter().map(String::as_str).collect();

            let resolved: Vec<(FileRecord, Vec<NodeRecord>, Vec<EdgeRecord>)> = if chunk.len() >= 16
            {
                parse_pool().install(|| {
                    chunk
                        .into_par_iter()
                        .map(|b| resolve_bundle(b, &resolver, &symbol_candidates, &idl_tokens))
                        .collect()
                })
            } else {
                chunk
                    .into_iter()
                    .map(|b| resolve_bundle(b, &resolver, &symbol_candidates, &idl_tokens))
                    .collect()
            };

            let (mut all_files, mut all_nodes, mut all_edges) =
                (Vec::with_capacity(resolved.len()), Vec::new(), Vec::new());
            for (f, ns, es) in resolved {
                all_files.push(f);
                all_nodes.extend(ns);
                all_edges.extend(es);
            }
            store.apply_indexed_batch(&dirty_refs, &all_files, &all_nodes, &all_edges)?;
        }
    } else if !removed_paths.is_empty() {
        let dirty_refs: Vec<&str> = removed_paths.iter().map(String::as_str).collect();
        store.apply_indexed_batch(&dirty_refs, &[], &[], &[])?;
    }

    if !finalized {
        store.finalize_index(identity, PARSER_VERSION)?;
    }
    if is_os_profile {
        sync_profile_snapshots_meta(store, &snapshot_meta_entries)?;
    }
    cache_root_commit(identity);

    let ann_sig = annotations_fingerprint(paths);
    let anns = load_annotations(paths);
    if !anns.is_empty() || store.get_meta("ann_sig")?.as_deref() != Some(ann_sig.as_str()) {
        store.sync_annotations(&anns)?;
        store.set_meta("ann_sig", &ann_sig)?;
    }

    skip_stats.permission_files += perm_read_errors.load(Ordering::Relaxed);
    let total_files = store.file_count()?;
    Ok(IndexStats {
        total_files,
        updated_files: total_updated,
        removed_files: removed_paths.len(),
        skipped_unchanged: total_files.saturating_sub(total_updated),
        elapsed_ms: started.elapsed().as_millis(),
        skipped: skip_stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use skellycode_core::{resolve_project_identity, resolve_project_paths};

    fn open_test_repo(
        tmp: &Path,
        name: &str,
        files: &[(&str, &str)],
    ) -> (ProjectIdentity, ProjectPaths, SkellyStore) {
        let root = tmp.join(name);
        for (rel, body) in files {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        let id = resolve_project_identity(&root).unwrap();
        let mut paths = resolve_project_paths(&id).unwrap();
        paths.db_path = tmp.join(format!("{name}.db"));
        paths.data_dir = tmp.join(format!("{name}_solo"));
        let store = SkellyStore::open(&paths.db_path).unwrap();
        (id, paths, store)
    }

    #[test]
    fn indexes_polyglot_repo_incrementally() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "demo",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
                ),
                (
                    "src/foliage.rs",
                    "/// Controls grass bending\npub struct FoliageSystem;\nimpl FoliageSystem { pub fn bend_grass(&self) { update_wind(); } }\nfn update_wind() {}\n",
                ),
                (
                    "src/helper.py",
                    "class VehicleTracker:\n    def compute_speed(self): return 42\n",
                ),
                (
                    "src/engine.cpp",
                    "#include \"foliage.h\"\nclass VehiclePhysics { public: void UpdateVelocity() { Emit(\"VehicleNearFoliage\"); } };\n",
                ),
                (
                    "src/grass_bend.hlsl",
                    "uniform float4 FoliageBendVector;\nvoid BendGrassMain() {}\n",
                ),
            ],
        );
        let s1 = index_repository(&id, &paths, &mut store).unwrap();
        assert_eq!((s1.total_files, s1.updated_files), (5, 5));
        let s2 = index_repository(&id, &paths, &mut store).unwrap();
        assert_eq!((s2.updated_files, s2.skipped_unchanged), (0, 5));
        for q in ["VehiclePhysics", "VehicleNearFoliage", "FoliageBendVector"] {
            assert!(!store.search(q, None, None, 5).unwrap().is_empty());
        }
        fs::write(
            id.worktree_root.join("src/vendor.bundle.js"),
            "function noise(){}",
        )
        .unwrap();
        fs::write(
            id.worktree_root.join("src/packed.js"),
            format!("function minNoise(){{}} {}", "a=1;".repeat(3000)),
        )
        .unwrap();
        assert_eq!(
            index_repository(&id, &paths, &mut store)
                .unwrap()
                .total_files,
            5
        );
        assert!(store.search("minNoise", None, None, 5).unwrap().is_empty());
    }

    #[test]
    fn resolves_rust_workspace_multiline_js_and_blocks_bogus_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "ws_demo",
            &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/core-lib\", \"crates/cli-app\"]\n[workspace.dependencies]\ncore-lib = { path = \"crates/core-lib\" }\n",
                ),
                (
                    "crates/core-lib/Cargo.toml",
                    "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n",
                ),
                (
                    "crates/core-lib/src/lib.rs",
                    "pub mod store;\npub use store::Store;\npub fn boot() { run(); }\n",
                ),
                (
                    "crates/core-lib/src/store.rs",
                    "pub struct Store;\nimpl Store { pub fn open() -> Self { Self } pub fn render(&self) {} }\n",
                ),
                (
                    "crates/cli-app/Cargo.toml",
                    "[package]\nname = \"cli-app\"\nversion = \"0.1.0\"\n[dependencies]\ncore-lib = { workspace = true }\n",
                ),
                (
                    "crates/cli-app/src/main.rs",
                    "use core_lib::Store;\npub fn run() { let s = Store::open(); s.render(); }\n",
                ),
                (
                    "web/src/util.js",
                    "export function formatLabel(x) { return String(x); }\n",
                ),
                (
                    "web/src/app.js",
                    "import {\n  formatLabel\n} from './util';\nfunction init() { open(); render(); formatLabel('hi'); }\n",
                ),
            ],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, edges) = store.export_graph_snapshot().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:crates/cli-app/Cargo.toml"
                    && e.dst_id == "file:crates/core-lib/src/lib.rs"
                    && e.kind == "imports")
        );
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:crates/cli-app/src/main.rs"
                    && e.dst_id.starts_with("file:crates/core-lib/src/")
                    && e.kind == "imports")
        );
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:crates/core-lib/src/lib.rs"
                    && e.dst_id == "file:crates/core-lib/src/store.rs"
                    && e.kind == "imports")
        );
        assert!(edges.iter().any(|e| e.src_id == "file:web/src/app.js"
            && e.dst_id == "file:web/src/util.js"
            && e.kind == "imports"));
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id.contains("core-lib") && e.dst_id.contains("cli-app"))
        );
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id.contains("web/") && e.dst_id.contains("crates/"))
        );
    }

    #[test]
    fn extracts_tsx_arrow_components_and_calls_and_deprioritizes_rust_tests() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "tsx_demo",
            &[
                (
                    "src/util.ts",
                    "export const formatNote = (n: number): string => String(n);\n",
                ),
                (
                    "src/App.tsx",
                    "import { formatNote } from './util';\nexport const App: React.FC = () => { return formatNote(60); };\n",
                ),
                (
                    "src/lib.rs",
                    "pub fn prod_fn() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn prod_fn_unit_test() {}\n}\n",
                ),
            ],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        let (nodes, edges) = store.export_graph_snapshot().unwrap();
        assert!(
            nodes
                .iter()
                .any(|n| n.id == "sym:src/App.tsx#App" && n.kind == "callable")
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.id == "sym:src/util.ts#formatNote" && n.kind == "callable")
        );
        assert!(edges.iter().any(|e| e.src_id == "sym:src/App.tsx#App"
            && e.dst_id == "sym:src/util.ts#formatNote"
            && e.kind == "calls"));
        let prod = nodes
            .iter()
            .find(|n| n.id == "sym:src/lib.rs#prod_fn")
            .unwrap();
        let test = nodes
            .iter()
            .find(|n| n.id == "sym:src/lib.rs#prod_fn_unit_test")
            .unwrap();
        assert!(prod.rank_score > test.rank_score);
    }

    #[test]
    fn avoids_go_import_block_duplication_ts_export_false_imports_and_ranks_prod_above_tests() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "poly_fixes",
            &[
                ("go.mod", "module example.com/demo\n"),
                (
                    "main.go",
                    "package main\nimport (\n\t\"fmt\"\n\t\"example.com/demo/sub\"\n)\nfunc EngineRoute() { fmt.Println(sub.Helper()) }\n",
                ),
                (
                    "sub/sub.go",
                    "package sub\nfunc Helper() int { return 1 }\n",
                ),
                (
                    "main_test.go",
                    "package main\nfunc TestEngineRouteMiddleware() {}\n",
                ),
                (
                    "web/mount.ts",
                    "export const createMount = (x: string) => { /* strips prefix from url */ return x; };\n",
                ),
            ],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, edges) = store.export_graph_snapshot().unwrap();
        // Go: must NOT emit a duplicate `import ( ...` block edge
        assert!(
            !edges
                .iter()
                .any(|e| e.dst_id.starts_with("ext:import:import ("))
        );
        assert!(edges.iter().any(|e| e.src_id == "file:main.go"
            && e.dst_id == "file:sub/sub.go"
            && e.kind == "imports"));
        // TS: must NOT treat `export const ... /* from */` as an import
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id == "file:web/mount.ts" && e.kind == "imports")
        );
        // Search: production `EngineRoute` must outrank `TestEngineRouteMiddleware`
        let hits = store.search("EngineRoute", None, None, 5).unwrap();
        assert_eq!(hits[0].name, "EngineRoute");
    }

    #[test]
    fn resolves_rust_sibling_reexports_and_skips_internal_super_ext_imports() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "rust_reexport",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
                ),
                (
                    "src/lib.rs",
                    "pub mod store;\npub use store::Store;\nuse anyhow::Result;\n",
                ),
                (
                    "src/store.rs",
                    "pub struct Store;\npub fn open_store() -> Store { Store }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn checks_store() { let _ = open_store(); }\n}\n",
                ),
            ],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        let (nodes, edges) = store.export_graph_snapshot().unwrap();
        assert!(edges.iter().any(|e| e.src_id == "file:src/lib.rs"
            && e.dst_id == "file:src/store.rs"
            && e.kind == "imports"));
        assert!(
            !edges
                .iter()
                .any(|e| e.dst_id.contains("use super") || e.dst_id.contains("pub use store")),
            "bogus ext imports: {edges:?}"
        );
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:src/lib.rs" && e.dst_id == "ext:import:anyhow")
        );
        let test_fn = nodes
            .iter()
            .find(|n| n.id == "sym:src/store.rs#checks_store")
            .unwrap();
        let prod_fn = nodes
            .iter()
            .find(|n| n.id == "sym:src/store.rs#open_store")
            .unwrap();
        assert!(test_fn.is_test && !prod_fn.is_test);
    }

    #[test]
    fn incremental_updates_heal_added_deleted_and_renamed_cross_file_edges() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "inc_heal",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"heal\"\nversion = \"0.1.0\"\n",
                ),
                (
                    "src/lib.rs",
                    "pub mod helper;\npub fn entry() { helper::run_v1(); helper::run_v2(); }\n",
                ),
            ],
        );
        // Initial index BEFORE src/helper.rs exists
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, e0) = store.export_graph_snapshot().unwrap();
        assert!(!e0.iter().any(|e| e.dst_id == "file:src/helper.rs"));

        // Add src/helper.rs -> src/lib.rs must heal import + call to run_v1
        fs::write(
            id.worktree_root.join("src/helper.rs"),
            "pub fn run_v1() {}\n",
        )
        .unwrap();
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, e1) = store.export_graph_snapshot().unwrap();
        assert!(
            e1.iter().any(|e| e.src_id == "file:src/lib.rs"
                && e.dst_id == "file:src/helper.rs"
                && e.kind == "imports"),
            "edges: {e1:?}"
        );
        assert!(
            e1.iter().any(|e| e.src_id == "sym:src/lib.rs#entry"
                && e.dst_id == "sym:src/helper.rs#run_v1"
                && e.kind == "calls"),
            "edges: {e1:?}"
        );

        // Rename run_v1 -> run_v2 in src/helper.rs -> stale edge removed, new call edge healed
        fs::write(
            id.worktree_root.join("src/helper.rs"),
            "pub fn run_v2() {}\n",
        )
        .unwrap();
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, e2) = store.export_graph_snapshot().unwrap();
        assert!(
            !e2.iter().any(|e| e.dst_id == "sym:src/helper.rs#run_v1"),
            "stale call remained: {e2:?}"
        );
        assert!(
            e2.iter().any(|e| e.src_id == "sym:src/lib.rs#entry"
                && e.dst_id == "sym:src/helper.rs#run_v2"
                && e.kind == "calls"),
            "edges: {e2:?}"
        );

        // Delete src/helper.rs -> zero dangling edges pointing to src/helper.rs
        fs::remove_file(id.worktree_root.join("src/helper.rs")).unwrap();
        index_repository(&id, &paths, &mut store).unwrap();
        let (_, e3) = store.export_graph_snapshot().unwrap();
        assert!(
            !e3.iter().any(|e| e.dst_id.contains("src/helper.rs")),
            "dangling edges remained: {e3:?}"
        );
    }

    #[test]
    fn resolves_ts_esm_js_imports_jsonc_tsconfig_multi_gomod_skips_vendor_and_blocks_test_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "massive_poly",
            &[
                // TS ESM .js -> .ts + JSONC tsconfig with comments & trailing commas
                (
                    "tsconfig.json",
                    "{\n  // JSONC comment\n  \"compilerOptions\": {\n    \"baseUrl\": \".\",\n    \"paths\": { \"@base/*\": [\"src/base/*\"], },\n  },\n}\n",
                ),
                ("src/base/uri.ts", "export class URI {}\n"),
                (
                    "src/editor/app.ts",
                    "import { URI } from '../base/uri.js';\nimport { URI as U2 } from '@base/uri.js';\nimport assert from 'assert';\nexport function runApp() { return Promise.resolve().then(() => new URI()); }\n",
                ),
                ("src/editor/lazy.ts", "export class Lazy { then() {} }\n"),
                // Multi-go.mod (kubernetes staging style) + vendor noise
                ("go.mod", "module k8s.io/kubernetes\n"),
                (
                    "staging/src/k8s.io/apimachinery/go.mod",
                    "module k8s.io/apimachinery\n",
                ),
                (
                    "staging/src/k8s.io/apimachinery/pkg/meta/meta.go",
                    "package meta\ntype ObjectMeta struct{}\n",
                ),
                (
                    "pkg/scheduler/sched.go",
                    "package scheduler\nimport (\n\t\"fmt\"\n\tmetav1 \"k8s.io/apimachinery/pkg/meta\"\n)\nfunc Schedule() { var xs []int; xs = append(xs, 1); fmt.Println(xs, metav1.ObjectMeta{}) }\n",
                ),
                (
                    "pkg/scheduler/sched_test.go",
                    "package scheduler\nfunc Fatalf() {}\nfunc append() {}\n",
                ),
                (
                    "vendor/github.com/ext/lib.go",
                    "package ext\nfunc VendorNoise() {}\n",
                ),
                ("thirdparty/sdl/memcpy.c", "void memcpy() {}\n"),
            ],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        let (nodes, edges) = store.export_graph_snapshot().unwrap();
        // vendor/ and thirdparty/ must be excluded
        assert!(
            !nodes
                .iter()
                .any(|n| n.path.starts_with("vendor/") || n.path.starts_with("thirdparty/")),
            "vendor/thirdparty leaked!"
        );
        // TS ESM .js -> .ts resolved
        assert!(
            edges.iter().any(|e| e.src_id == "file:src/editor/app.ts"
                && e.dst_id == "file:src/base/uri.ts"
                && e.kind == "imports"),
            "TS .js->.ts not resolved: {edges:?}"
        );
        // External TS import normalized cleanly
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:src/editor/app.ts" && e.dst_id == "ext:import:assert"),
            "TS ext import not normalized: {edges:?}"
        );
        // Multi-go.mod resolved
        assert!(
            edges
                .iter()
                .any(|e| e.src_id == "file:pkg/scheduler/sched.go"
                    && e.dst_id == "file:staging/src/k8s.io/apimachinery/pkg/meta/meta.go"
                    && e.kind == "imports"),
            "multi-go.mod not resolved: {edges:?}"
        );
        // Generic calls (then, append) and test-file targets (Fatalf) must NOT produce bogus call edges from prod code
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id == "sym:src/editor/app.ts#runApp"
                    && e.dst_id.contains("Lazy::then"))
        );
        assert!(
            !edges
                .iter()
                .any(|e| e.src_id == "sym:pkg/scheduler/sched.go#Schedule"
                    && e.dst_id.contains("sched_test.go"))
        );
    }

    #[test]
    fn honors_skellyignore_blocks_escaping_symlinks_and_skips_sensitive_files() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside_secret.rs");
        fs::write(&outside, "pub fn leaked_outside_symbol() {}\n").unwrap();

        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "sandbox_repo",
            &[
                (".skellyignore", "ignored_dir/\n"),
                (
                    "ignored_dir/skip.rs",
                    "pub fn ignored_by_skellyignore() {}\n",
                ),
                ("src/ok.rs", "pub fn safe_public_fn() {}\n"),
                (".env", "API_KEY=supersecret12345\n"),
                (".env.local", "DB_PASS=localpass12345\n"),
                (".env.example", "EXAMPLE_KEY=12345\n"),
                (
                    "certs/server.pem",
                    "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
                ),
                ("keys/prod.key", "secret_key_material\n"),
                ("wallet.p12", "pkcs12\n"),
                ("ssh/id_rsa", "private_ssh_key\n"),
                (".netrc", "machine example.com login u password p\n"),
                (".npmrc", "//registry.npmjs.org/:_authToken=npm_secret\n"),
                ("credentials.json", "{\"private_key\": \"secret\"}\n"),
                (
                    "gcp-service-account.json",
                    "{\"private_key\": \"gcp_secret\"}\n",
                ),
            ],
        );

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, id.worktree_root.join("src/leak.rs")).unwrap();

        let stats = index_repository(&id, &paths, &mut store).unwrap();
        assert_eq!(
            stats.total_files, 1,
            "expected only src/ok.rs to be indexed"
        );
        assert!(
            store
                .search("safe_public_fn", None, None, 5)
                .unwrap()
                .iter()
                .any(|h| h.name == "safe_public_fn")
        );
        for forbidden in [
            "ignored_by_skellyignore",
            "leaked_outside_symbol",
            "credentials",
            "service-account",
            "private_key",
        ] {
            assert!(
                store.search(forbidden, None, None, 5).unwrap().is_empty(),
                "forbidden term '{forbidden}' leaked into index"
            );
        }
    }

    #[test]
    fn redacts_secrets_in_docstrings_and_signatures_before_sqlite_persistence() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = "ghp_9876543210abcdefghijklmnopqrst";
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "redact_ingest",
            &[(
                "src/auth.rs",
                &format!("/// Uses token {secret} for upstream sync\npub fn sync_client() {{}}\n"),
            )],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        assert!(
            store.search(secret, None, None, 5).unwrap().is_empty(),
            "raw secret leaked into search_fts"
        );
        let (nodes, _) = store.export_graph_snapshot().unwrap();
        assert!(
            nodes.iter().all(|n| !n.signature.contains(secret)),
            "raw secret leaked into node signature"
        );
    }

    #[test]
    fn git_sparse_checkout_indexes_only_materialized_cone() {
        let tmp = tempfile::tempdir().unwrap();
        let full_repo = tmp.path().join("full_repo");
        fs::create_dir_all(full_repo.join("src/svc_a")).unwrap();
        fs::create_dir_all(full_repo.join("src/svc_b")).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let st = skellycode_core::git_command(Some(dir))
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed in {}", dir.display());
        };
        git(&full_repo, &["init", "-b", "main"]);
        git(&full_repo, &["config", "user.name", "Test"]);
        git(&full_repo, &["config", "user.email", "test@example.com"]);
        fs::write(
            full_repo.join("src/svc_a/client.rs"),
            "pub fn call_b() {}\n",
        )
        .unwrap();
        fs::write(
            full_repo.join("src/svc_b/server.rs"),
            "pub fn handle_b_rpc() {}\n",
        )
        .unwrap();
        git(&full_repo, &["add", "."]);
        git(&full_repo, &["commit", "-m", "initial"]);

        // Enable Git sparse-checkout cone covering ONLY src/svc_a/
        git(&full_repo, &["sparse-checkout", "init", "--cone"]);
        git(&full_repo, &["sparse-checkout", "set", "src/svc_a"]);
        assert!(
            !full_repo.join("src/svc_b/server.rs").exists(),
            "src/svc_b should be unmaterialized outside cone"
        );

        let sparse_id = resolve_project_identity(&full_repo).unwrap();
        assert_eq!(sparse_id.vfs_mode, VfsMode::GitSparseCheckout);

        // Sparse index indexes ONLY materialized src/svc_a/ without hydrating src/svc_b/
        let sparse_paths = resolve_project_paths(&sparse_id).unwrap();
        let mut standalone = SkellyStore::open(&tmp.path().join("sparse_only.db")).unwrap();
        let st = index_repository(&sparse_id, &sparse_paths, &mut standalone).unwrap();
        assert_eq!(st.total_files, 1);
        assert!(
            standalone
                .search("call_b", None, None, 5)
                .unwrap()
                .iter()
                .any(|h| h.name == "call_b")
        );
        assert!(
            standalone
                .search("handle_b_rpc", None, None, 5)
                .unwrap()
                .is_empty()
        );

        // Local working-tree edit inside the materialized cone updates cleanly
        fs::write(
            full_repo.join("src/svc_a/client.rs"),
            "pub fn call_b_v2() {}\n",
        )
        .unwrap();
        index_repository(&sparse_id, &sparse_paths, &mut standalone).unwrap();
        assert!(
            standalone
                .search("call_b_v2", None, None, 5)
                .unwrap()
                .iter()
                .any(|h| h.name == "call_b_v2")
        );
        assert!(
            standalone
                .search("call_b", None, None, 5)
                .unwrap()
                .iter()
                .all(|h| h.name != "call_b")
        );
    }

    #[test]
    fn links_code_callers_and_handlers_to_idl_proto_contract_channel() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "idl_repo",
            &[
                (
                    "proto/payments.proto",
                    "syntax = \"proto3\";\nservice Payments {\n  rpc ChargeCard(ChargeReq) returns (ChargeResp);\n}\n",
                ),
                (
                    "src/client.rs",
                    "pub fn submit_order() { charge_card(); }\n",
                ),
                ("src/server.rs", "pub fn charge_card() -> bool { true }\n"),
            ],
        );
        index_repository(&id, &paths, &mut store).unwrap();
        let trav = store
            .traverse(
                "submit_order",
                skellycode_core::TraverseDirection::Outgoing,
                None,
                2,
                15,
            )
            .unwrap()
            .unwrap();
        assert!(
            trav.items
                .iter()
                .any(|i| i.node_id == "chan:idl:proto:Payments.ChargeCard"),
            "expected submit_order to link to chan:idl:proto:Payments.ChargeCard, got: {:?}",
            trav.items
        );
        let server_trav = store
            .traverse(
                "charge_card",
                skellycode_core::TraverseDirection::Outgoing,
                None,
                1,
                10,
            )
            .unwrap()
            .unwrap();
        assert!(
            server_trav
                .items
                .iter()
                .any(|i| i.node_id == "chan:idl:proto:Payments.ChargeCard"),
            "expected server charge_card to implement chan:idl:proto:Payments.ChargeCard, got: {:?}",
            server_trav.items
        );
    }

    #[test]
    fn dogfooding_round1_fixes_manifest_python_cjs_env_macro_impl_and_config_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "dogfood_r1",
            &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n",
                ),
                (
                    "crates/a/Cargo.toml",
                    "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "pub struct Engine;\npub fn helper_fn() -> &'static str { \"ok\" }\n",
                ),
                (
                    "crates/b/Cargo.toml",
                    "[package]\nname = \"b\"\nversion = \"0.1.0\"\n\n[dev-dependencies]\na = { path = \"../a\" }\n",
                ),
                (
                    "crates/b/src/main.rs",
                    "use a::{Engine, helper_fn};\npub trait Runner { fn go(&self); }\nimpl Runner for Engine { fn go(&self) {} }\nfn main() {\n    let _ = std::env::var_os(\"APP_ROOT\");\n    println!(\"{}\", helper_fn());\n}\n",
                ),
                (
                    "npm/cli/package.json",
                    "{\n  \"name\": \"@demo/cli\",\n  \"bin\": { \"demo\": \"bin/cli.js\" },\n  \"optionalDependencies\": { \"@demo/plat\": \"0.1.0\" }\n}\n",
                ),
                (
                    "npm/plat/package.json",
                    "{\n  \"name\": \"@demo/plat\",\n  \"version\": \"0.1.0\"\n}\n",
                ),
                (
                    "npm/cli/bin/cli.js",
                    "const fs = require(\"node:fs\");\nfunction pickBin() { return process.env.CLI_BIN_OVERRIDE; }\nconst b = pickBin();\n",
                ),
                (
                    "bench/harness.py",
                    "from __future__ import annotations\nfrom dataclasses import dataclass\nimport os\ndef run(): return os.environ.get(\"BENCH_FLAG\")\n",
                ),
                (
                    "bench/tests/test_harness.py",
                    "import harness\ndef test_run(): harness.run()\n",
                ),
                (
                    "README.md",
                    "# Title\n\nIntro line\n\n## Second Section\n\nBody\n",
                ),
            ],
        );

        index_repository(&id, &paths, &mut store).unwrap();
        let (nodes, edges) = store.export_graph_snapshot().unwrap();

        // D4: dev-dependencies path dep is EdgeKind::Imports (not Configures)
        assert!(edges.iter().any(|e| {
            e.src_id == "file:crates/b/Cargo.toml"
                && e.dst_id == "file:crates/a/src/lib.rs"
                && e.kind == "imports"
        }));
        // D5: [target.'cfg(unix)'.dependencies] parsed
        assert!(edges.iter().any(|e| {
            e.src_id == "file:crates/a/Cargo.toml"
                && e.dst_id == "ext:crate:libc"
                && e.kind == "imports"
        }));
        // D6: Cargo.toml self-entrypoint & package.json optionalDependencies + bin
        assert!(edges.iter().any(|e| {
            e.src_id == "file:crates/a/Cargo.toml"
                && e.dst_id == "file:crates/a/src/lib.rs"
                && e.kind == "configures"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "file:npm/cli/package.json"
                && e.dst_id == "file:npm/plat/package.json"
                && e.kind == "imports"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "file:npm/cli/package.json"
                && e.dst_id == "file:npm/cli/bin/cli.js"
                && e.kind == "configures"
        }));
        // D7: CJS require, process.env.CLI_BIN_OVERRIDE, top-level call to pickBin
        assert!(edges.iter().any(|e| {
            e.src_id == "file:npm/cli/bin/cli.js"
                && e.dst_id == "ext:import:node:fs"
                && e.kind == "imports"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:npm/cli/bin/cli.js#pickBin"
                && e.dst_id == "chan:env:CLI_BIN_OVERRIDE"
                && e.kind == "reads_writes"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "file:npm/cli/bin/cli.js"
                && e.dst_id == "sym:npm/cli/bin/cli.js#pickBin"
                && e.kind == "calls"
        }));
        // D8: Rust var_os & Python os.environ.get
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:crates/b/src/main.rs#main"
                && e.dst_id == "chan:env:APP_ROOT"
                && e.kind == "reads_writes"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:bench/harness.py#run"
                && e.dst_id == "chan:env:BENCH_FLAG"
                && e.kind == "reads_writes"
        }));
        // D9: Python ancestor import & clean external package names
        assert!(edges.iter().any(|e| {
            e.src_id == "file:bench/tests/test_harness.py"
                && e.dst_id == "file:bench/harness.py"
                && e.kind == "imports"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "file:bench/harness.py"
                && e.dst_id == "ext:import:dataclasses"
                && e.kind == "imports"
        }));
        // D10: Markdown heading real line number
        let h2 = nodes
            .iter()
            .find(|n| n.path == "README.md" && n.name == "Second Section")
            .expect("Second Section heading node");
        assert_eq!(h2.start_line, 5);
        // D11: Rust call inside println! macro token_tree
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:crates/b/src/main.rs#main"
                && e.dst_id == "sym:crates/a/src/lib.rs#helper_fn"
                && e.kind == "calls"
        }));
        // D12: Cross-file Rust impl Trait for Type resolves both type & trait
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:crates/a/src/lib.rs#Engine"
                && e.dst_id == "sym:crates/b/src/main.rs#Runner"
                && e.kind == "implements"
        }));
    }

    #[test]
    fn inkview_dogfooding_fixes_qualified_calls_assoc_types_use_aliases_and_static_new() {
        let tmp = tempfile::tempdir().unwrap();
        let (id, paths, mut store) = open_test_repo(
            tmp.path(),
            "inkview_demo",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"inkdemo\"\nversion = \"0.1.0\"\n\n[dependencies]\nlibadwaita = \"0.9\"\nresvg = \"0.50\"\n",
                ),
                ("src/lib.rs", "pub mod app;\npub mod widget;\n"),
                ("src/main.rs", "fn main() {\n    inkdemo::app::run();\n}\n"),
                (
                    "src/widget.rs",
                    "pub struct Canvas;\nimpl ObjectSubclass for Canvas {\n    type Type = Canvas;\n    type ParentType = Widget;\n}\nimpl Default for Canvas {\n    fn default() -> Self { Self::new() }\n}\nimpl Canvas {\n    pub fn new() -> Self { Self }\n}\n",
                ),
                (
                    "src/app/mod.rs",
                    "use std::fs;\nuse adw::prelude::*;\nuse libadwaita as adw;\nuse crate::widget::Canvas;\n\nstatic SEQ: AtomicU64 = AtomicU64::new(1);\n\npub struct AppController;\nimpl AppController {\n    pub fn new() -> Self {\n        let _ = gtk4::GestureDrag::new();\n        let _ = fs::read(\"x\");\n        let _ = resvg::render();\n        Self\n    }\n}\npub fn run() {\n    let _ = AppController::new();\n}\n",
                ),
            ],
        );

        index_repository(&id, &paths, &mut store).unwrap();
        let (nodes, edges) = store.export_graph_snapshot().unwrap();

        // I1: src/main.rs qualified call resolves import & call to src/app/mod.rs#run; resvg::render -> ext:import:resvg; fs::read does NOT emit ext:import:fs
        assert!(edges.iter().any(|e| {
            e.src_id == "file:src/main.rs"
                && e.dst_id == "file:src/app/mod.rs"
                && e.kind == "imports"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:src/main.rs#main"
                && e.dst_id == "sym:src/app/mod.rs#run"
                && e.kind == "calls"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "file:src/app/mod.rs"
                && e.dst_id == "ext:import:resvg"
                && e.kind == "imports"
        }));
        assert!(!edges.iter().any(|e| e.dst_id == "ext:import:fs"));

        // I2: Associated `type Type` / `type ParentType` inside impl are NOT top-level nodes
        assert!(
            !nodes
                .iter()
                .any(|n| n.name == "Type" || n.name == "ParentType")
        );

        // I3: `use libadwaita as adw; use adw::prelude::*;` emits libadwaita and NOT phantom adw
        assert!(edges.iter().any(|e| {
            e.src_id == "file:src/app/mod.rs"
                && e.dst_id == "ext:import:libadwaita"
                && e.kind == "imports"
        }));
        assert!(!edges.iter().any(|e| e.dst_id == "ext:import:adw"));

        // I4: AtomicU64::new & GestureDrag::new do NOT misresolve; AppController::new & Self::new DO resolve
        assert!(!edges.iter().any(|e| {
            e.src_id == "file:src/app/mod.rs"
                && e.dst_id == "sym:src/app/mod.rs#AppController::new"
                && e.kind == "calls"
        }));
        assert!(!edges.iter().any(|e| {
            e.src_id == "sym:src/app/mod.rs#AppController::new"
                && e.dst_id == "sym:src/widget.rs#Canvas::new"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:src/app/mod.rs#run"
                && e.dst_id == "sym:src/app/mod.rs#AppController::new"
                && e.kind == "calls"
        }));
        assert!(edges.iter().any(|e| {
            e.src_id == "sym:src/widget.rs#Canvas::default"
                && e.dst_id == "sym:src/widget.rs#Canvas::new"
                && e.kind == "calls"
        }));
    }

    #[test]
    fn is_sensitive_file_blocks_os_credential_basenames() {
        for blocked in [
            "etc/shadow",
            "etc/shadow-",
            "etc/gshadow",
            "etc/gshadow-",
            "etc/sudoers",
            "etc/crypttab",
            "etc/security/opasswd",
            "etc/ppp/chap-secrets",
            "etc/ppp/pap-secrets",
            "etc/ipsec.secrets",
            "etc/wpa_supplicant/wpa_supplicant.conf",
            "etc/NetworkManager/system-connections/home.nmconnection",
            "etc/ssh/ssh_host_ed25519_key",
            "etc/ssh/SSH_HOST_RSA_KEY",
            "home/alice/.mozilla/firefox/key3.db",
            "home/alice/.mozilla/firefox/key4.db",
            "home/alice/.mozilla/firefox/logins.json",
            "home/alice/.mozilla/firefox/signons.sqlite",
            "home/alice/.mozilla/firefox/cookies.sqlite",
            "home/alice/.config/chromium/Default/Cookies",
            "home/alice/.config/chromium/Default/Login Data",
            "home/alice/.config/chromium/Default/Login Data For Account",
            "home/alice/.config/chromium/Default/Web Data",
        ] {
            assert!(
                is_sensitive_file(blocked),
                "expected sensitive path to be blocked: {blocked}"
            );
        }

        // Public host keys and benign similarly-named files must remain allowed
        assert!(!is_sensitive_file("etc/ssh/ssh_host_ed25519_key.pub"));
        assert!(!is_sensitive_file("src/shadow.rs"));
        assert!(!is_sensitive_file("etc/sudo.conf"));
    }

    #[test]
    fn no_privilege_escalation_commands() {
        let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let forbidden = [
            concat!("Command::new(\"", "sudo", "\")"),
            concat!("Command::new(\"", "pkexec", "\")"),
            concat!("Command::new(\"", "systemctl", "\")"),
        ];
        fn walk(dir: &Path, forbidden: &[&str]) {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n == "target") {
                        continue;
                    }
                    walk(&p, forbidden);
                } else if p.extension().is_some_and(|e| e == "rs") {
                    let text = fs::read_to_string(&p).unwrap();
                    for pat in forbidden {
                        assert!(
                            !text.contains(pat),
                            "forbidden privilege-escalation command `{pat}` found in {}",
                            p.display()
                        );
                    }
                }
            }
        }
        walk(&crates_root, &forbidden);
    }

    fn test_profile_tempdir() -> tempfile::TempDir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-indexer-profile-tmp");
        fs::create_dir_all(&base).unwrap();
        let canon = dunce::canonicalize(&base).unwrap();
        tempfile::tempdir_in(canon).unwrap()
    }

    #[cfg(unix)]
    fn path_dev(p: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(p).unwrap().dev()
    }

    #[cfg(not(unix))]
    fn path_dev(_p: &Path) -> u64 {
        1
    }

    fn make_validated_profile(
        name: &str,
        roots: Vec<(&Path, Vec<&str>, bool)>,
        anchor: Option<&Path>,
        home: &Path,
        max_files: usize,
    ) -> ValidatedProfile {
        use skellycode_core::{
            FsClass, OsProfile, ProfileLimits, ProfileRoot, RefreshPolicy, validate_profile_doc,
        };
        let doc = OsProfile {
            version: 1,
            anchor: anchor.map(|p| p.to_string_lossy().into_owned()),
            preset: Some("linux-desktop".into()),
            refresh: RefreshPolicy::default(),
            limits: ProfileLimits {
                max_files,
                max_file_bytes: 524_288,
            },
            roots: roots
                .into_iter()
                .map(|(p, ex, optional)| ProfileRoot {
                    path: p.to_string_lossy().into_owned(),
                    exclude: ex.into_iter().map(String::from).collect(),
                    optional,
                })
                .collect(),
        };
        validate_profile_doc(
            name,
            doc,
            home,
            |p| Ok((path_dev(p), FsClass::Local, "ext4".into())),
            |p| p.is_dir(),
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn profile_discovery_walks_only_declared_roots_honors_excludes_denylist_and_symlinks() {
        use skellycode_core::profile_identity;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = test_profile_tempdir();
        let home = tmp.path().join("home_alice");
        let etc_root = tmp.path().join("etc");
        let cfg_root = home.join(".config");
        let bin_root = home.join(".local/bin");
        let apps_root = tmp.path().join("usr_apps");
        let schemas_root = tmp.path().join("usr_schemas");
        let outside = tmp.path().join("outside");
        for d in [
            &etc_root,
            &cfg_root,
            &bin_root,
            &apps_root,
            &schemas_root,
            &outside,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        // Outside secret that symlink must NEVER read
        fs::write(outside.join("secret.txt"), "OUTSIDE_LEAK_TOKEN_98765").unwrap();

        // /etc: systemd unit + relative wants symlink + autostart + dconf keyfile/lock + secrets + escape symlink + noise
        fs::create_dir_all(etc_root.join("systemd/system/multi-user.target.wants")).unwrap();
        fs::write(
            etc_root.join("systemd/system/demo.service"),
            format!(
                "[Unit]\nDescription=Demo\n[Service]\nEnvironment=API_KEY=ENV_SECRET_ABC\nExecStart={}/my-tool --token=CMD_SECRET_XYZ\n[Install]\nWantedBy=multi-user.target\n",
                bin_root.display()
            ),
        )
        .unwrap();
        symlink(
            "../demo.service",
            etc_root.join("systemd/system/multi-user.target.wants/demo.service"),
        )
        .unwrap();
        fs::create_dir_all(etc_root.join("xdg/autostart")).unwrap();
        fs::write(
            etc_root.join("xdg/autostart/foo.desktop"),
            "[Desktop Entry]\nName=Foo\nExec=/usr/bin/foo\n",
        )
        .unwrap();
        fs::create_dir_all(etc_root.join("dconf/db/local.d/locks")).unwrap();
        fs::write(
            etc_root.join("dconf/db/local.d/01-theme"),
            "[org/demo]\ncolor-scheme='prefer-dark'\n",
        )
        .unwrap();
        fs::write(
            etc_root.join("dconf/db/local.d/locks/01-theme"),
            "/org/demo/color-scheme\n",
        )
        .unwrap();
        fs::write(etc_root.join("shadow"), "root:$6$SHADOW_HASH_SECRET:19000").unwrap();
        fs::create_dir_all(etc_root.join("wireguard")).unwrap();
        fs::write(
            etc_root.join("wireguard/wg0.conf"),
            "[Interface]\nPrivateKey = WG_PRIVATE_KEY_SECRET\n",
        )
        .unwrap();
        symlink(
            outside.join("secret.txt"),
            etc_root.join("escape_link.conf"),
        )
        .unwrap();
        fs::create_dir_all(etc_root.join("Cache")).unwrap();
        fs::write(etc_root.join("Cache/junk.conf"), "[x]\na=b\n").unwrap();

        // ~/.config: autostart override Hidden=true + masked user systemd unit + excluded noise + hard-denied gh token
        fs::create_dir_all(cfg_root.join("autostart")).unwrap();
        fs::write(
            cfg_root.join("autostart/foo.desktop"),
            "[Desktop Entry]\nName=Foo\nHidden=true\n",
        )
        .unwrap();
        fs::create_dir_all(cfg_root.join("systemd/user")).unwrap();
        symlink("/dev/null", cfg_root.join("systemd/user/masked.service")).unwrap();
        fs::create_dir_all(cfg_root.join("Antigravity")).unwrap();
        fs::write(cfg_root.join("Antigravity/noise.json"), "{\"a\":1}").unwrap();
        fs::create_dir_all(cfg_root.join("gh")).unwrap();
        fs::write(
            cfg_root.join("gh/hosts.yml"),
            "oauth_token: GH_TOKEN_SECRET\n",
        )
        .unwrap();

        // ~/.local/bin: extensionless executable python shebang + ELF binary
        let my_tool = bin_root.join("my-tool");
        fs::write(
            &my_tool,
            "#!/usr/bin/env python3\ndef run_demo():\n    pass\n",
        )
        .unwrap();
        fs::set_permissions(&my_tool, fs::Permissions::from_mode(0o755)).unwrap();
        let big_elf = bin_root.join("big-elf");
        let mut elf_bytes = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf_bytes.extend_from_slice(&[0u8; 32]);
        fs::write(&big_elf, &elf_bytes).unwrap();
        fs::set_permissions(&big_elf, fs::Permissions::from_mode(0o755)).unwrap();

        // /usr/share/glib-2.0/schemas
        fs::write(
            schemas_root.join("org.demo.gschema.xml"),
            "<schemalist><schema id=\"org.demo\" path=\"/org/demo/\"><key name=\"color-scheme\" type=\"s\"><summary>Theme</summary></key></schema></schemalist>",
        )
        .unwrap();

        // /usr/share/applications
        fs::write(
            apps_root.join("demo.desktop"),
            format!(
                "[Desktop Entry]\nName=Demo\nStartupWMClass=demo-app\nExec={} %u\n",
                my_tool.display()
            ),
        )
        .unwrap();
        fs::write(apps_root.join("mimeinfo.cache"), "[MIME Cache]\n").unwrap();

        // Note: `!gh/hosts.yml` tries to negate the hard OS denylist — MUST still be blocked!
        let prof = make_validated_profile(
            "testos",
            vec![
                (&etc_root, vec![], false),
                (&cfg_root, vec!["Antigravity/", "!gh/hosts.yml"], false),
                (&bin_root, vec![], false),
                (&apps_root, vec![], false),
                (&schemas_root, vec![], false),
            ],
            None,
            &home,
            1000,
        );
        let id = profile_identity("testos");
        let paths = ProjectPaths {
            cache_root: tmp.path().join("cache"),
            project_cache_dir: tmp.path().join("cache/p"),
            blobs_dir: tmp.path().join("cache/b"),
            worktree_cache_dir: tmp.path().join("cache/w"),
            db_path: tmp.path().join("profile.db"),
            data_dir: tmp.path().join("data"),
            backups_dir: tmp.path().join("backups"),
        };
        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        let stats = index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();
        assert!(stats.skipped.sensitive >= 2, "skipped={:?}", stats.skipped);
        assert!(stats.skipped.excluded >= 2, "skipped={:?}", stats.skipped);
        assert!(stats.skipped.symlinks >= 3, "skipped={:?}", stats.skipped);

        let all_files = store.get_indexed_file_meta().unwrap();
        let my_tool_key = normalize_path_key(&my_tool)
            .trim_start_matches('/')
            .to_string();
        assert!(
            all_files.contains_key(&my_tool_key),
            "shebang script missing"
        );
        assert!(
            !all_files.keys().any(|k| k.ends_with("big-elf")
                || k.ends_with("shadow")
                || k.ends_with("wg0.conf")
                || k.ends_with("hosts.yml")
                || k.contains("Antigravity/")
                || k.contains("outside/secret.txt")),
            "forbidden/excluded file indexed: {:?}",
            all_files.keys().collect::<Vec<_>>()
        );

        // Inspect persisted graph purely through SkellyStore public APIs
        let check_has_edge = |src_sub: &str, dst_id: &str, kind: EdgeKind| {
            let rep = store
                .traverse_with_in_degrees(
                    src_sub,
                    skellycode_core::TraverseDirection::Outgoing,
                    Some(&[kind]),
                    1,
                    50,
                    None,
                )
                .unwrap();
            rep.is_some_and(|r| {
                r.items
                    .iter()
                    .any(|it| it.node_id == dst_id && it.edge_kind == kind.as_str())
            })
        };

        for secret in [
            "OUTSIDE_LEAK_TOKEN_98765",
            "ENV_SECRET_ABC",
            "CMD_SECRET_XYZ",
            "SHADOW_HASH_SECRET",
            "WG_PRIVATE_KEY_SECRET",
            "GH_TOKEN_SECRET",
        ] {
            let hits = store.search(secret, None, None, 20).unwrap();
            assert!(
                !hits.iter().any(|h| h.id.contains(secret)
                    || h.name.contains(secret)
                    || h.signature.contains(secret)
                    || h.path.contains(secret)),
                "secret leaked into FTS search: {secret} -> {hits:?}"
            );
        }

        // Cross-file bridges: desktop + systemd unit -> shebang script
        let demo_svc_key = normalize_path_key(&etc_root.join("systemd/system/demo.service"))
            .trim_start_matches('/')
            .to_string();
        let demo_desk_key = normalize_path_key(&apps_root.join("demo.desktop"))
            .trim_start_matches('/')
            .to_string();
        let wants_key = normalize_path_key(
            &etc_root.join("systemd/system/multi-user.target.wants/demo.service"),
        )
        .trim_start_matches('/')
        .to_string();
        let masked_key = normalize_path_key(&cfg_root.join("systemd/user/masked.service"))
            .trim_start_matches('/')
            .to_string();
        assert!(
            check_has_edge(
                &format!("file:{demo_svc_key}"),
                &format!("file:{my_tool_key}"),
                EdgeKind::Calls
            ),
            "missing systemd ExecStart -> script edge"
        );
        assert!(
            check_has_edge(
                &format!("file:{demo_desk_key}"),
                &format!("file:{my_tool_key}"),
                EdgeKind::Calls
            ),
            "missing desktop Exec -> script edge"
        );
        // Wants symlink enablement + masked user unit
        assert!(check_has_edge(
            &format!("file:{wants_key}"),
            "chan:sys:systemd:system:demo.service",
            EdgeKind::Imports,
        ));
        assert!(check_has_edge(
            &format!("file:{masked_key}"),
            "chan:sys:systemd:user:masked.service",
            EdgeKind::Configures,
        ));
        // Shared dconf key channel bridges local.d keyfile + lock + gschema
        let dconf_rep = store
            .traverse_with_in_degrees(
                "chan:sys:dconf-key:/org/demo/color-scheme",
                skellycode_core::TraverseDirection::Incoming,
                None,
                1,
                20,
                None,
            )
            .unwrap()
            .expect("dconf key channel missing");
        assert!(
            dconf_rep.items.len() >= 2,
            "expected dconf key to link multiple files, got {:?}",
            dconf_rep.items
        );
        // Autostart Hidden=true shares desktop channel with etc/xdg/autostart
        let foo_rep = store
            .traverse_with_in_degrees(
                "chan:sys:desktop:foo.desktop",
                skellycode_core::TraverseDirection::Incoming,
                Some(&[EdgeKind::Configures]),
                1,
                20,
                None,
            )
            .unwrap()
            .expect("foo.desktop channel missing");
        assert_eq!(
            foo_rep
                .items
                .iter()
                .filter(|it| it.path.ends_with("autostart/foo.desktop"))
                .count(),
            2,
            "expected both autostart foo.desktop files, got {:?}",
            foo_rep.items
        );

        // Second run is a clean no-op
        let s2 = index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();
        assert_eq!(s2.updated_files, 0);

        // Retarget symlink -> incremental update reindexes only that symlink
        let masked = cfg_root.join("systemd/user/masked.service");
        fs::remove_file(&masked).unwrap();
        symlink(etc_root.join("systemd/system/demo.service"), &masked).unwrap();
        let s3 = index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();
        assert_eq!(s3.updated_files, 1);
    }

    #[cfg(unix)]
    #[test]
    fn profile_discovery_counts_permission_denied_without_failing() {
        use skellycode_core::profile_identity;
        use std::os::unix::fs::PermissionsExt;

        let is_root = fs::read_to_string("/proc/self/status")
            .ok()
            .is_some_and(|s| s.lines().any(|l| l.starts_with("Uid:\t0\t")));
        if is_root {
            return;
        }
        let tmp = test_profile_tempdir();
        let root = tmp.path().join("etc_perm");
        let locked_dir = root.join("locked_dir");
        fs::create_dir_all(&locked_dir).unwrap();
        fs::write(root.join("ok.conf"), "[s]\nk=v\n").unwrap();
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let prof =
            make_validated_profile("permtest", vec![(&root, vec![], false)], None, &home, 100);
        let id = profile_identity("permtest");
        let paths = ProjectPaths {
            cache_root: tmp.path().join("cache"),
            project_cache_dir: tmp.path().join("cache/p"),
            blobs_dir: tmp.path().join("cache/b"),
            worktree_cache_dir: tmp.path().join("cache/w"),
            db_path: tmp.path().join("perm.db"),
            data_dir: tmp.path().join("data"),
            backups_dir: tmp.path().join("backups"),
        };
        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        let res = index_os_profile_with_home(&prof, &id, &paths, &mut store, &home);
        let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700));
        let stats = res.unwrap();
        assert_eq!(stats.total_files, 1);
        assert!(
            stats.skipped.permission_dirs >= 1,
            "skipped={:?}",
            stats.skipped
        );
    }

    #[test]
    fn profile_max_files_exceeded_fails_explicitly_with_heaviest_dirs() {
        use skellycode_core::profile_identity;

        let tmp = test_profile_tempdir();
        let root = tmp.path().join("big_root");
        let heavy = root.join("heavy");
        fs::create_dir_all(&heavy).unwrap();
        for i in 0..5 {
            fs::write(heavy.join(format!("f{i}.conf")), "[a]\nb=c\n").unwrap();
        }
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let prof = make_validated_profile("captest", vec![(&root, vec![], false)], None, &home, 2);
        let id = profile_identity("captest");
        let paths = ProjectPaths {
            cache_root: tmp.path().join("cache"),
            project_cache_dir: tmp.path().join("cache/p"),
            blobs_dir: tmp.path().join("cache/b"),
            worktree_cache_dir: tmp.path().join("cache/w"),
            db_path: tmp.path().join("cap.db"),
            data_dir: tmp.path().join("data"),
            backups_dir: tmp.path().join("backups"),
        };
        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        let err = index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("limits.max_files") && msg.contains("heavy"),
            "got: {msg}"
        );
    }

    #[test]
    fn sensitive_file_does_not_drop_ordinary_root_dirs_in_code_repos() {
        assert!(!is_sensitive_file("src/root/mod.rs"));
        assert!(!is_sensitive_file("packages/root/index.ts"));
        assert!(!is_sensitive_file("root/config.rs"));
        assert!(is_sensitive_file("etc/wireguard/wg0.conf"));
        assert!(is_sensitive_file("snapshot/etc/sudoers.d/wheel"));
        assert!(is_sensitive_file(".gnupg/secring.gpg"));
    }

    #[cfg(unix)]
    #[test]
    fn os_profile_emits_script_channels_and_preserves_posix_backslash_paths() {
        use skellycode_core::profile_identity;

        let tmp = test_profile_tempdir();
        let root = tmp.path().join("osroot");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("lock.sh"),
            "#!/bin/bash\ngdbus call --session --dest org.gnome.ScreenSaver\n",
        )
        .unwrap();
        let escaped_unit = r"system-systemd\x2dmute\x2dconsole.slice";
        fs::write(
            root.join(escaped_unit),
            "[Unit]\nDescription=Escaped slice\n",
        )
        .unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let prof = make_validated_profile("usab", vec![(&root, vec![], false)], None, &home, 100);
        let id = profile_identity("usab");
        let paths = ProjectPaths {
            cache_root: tmp.path().join("cache"),
            project_cache_dir: tmp.path().join("cache/p"),
            blobs_dir: tmp.path().join("cache/b"),
            worktree_cache_dir: tmp.path().join("cache/w"),
            db_path: tmp.path().join("usab.db"),
            data_dir: tmp.path().join("data"),
            backups_dir: tmp.path().join("backups"),
        };
        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();

        assert!(
            store
                .search("org.gnome.ScreenSaver", None, None, 5)
                .unwrap()
                .iter()
                .any(|n| n.id == "chan:sys:dbus:org.gnome.ScreenSaver"),
            "OS profile must extract heuristic dbus channels from scripts"
        );
        let hits = store.search("system-systemd", None, None, 10).unwrap();
        assert!(
            hits.iter()
                .any(|n| n.path.contains(r"system-systemd\x2dmute\x2dconsole.slice")),
            "POSIX backslash must be preserved in file paths; got: {hits:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn os_profile_indexes_persisted_snapshots_without_dconf_values_and_clears_cleanly() {
        use skellycode_core::{clear_all_snapshots, profile_identity, write_snapshot_private};

        let tmp = test_profile_tempdir();
        let root = tmp.path().join("snaproot");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("demo.service"), "[Unit]\nDescription=Demo\n").unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let prof =
            make_validated_profile("snaptest", vec![(&root, vec![], false)], None, &home, 100);
        let id = profile_identity("snaptest");
        let paths = ProjectPaths {
            cache_root: tmp.path().join("cache"),
            project_cache_dir: tmp.path().join("cache/p"),
            blobs_dir: tmp.path().join("cache/b"),
            worktree_cache_dir: tmp.path().join("cache/w"),
            db_path: tmp.path().join("snaptest.db"),
            data_dir: tmp.path().join("data"),
            backups_dir: tmp.path().join("backups"),
        };

        let secret = "ghp_SnapshotSecretMustNeverAppear123456";
        let dconf_norm = crate::snapshot::normalize_snapshot_text(
            SnapshotKind::Dconf,
            &format!("[org/gnome/shell]\napi-token='{secret}'\n"),
        );
        assert!(!dconf_norm.content.contains(secret));
        write_snapshot_private(&paths, SnapshotKind::Dconf, &dconf_norm.content).unwrap();
        write_snapshot_private(
            &paths,
            SnapshotKind::SystemdSystemUnits,
            "system-systemd\\x2dmute\\x2dconsole.slice static\ndemo.service enabled\n",
        )
        .unwrap();

        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();

        // Snapshot metadata and channels must exist; secrets must NOT.
        let meta_raw = store.get_meta("profile_snapshots").unwrap().unwrap();
        assert!(meta_raw.contains("dconf") && meta_raw.contains("systemd-system-units"));
        assert!(
            store
                .search(
                    "chan:sys:dconf-key:/org/gnome/shell/api-token",
                    None,
                    None,
                    5
                )
                .unwrap()
                .iter()
                .any(|n| n.id == "chan:sys:dconf-key:/org/gnome/shell/api-token")
                || !store
                    .search("api-token", None, None, 10)
                    .unwrap()
                    .is_empty()
        );
        let secret_hits = store.search(secret, None, None, 10).unwrap();
        assert!(
            secret_hits.iter().all(|h| {
                !h.name.contains(secret)
                    && !h.signature.contains(secret)
                    && !h.path.contains(secret)
                    && !h.id.contains(secret)
            }),
            "secret must never appear in indexed graph; got: {secret_hits:?}"
        );
        drop(store);
        let db_bytes = fs::read(&paths.db_path).unwrap();
        assert!(
            !db_bytes
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "raw dconf secret must never appear anywhere in graph.db"
        );
        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        assert!(
            !store
                .search("system-systemd", None, None, 10)
                .unwrap()
                .is_empty(),
            "escaped systemd unit names must be preserved in snapshot indexing"
        );

        // Snapshots survive subsequent index runs.
        index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();
        assert!(
            store
                .get_meta("profile_snapshots")
                .unwrap()
                .unwrap()
                .contains("systemd-system-units")
        );

        // Clearing snapshots removes virtual files and metadata cleanly on reindex.
        clear_all_snapshots(&paths).unwrap();
        index_os_profile_with_home(&prof, &id, &paths, &mut store, &home).unwrap();
        assert_eq!(
            store.get_meta("profile_snapshots").unwrap().as_deref(),
            Some("[]")
        );
        assert!(
            store
                .search("api-token", None, None, 10)
                .unwrap()
                .is_empty()
        );
    }
}

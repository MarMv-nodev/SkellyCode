use crate::fs_sec::atomic_write_private;
use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use ulid::Ulid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsMode {
    #[default]
    Standard,
    GitSparseCheckout,
    OsProfile,
}

impl VfsMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::GitSparseCheckout => "git_sparse_checkout",
            Self::OsProfile => "os_profile",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectIdentity {
    pub project_id: String,
    pub identity_source: String,
    pub worktree_root: PathBuf,
    pub git_common_dir: Option<PathBuf>,
    pub worktree_hash: String,
    pub is_git_repo: bool,
    pub is_shallow: bool,
    pub remote_url: Option<String>,
    pub root_commit: Option<String>,
    #[serde(default)]
    pub vfs_mode: VfsMode,
}

#[derive(Debug, Clone)]
pub struct ProjectPaths {
    pub cache_root: PathBuf,
    pub project_cache_dir: PathBuf,
    pub blobs_dir: PathBuf,
    pub worktree_cache_dir: PathBuf,
    pub db_path: PathBuf,
    pub data_dir: PathBuf,
    pub backups_dir: PathBuf,
}

fn is_windows_path_str(raw: &str) -> bool {
    let b = raw.as_bytes();
    raw.starts_with(r"\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
}

/// Converts Windows path separators (`\`) to `/` while preserving literal backslashes
/// in POSIX paths (such as systemd `\x2d` escaped unit names).
pub fn normalize_path_separators(raw: &str) -> Cow<'_, str> {
    if is_windows_path_str(raw) || (cfg!(windows) && !raw.starts_with('/')) {
        if raw.contains('\\') {
            Cow::Owned(raw.replace('\\', "/"))
        } else {
            Cow::Borrowed(raw)
        }
    } else {
        Cow::Borrowed(raw)
    }
}

/// Normalizes a filesystem path into a deterministic `/` internal key, stripping Windows
/// extended-length (`\\?\` / `\\?\UNC\`) prefixes while keeping POSIX paths byte-for-byte identical.
pub fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{}", unc.replace('\\', "/"))
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        local.replace('\\', "/")
    } else {
        normalize_path_separators(&raw).into_owned()
    }
}

pub fn is_code_workspace(path: &Path) -> bool {
    const MARKERS: &[&str] = &[
        ".git",
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "CMakeLists.txt",
        "Makefile",
        "Dockerfile",
        "Gemfile",
        "composer.json",
    ];
    path.is_dir()
        && (MARKERS.iter().any(|m| path.join(m).exists()) || discover_git_dirs(path).is_some())
}

/// Strips embedded userinfo (`user:pass@` or `token@`) from a URL while preserving scheme, host, and path.
pub fn strip_url_credentials(raw: &str) -> String {
    let t = raw.trim();
    if let Some((scheme, rest)) = t.split_once("://") {
        let (authority, tail) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        return format!("{scheme}://{host_port}{tail}");
    }
    t.to_string()
}

pub fn normalize_remote_url(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let stripped = ["https://", "http://", "ssh://", "git://"]
        .iter()
        .find_map(|p| t.strip_prefix(p))
        .map(String::from)
        .unwrap_or_else(|| match t.find(':') {
            Some(i) if !t[..i].contains('/') => format!("{}/{}", &t[..i], &t[i + 1..]),
            _ => t.to_string(),
        });
    let (authority, path_raw) = stripped.split_once('/').unwrap_or((stripped.as_str(), ""));
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = [":22", ":443", ":80"]
        .iter()
        .find_map(|p| host_port.strip_suffix(p))
        .unwrap_or(host_port)
        .to_ascii_lowercase();
    let path = path_raw
        .trim_end_matches('/')
        .strip_suffix(".git")
        .unwrap_or(path_raw.trim_end_matches('/'))
        .to_ascii_lowercase();
    match (host.is_empty(), path.is_empty()) {
        (true, true) => None,
        (_, true) => Some(host),
        _ => Some(format!("{host}/{path}")),
    }
}

fn slugify_segment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

pub fn make_remote_project_id(canonical_remote: &str) -> String {
    let hash = blake3::hash(canonical_remote.as_bytes()).to_hex();
    let slug: String = canonical_remote
        .split('/')
        .filter(|s| !s.is_empty())
        .map(slugify_segment)
        .collect::<Vec<_>>()
        .join("--");
    format!(
        "{}--{}",
        slug.chars().take(60).collect::<String>(),
        &hash[..8]
    )
}

/// Builds a `git` subprocess isolated from inherited Git hook env vars (`GIT_DIR`,
/// `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`) and non-interactive prompts.
pub fn git_command(dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    cmd
}

fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = git_command(Some(dir)).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).ok())
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Pure-Rust upward `.git` discovery (0 subprocesses). Returns `(worktree_root, git_dir, git_common_dir)`.
fn discover_git_dirs(start: &Path) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let mut cur = start;
    loop {
        let dot_git = cur.join(".git");
        if dot_git.is_dir() {
            let root = cur.to_path_buf();
            return Some((root, dot_git.clone(), dot_git));
        }
        if dot_git.is_file()
            && let Ok(raw) = fs::read_to_string(&dot_git)
            && let Some(gd) = raw
                .lines()
                .next()
                .and_then(|l| l.trim().strip_prefix("gitdir:"))
                .map(str::trim)
        {
            let p = Path::new(gd);
            let git_dir = if p.is_absolute() {
                p.to_path_buf()
            } else {
                cur.join(p)
            };
            let git_dir = dunce::canonicalize(&git_dir).unwrap_or(git_dir);
            let common = fs::read_to_string(git_dir.join("commondir"))
                .ok()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .map(|c| {
                    let cp = Path::new(&c);
                    let joined = if cp.is_absolute() {
                        cp.to_path_buf()
                    } else {
                        git_dir.join(cp)
                    };
                    dunce::canonicalize(&joined).unwrap_or(joined)
                })
                .unwrap_or_else(|| git_dir.clone());
            return Some((cur.to_path_buf(), git_dir, common));
        }
        cur = cur.parent()?;
    }
}

#[derive(Default)]
struct GitConfigSummary {
    origin: Option<String>,
    upstream: Option<String>,
    project_id: Option<String>,
    sparse_checkout: bool,
}

/// Single-pass pure-Rust `.git/config` parser for origin/upstream URL, `skellycode.projectId`, and `core.sparseCheckout`.
fn parse_git_config_summary(config_path: &Path) -> GitConfigSummary {
    let Ok(raw) = fs::read_to_string(config_path) else {
        return GitConfigSummary::default();
    };
    let mut out = GitConfigSummary::default();
    let mut sec = "";
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let s = inner.trim();
            sec = if s.eq_ignore_ascii_case("core") {
                "core"
            } else if s.eq_ignore_ascii_case("remote \"origin\"") {
                "origin"
            } else if s.eq_ignore_ascii_case("remote \"upstream\"") {
                "upstream"
            } else if s.eq_ignore_ascii_case("skellycode") {
                "skellycode"
            } else {
                ""
            };
            continue;
        }
        if sec.is_empty() {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim().trim_matches('"').trim();
        if v.is_empty() {
            continue;
        }
        match sec {
            "core" if k.eq_ignore_ascii_case("sparsecheckout") => {
                if matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes") {
                    out.sparse_checkout = true;
                }
            }
            "origin" if k.eq_ignore_ascii_case("url") && out.origin.is_none() => {
                out.origin = Some(v.to_string())
            }
            "upstream" if k.eq_ignore_ascii_case("url") && out.upstream.is_none() => {
                out.upstream = Some(v.to_string())
            }
            "skellycode" if k.eq_ignore_ascii_case("projectid") && out.project_id.is_none() => {
                out.project_id = Some(v.to_string())
            }
            _ => {}
        }
    }
    out
}

/// Detects Git sparse-checkout repositories (`core.sparseCheckout = true`)
/// with 0 subprocesses before any directory walk is attempted.
pub fn detect_vfs_mode(worktree_root: &Path, git_common_dir: Option<&Path>) -> VfsMode {
    if let Some(common) = git_common_dir
        && (parse_git_config_summary(&common.join("config")).sparse_checkout
            || parse_git_config_summary(&common.join("config.worktree")).sparse_checkout)
    {
        return VfsMode::GitSparseCheckout;
    }
    let dot_git = worktree_root.join(".git");
    if dot_git.is_dir() && parse_git_config_summary(&dot_git.join("config")).sparse_checkout {
        return VfsMode::GitSparseCheckout;
    }
    VfsMode::Standard
}

fn read_head_oid(git_dir: &Path, common_dir: &Path) -> Option<String> {
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let h = head.trim();
    if let Some(ref_name) = h.strip_prefix("ref:").map(str::trim) {
        if let Ok(oid) = fs::read_to_string(git_dir.join(ref_name))
            .or_else(|_| fs::read_to_string(common_dir.join(ref_name)))
        {
            let t = oid.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
        if let Ok(packed) = fs::read_to_string(common_dir.join("packed-refs")) {
            for line in packed.lines() {
                if let Some((oid, r)) = line.trim().split_once(' ')
                    && r.trim() == ref_name
                {
                    return Some(oid.to_string());
                }
            }
        }
        None
    } else {
        (!h.is_empty()).then(|| h.to_string())
    }
}

fn root_commit_cache_path(wt_hash: &str) -> Option<PathBuf> {
    base_cache_dir()
        .ok()
        .map(|c| c.join("root-commits").join(wt_hash))
}

/// Persists `(head_oid, root_commit)` in the local cache dir so subsequent runs need 0 `git` spawns.
pub fn cache_root_commit(identity: &ProjectIdentity) {
    if identity.remote_url.is_some() || identity.is_shallow {
        return;
    }
    let (Some(rc), Some(common)) = (&identity.root_commit, &identity.git_common_dir) else {
        return;
    };
    let gd = discover_git_dirs(&identity.worktree_root)
        .map(|(_, gd, _)| gd)
        .unwrap_or_else(|| common.clone());
    let Some(head_oid) = read_head_oid(&gd, common) else {
        return;
    };
    let Some(p) = root_commit_cache_path(&identity.worktree_hash) else {
        return;
    };
    let _ = atomic_write_private(&p, format!("{head_oid} {rc}\n").as_bytes());
}

fn sanitize_project_id_file(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 96 {
        return None;
    }
    if t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Some(t.to_string())
    } else {
        None
    }
}

/// Resolves portable cross-machine project identity with 0 `git` subprocesses on steady-state repos.
pub fn resolve_project_identity(input_path: &Path) -> Result<ProjectIdentity> {
    resolve_project_identity_impl(input_path, false)
}

/// Strictly read-only variant of `resolve_project_identity` (never writes `.git/skellycode-id`; used by `doctor`).
pub fn resolve_project_identity_read_only(input_path: &Path) -> Result<ProjectIdentity> {
    resolve_project_identity_impl(input_path, true)
}

fn resolve_project_identity_impl(input_path: &Path, read_only: bool) -> Result<ProjectIdentity> {
    let canon = dunce::canonicalize(input_path)
        .with_context(|| format!("failed to canonicalize path {}", input_path.display()))?;
    let start = if canon.is_file() {
        canon.parent().unwrap_or(&canon).to_path_buf()
    } else {
        canon
    };

    let git_info = discover_git_dirs(&start);
    let (worktree_root, git_dir, git_common_dir, is_git_repo) = match git_info {
        Some((r, gd, gc)) => (r, Some(gd), Some(gc), true),
        None => (start, None, None, false),
    };
    let is_shallow = is_git_repo
        && (git_dir.as_ref().is_some_and(|d| d.join("shallow").exists())
            || git_common_dir
                .as_ref()
                .is_some_and(|d| d.join("shallow").exists()));
    let git_cfg = git_common_dir
        .as_ref()
        .map(|gc| parse_git_config_summary(&gc.join("config")))
        .unwrap_or_default();

    let remote_url = git_cfg
        .origin
        .or(git_cfg.upstream)
        .and_then(|u| normalize_remote_url(&u));
    let explicit_id = git_cfg.project_id;

    let wt_hash_full = blake3::hash(normalize_path_key(&worktree_root).as_bytes()).to_hex();
    let wt_hash = wt_hash_full[..16].to_string();

    // Only compute root_commit when neither explicit_id nor remote_url exists (and repo isn't shallow).
    let root_commit = if is_git_repo && !is_shallow && explicit_id.is_none() && remote_url.is_none()
    {
        let head_oid = git_dir
            .as_ref()
            .zip(git_common_dir.as_ref())
            .and_then(|(gd, gc)| read_head_oid(gd, gc));
        let cached = head_oid.as_deref().and_then(|h| {
            let p = root_commit_cache_path(&wt_hash)?;
            let raw = fs::read_to_string(p).ok()?;
            let (ch, crc) = raw.trim().split_once(' ')?;
            (ch == h && !crc.is_empty()).then(|| crc.to_string())
        });
        cached.or_else(|| {
            run_git(&worktree_root, &["rev-list", "--max-parents=0", "HEAD"]).and_then(|out| {
                let mut roots: Vec<&str> = out
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                roots.sort_unstable();
                roots.first().map(|s| (*s).to_string())
            })
        })
    } else {
        None
    };

    let (project_id, identity_source) = if let Some(id) = explicit_id {
        (slugify_segment(&id), "explicit_override")
    } else if let Some(ref rem) = remote_url {
        (make_remote_project_id(rem), "remote_url")
    } else if let Some(ref c) = root_commit {
        (format!("root--{}", &c[..c.len().min(16)]), "root_commit")
    } else if let Some(ref common) = git_common_dir {
        let id_file = common.join("skellycode-id");
        let id = fs::read_to_string(&id_file)
            .ok()
            .and_then(|s| sanitize_project_id_file(&s))
            .unwrap_or_else(|| {
                if read_only {
                    format!("dir--{wt_hash}")
                } else {
                    let generated = format!(
                        "local--{}",
                        Ulid::generate().to_string().to_ascii_lowercase()
                    );
                    let _ = fs::write(&id_file, format!("{generated}\n"));
                    generated
                }
            });
        (id, "local_git_ulid")
    } else {
        (format!("dir--{wt_hash}"), "local_dir_hash")
    };

    let vfs_mode = if git_cfg.sparse_checkout
        || git_common_dir
            .as_ref()
            .is_some_and(|gc| parse_git_config_summary(&gc.join("config.worktree")).sparse_checkout)
    {
        VfsMode::GitSparseCheckout
    } else {
        VfsMode::Standard
    };
    Ok(ProjectIdentity {
        project_id,
        identity_source: identity_source.into(),
        worktree_root,
        git_common_dir,
        worktree_hash: wt_hash,
        is_git_repo,
        is_shallow,
        remote_url,
        root_commit,
        vfs_mode,
    })
}

fn base_xdg_dir(env_key: &str, is_cache: bool) -> Result<PathBuf> {
    if let Ok(v) = std::env::var(env_key)
        && !v.trim().is_empty()
    {
        return Ok(PathBuf::from(v));
    }
    let d = ProjectDirs::from("dev", "skellycode", "skellycode")
        .context("failed to determine XDG directory")?;
    Ok(if is_cache {
        d.cache_dir()
    } else {
        d.data_dir()
    }
    .to_path_buf())
}

pub fn base_cache_dir() -> Result<PathBuf> {
    base_xdg_dir("SKELLYCODE_CACHE_DIR", true)
}
pub fn base_data_dir() -> Result<PathBuf> {
    base_xdg_dir("SKELLYCODE_DATA_DIR", false)
}

/// Builds a deterministic, isolated `ProjectIdentity` for a named OS profile.
pub fn profile_identity(name: &str) -> ProjectIdentity {
    let wt_hash_full = blake3::hash(format!("profile:{name}").as_bytes()).to_hex();
    ProjectIdentity {
        project_id: format!("profile--{name}"),
        identity_source: "os_profile".into(),
        worktree_root: PathBuf::from("/"),
        git_common_dir: None,
        worktree_hash: wt_hash_full[..16].to_string(),
        is_git_repo: false,
        is_shallow: false,
        remote_url: None,
        root_commit: None,
        vfs_mode: VfsMode::OsProfile,
    }
}

pub fn resolve_project_paths(identity: &ProjectIdentity) -> Result<ProjectPaths> {
    let cache_root = base_cache_dir()?;
    let data_root = base_data_dir()?;
    let project_cache_dir = cache_root.join("projects").join(&identity.project_id);
    let blobs_dir = project_cache_dir.join("blobs");
    let worktree_cache_dir = project_cache_dir
        .join("worktrees")
        .join(&identity.worktree_hash);
    let db_path = worktree_cache_dir.join("graph.db");
    Ok(ProjectPaths {
        cache_root,
        project_cache_dir,
        blobs_dir,
        worktree_cache_dir,
        db_path,
        data_dir: data_root.join("projects").join(&identity.project_id),
        backups_dir: data_root.join("backups"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_https_and_ssh_remotes_identically() {
        let a = normalize_remote_url("git@github.com:MarMV/SkellyCode.git").unwrap();
        let b = normalize_remote_url("https://github.com/marmv/skellycode.git/").unwrap();
        let c = normalize_remote_url("ssh://git@github.com:22/MarMV/skellycode").unwrap();
        assert_eq!(a, "github.com/marmv/skellycode");
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(make_remote_project_id(&a), make_remote_project_id(&b));
    }

    #[test]
    fn shallow_clone_never_uses_boundary_as_root_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let (origin, shallow) = (tmp.path().join("origin"), tmp.path().join("shallow"));
        fs::create_dir_all(&origin).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            assert!(
                git_command(Some(dir))
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&origin, &["init", "-b", "main"]);
        git(&origin, &["config", "user.name", "Test"]);
        git(&origin, &["config", "user.email", "test@example.com"]);
        fs::write(origin.join("a.txt"), "1").unwrap();
        git(&origin, &["add", "."]);
        git(&origin, &["commit", "-m", "c1"]);
        fs::write(origin.join("a.txt"), "2").unwrap();
        git(&origin, &["add", "."]);
        git(&origin, &["commit", "-m", "c2"]);
        let origin_norm = normalize_path_key(&origin);
        let url = if origin_norm.starts_with('/') {
            format!("file://{origin_norm}")
        } else {
            format!("file:///{origin_norm}")
        };
        assert!(
            git_command(None)
                .args(["clone", "--depth", "1", &url, shallow.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        let id = resolve_project_identity(&shallow).unwrap();
        assert!(id.is_shallow && id.root_commit.is_none());
    }

    #[test]
    fn recognizes_git_subdirectories_as_code_workspaces_and_skips_plain_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sub = repo.join("packages/nested/leaf");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&sub).unwrap();
        let plain = tmp.path().join("notes");
        fs::create_dir_all(&plain).unwrap();
        assert!(is_code_workspace(&repo));
        assert!(is_code_workspace(&sub));
        assert!(!is_code_workspace(&plain));
    }

    #[test]
    fn normalize_path_key_strips_unc_and_normalizes_slashes_preserving_posix() {
        assert_eq!(
            normalize_path_key(Path::new("/home/marmv/Dev/SkellyCode")),
            "/home/marmv/Dev/SkellyCode"
        );
        assert_eq!(
            normalize_path_key(Path::new(r"\\?\C:\Users\dev\repo")),
            "C:/Users/dev/repo"
        );
        assert_eq!(
            normalize_path_key(Path::new(r"\\?\UNC\fileserver\share\repo")),
            "//fileserver/share/repo"
        );
        assert_eq!(
            normalize_path_key(Path::new(r"C:\Work\My Repo")),
            "C:/Work/My Repo"
        );
        assert_eq!(
            normalize_path_key(Path::new(
                r"/usr/lib/systemd/system/system-systemd\x2dmute\x2dconsole.slice"
            )),
            r"/usr/lib/systemd/system/system-systemd\x2dmute\x2dconsole.slice"
        );
        #[cfg(not(windows))]
        assert_eq!(
            normalize_path_separators(
                r"usr/lib/systemd/system/system-systemd\x2dmute\x2dconsole.slice"
            ),
            r"usr/lib/systemd/system/system-systemd\x2dmute\x2dconsole.slice"
        );
    }

    #[test]
    fn detect_vfs_mode_recognizes_standard_and_git_sparse_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let std_dir = tmp.path().join("standard");
        fs::create_dir_all(&std_dir).unwrap();
        assert_eq!(detect_vfs_mode(&std_dir, None), VfsMode::Standard);

        // Non-Git directories without sparse-checkout stay Standard.
        let other = tmp.path().join("other_repo");
        fs::create_dir_all(other.join(".eden")).unwrap();
        assert_eq!(detect_vfs_mode(&other, None), VfsMode::Standard);

        let sparse = tmp.path().join("sparse_repo");
        fs::create_dir_all(sparse.join(".git")).unwrap();
        fs::write(
            sparse.join(".git/config"),
            "[core]\n\trepositoryformatversion = 0\n\tsparseCheckout = true\n",
        )
        .unwrap();
        assert_eq!(
            detect_vfs_mode(&sparse, Some(&sparse.join(".git"))),
            VfsMode::GitSparseCheckout
        );
    }

    #[test]
    fn profile_identity_is_stable_and_isolated() {
        let a1 = profile_identity("workstation");
        let a2 = profile_identity("workstation");
        let b = profile_identity("server");

        assert_eq!(a1.project_id, "profile--workstation");
        assert_eq!(a1.identity_source, "os_profile");
        assert_eq!(a1.worktree_root, PathBuf::from("/"));
        assert_eq!(a1.vfs_mode, VfsMode::OsProfile);
        assert_eq!(a1.vfs_mode.as_str(), "os_profile");
        assert!(!a1.is_git_repo);
        assert!(!a1.is_shallow);
        assert!(a1.git_common_dir.is_none());
        assert!(a1.remote_url.is_none());
        assert!(a1.root_commit.is_none());
        assert_eq!(a1.worktree_hash.len(), 16);
        assert_eq!(a1.worktree_hash, a2.worktree_hash);
        assert_ne!(a1.project_id, b.project_id);
        assert_ne!(a1.worktree_hash, b.worktree_hash);
    }
}

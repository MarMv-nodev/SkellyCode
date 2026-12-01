use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use ulid::Ulid;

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
}

#[derive(Debug, Clone)]
pub struct ProjectPaths {
    pub cache_root: PathBuf,
    pub project_cache_dir: PathBuf,
    pub blobs_dir: PathBuf,
    pub worktree_cache_dir: PathBuf,
    pub db_path: PathBuf,
    pub solo_data_dir: PathBuf,
    pub vault_project_dir: PathBuf,
    pub team_data_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub fs_relocated_warning: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExplicitProjectToml {
    project_id: Option<String>,
}

/// Checks if a directory looks like an actual code workspace (has `.git`, `.codeatlas`,
/// or common project manifests) so general non-code conversations stay silent.
pub fn is_code_workspace(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    if path.join(".git").exists() || path.join(".codeatlas").exists() {
        return true;
    }
    const MARKERS: &[&str] = &[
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
    MARKERS.iter().any(|m| path.join(m).exists())
}

/// Normalizes a git remote URL into a canonical host/org/repo string.
pub fn normalize_remote_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Handle SCP-like git@host:org/repo.git
    let stripped = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
        .or_else(|| trimmed.strip_prefix("git://"))
    {
        rest.to_string()
    } else if let Some(colon_idx) = trimmed.find(':') {
        if !trimmed[..colon_idx].contains('/') {
            let mut s = trimmed.to_string();
            s.replace_range(colon_idx..=colon_idx, "/");
            s
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };

    // Strip userinfo (user@)
    let no_user = match stripped.find('@') {
        Some(at) if stripped[..at].find('/').is_none() => &stripped[at + 1..],
        _ => stripped.as_str(),
    };

    // Split host and path to remove default ports (:22, :443, :80)
    let (host, path) = match no_user.find('/') {
        Some(slash) => (&no_user[..slash], &no_user[slash + 1..]),
        None => (no_user, ""),
    };
    let clean_host = host
        .strip_suffix(":22")
        .or_else(|| host.strip_suffix(":443"))
        .or_else(|| host.strip_suffix(":80"))
        .unwrap_or(host)
        .to_ascii_lowercase();

    let clean_path = path
        .trim_end_matches('/')
        .strip_suffix(".git")
        .unwrap_or(path.trim_end_matches('/'))
        .to_ascii_lowercase();

    if clean_host.is_empty() && clean_path.is_empty() {
        return None;
    }
    if clean_path.is_empty() {
        Some(clean_host)
    } else {
        Some(format!("{clean_host}/{clean_path}"))
    }
}

fn slugify_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn make_remote_project_id(canonical_remote: &str) -> String {
    let hash = blake3::hash(canonical_remote.as_bytes()).to_hex();
    let short_hash = &hash[..8];
    let slug = canonical_remote
        .split('/')
        .filter(|s| !s.is_empty())
        .map(slugify_segment)
        .collect::<Vec<_>>()
        .join("--");
    let capped: String = slug.chars().take(60).collect();
    format!("{capped}--{short_hash}")
}

fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Resolves portable cross-machine project identity using the 4-step waterfall:
/// 1. Explicit override (`.codeatlas/project.toml` or `git config codeatlas.projectId`)
/// 2. Canonical normalized remote URL (`origin` or `upstream`)
/// 3. True root commit SHA (ONLY when `--is-shallow-repository == false`)
/// 4. Local persistent ULID in `<git-common-dir>/codeatlas-id` (or canonical path hash if non-git)
pub fn resolve_project_identity(input_path: &Path) -> Result<ProjectIdentity> {
    let canonical_input = fs::canonicalize(input_path)
        .with_context(|| format!("failed to canonicalize path {}", input_path.display()))?;
    let start_dir = if canonical_input.is_file() {
        canonical_input
            .parent()
            .unwrap_or(&canonical_input)
            .to_path_buf()
    } else {
        canonical_input
    };

    let git_toplevel = run_git(&start_dir, &["rev-parse", "--show-toplevel"]).map(PathBuf::from);
    let (worktree_root, is_git_repo) = match git_toplevel {
        Some(root) => (fs::canonicalize(&root).unwrap_or(root), true),
        None => (start_dir, false),
    };

    let git_common_dir = if is_git_repo {
        run_git(
            &worktree_root,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )
        .map(PathBuf::from)
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
    } else {
        None
    };

    let is_shallow = if is_git_repo {
        run_git(&worktree_root, &["rev-parse", "--is-shallow-repository"])
            .map(|s| s == "true")
            .unwrap_or(false)
    } else {
        false
    };

    let remote_url = if is_git_repo {
        run_git(&worktree_root, &["remote", "get-url", "origin"])
            .or_else(|| run_git(&worktree_root, &["remote", "get-url", "upstream"]))
            .and_then(|u| normalize_remote_url(&u))
    } else {
        None
    };

    let root_commit = if is_git_repo && !is_shallow {
        run_git(&worktree_root, &["rev-list", "--max-parents=0", "HEAD"]).and_then(|out| {
            let mut roots: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            roots.sort_unstable();
            roots.first().map(|s| (*s).to_string())
        })
    } else {
        None
    };

    // 1. Explicit override
    let explicit_toml = worktree_root.join(".codeatlas/project.toml");
    let explicit_id = fs::read_to_string(&explicit_toml)
        .ok()
        .and_then(|s| toml::from_str::<ExplicitProjectToml>(&s).ok())
        .and_then(|t| t.project_id)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            if is_git_repo {
                run_git(&worktree_root, &["config", "--get", "codeatlas.projectId"])
            } else {
                None
            }
        });

    let (project_id, identity_source) = if let Some(id) = explicit_id {
        (slugify_segment(&id), "explicit_override".to_string())
    } else if let Some(ref canonical_remote) = remote_url {
        (
            make_remote_project_id(canonical_remote),
            "remote_url".to_string(),
        )
    } else if let Some(ref commit) = root_commit {
        let short = &commit[..commit.len().min(16)];
        (format!("root--{short}"), "root_commit".to_string())
    } else if let Some(ref common_dir) = git_common_dir {
        let id_file = common_dir.join("codeatlas-id");
        let persisted = fs::read_to_string(&id_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let id = match persisted {
            Some(existing) => existing,
            None => {
                let generated = format!("local--{}", Ulid::generate().to_string().to_ascii_lowercase());
                let _ = fs::write(&id_file, format!("{generated}\n"));
                generated
            }
        };
        (id, "local_git_ulid".to_string())
    } else {
        let hash = blake3::hash(worktree_root.to_string_lossy().as_bytes()).to_hex();
        (format!("dir--{}", &hash[..16]), "local_dir_hash".to_string())
    };

    let wt_hash = blake3::hash(worktree_root.to_string_lossy().as_bytes()).to_hex();
    let worktree_hash = wt_hash[..16].to_string();

    Ok(ProjectIdentity {
        project_id,
        identity_source,
        worktree_root,
        git_common_dir,
        worktree_hash,
        is_git_repo,
        is_shallow,
        remote_url,
        root_commit,
    })
}

/// Checks if a path resides on a network/FUSE filesystem where SQLite WAL is unsafe.
#[cfg(target_os = "linux")]
pub fn detect_unsafe_sqlite_fs(path: &Path) -> Option<&'static str> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // Walk up until an existing directory is found
    let mut probe = path;
    while !probe.exists() {
        probe = probe.parent()?;
    }
    let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }

    // Linux filesystem magic constants from <linux/magic.h>
    const NFS_SUPER_MAGIC: i64 = 0x6969;
    const SMB_SUPER_MAGIC: i64 = 0x517b;
    const CIFS_MAGIC_NUMBER: i64 = 0xff53_4d42;
    const SMB2_MAGIC_NUMBER: i64 = 0xfe53_4d42;
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
    const V9FS_MAGIC: i64 = 0x0102_1997;

    match stat.f_type as i64 {
        NFS_SUPER_MAGIC => Some("NFS"),
        SMB_SUPER_MAGIC | CIFS_MAGIC_NUMBER | SMB2_MAGIC_NUMBER => Some("SMB/CIFS"),
        FUSE_SUPER_MAGIC => Some("FUSE"),
        V9FS_MAGIC => Some("9P"),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn detect_unsafe_sqlite_fs(_path: &Path) -> Option<&'static str> {
    None
}

pub fn base_cache_dir() -> Result<PathBuf> {
    if let Ok(env_dir) = std::env::var("CODEATLAS_CACHE_DIR") {
        if !env_dir.trim().is_empty() {
            return Ok(PathBuf::from(env_dir));
        }
    }
    let dirs = ProjectDirs::from("dev", "codeatlas", "codeatlas")
        .context("failed to determine XDG cache directory")?;
    Ok(dirs.cache_dir().to_path_buf())
}

pub fn base_data_dir() -> Result<PathBuf> {
    if let Ok(env_dir) = std::env::var("CODEATLAS_DATA_DIR") {
        if !env_dir.trim().is_empty() {
            return Ok(PathBuf::from(env_dir));
        }
    }
    let dirs = ProjectDirs::from("dev", "codeatlas", "codeatlas")
        .context("failed to determine XDG data directory")?;
    Ok(dirs.data_dir().to_path_buf())
}

pub fn resolve_project_paths(identity: &ProjectIdentity) -> Result<ProjectPaths> {
    let mut cache_root = base_cache_dir()?;
    let data_root = base_data_dir()?;

    let mut fs_relocated_warning = None;
    if let Some(fs_kind) = detect_unsafe_sqlite_fs(&cache_root) {
        let fallback = std::env::temp_dir().join("codeatlas-cache");
        fs_relocated_warning = Some(format!(
            "Detected {fs_kind} filesystem at {}; relocating SQLite WAL cache to {}",
            cache_root.display(),
            fallback.display()
        ));
        cache_root = fallback;
    }

    let project_cache_dir = cache_root.join("projects").join(&identity.project_id);
    let blobs_dir = project_cache_dir.join("blobs");
    let worktree_cache_dir = project_cache_dir
        .join("worktrees")
        .join(&identity.worktree_hash);
    let db_path = worktree_cache_dir.join("graph.db");
    let solo_data_dir = data_root.join("projects").join(&identity.project_id);
    let vault_project_dir = data_root
        .join("vault")
        .join("projects")
        .join(&identity.project_id);
    let team_data_dir = identity.worktree_root.join(".codeatlas");
    let backups_dir = data_root.join("backups");

    Ok(ProjectPaths {
        cache_root,
        project_cache_dir,
        blobs_dir,
        worktree_cache_dir,
        db_path,
        solo_data_dir,
        vault_project_dir,
        team_data_dir,
        backups_dir,
        fs_relocated_warning,
    })
}

/// Stable machine identifier persisted in `<data_dir>/machine-id` for conflict-free event/note files.
pub fn get_or_create_machine_id() -> Result<String> {
    let data_root = base_data_dir()?;
    fs::create_dir_all(&data_root)?;
    let path = data_root.join("machine-id");
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let id = Ulid::generate().to_string().to_ascii_lowercase();
    let short = id[id.len().saturating_sub(12)..].to_string();
    fs::write(&path, format!("{short}\n"))?;
    Ok(short)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_https_and_ssh_remotes_identically() {
        let a = normalize_remote_url("git@github.com:MarMV/CodeAtlas.git").unwrap();
        let b = normalize_remote_url("https://github.com/marmv/codeatlas.git/").unwrap();
        let c = normalize_remote_url("ssh://git@github.com:22/MarMV/codeatlas").unwrap();
        assert_eq!(a, "github.com/marmv/codeatlas");
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(make_remote_project_id(&a), make_remote_project_id(&b));
    }

    #[test]
    fn shallow_clone_never_uses_boundary_as_root_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        let shallow = tmp.path().join("shallow");
        fs::create_dir_all(&origin).unwrap();

        let git = |dir: &Path, args: &[&str]| {
            let status = Command::new("git")
                .current_dir(dir)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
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

        let origin_url = format!("file://{}", origin.display());
        let status = Command::new("git")
            .args([
                "clone",
                "--depth",
                "1",
                &origin_url,
                shallow.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let id = resolve_project_identity(&shallow).unwrap();
        assert!(id.is_shallow);
        assert!(id.root_commit.is_none());
    }
}

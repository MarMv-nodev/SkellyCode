use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use ulid::Ulid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectIdentity {
    pub project_id: String, pub identity_source: String, pub worktree_root: PathBuf,
    pub git_common_dir: Option<PathBuf>, pub worktree_hash: String, pub is_git_repo: bool,
    pub is_shallow: bool, pub remote_url: Option<String>, pub root_commit: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProjectPaths {
    pub cache_root: PathBuf, pub project_cache_dir: PathBuf, pub blobs_dir: PathBuf,
    pub worktree_cache_dir: PathBuf, pub db_path: PathBuf, pub solo_data_dir: PathBuf,
    pub vault_project_dir: PathBuf, pub team_data_dir: PathBuf, pub backups_dir: PathBuf,
    pub fs_relocated_warning: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExplicitProjectToml { project_id: Option<String> }

pub fn is_code_workspace(path: &Path) -> bool {
    const MARKERS: &[&str] = &[
        ".git", ".codeatlas", "Cargo.toml", "package.json", "pyproject.toml", "requirements.txt",
        "go.mod", "pom.xml", "build.gradle", "CMakeLists.txt", "Makefile", "Dockerfile", "Gemfile", "composer.json",
    ];
    path.is_dir() && MARKERS.iter().any(|m| path.join(m).exists())
}

pub fn normalize_remote_url(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() { return None; }
    let stripped = ["https://", "http://", "ssh://", "git://"]
        .iter()
        .find_map(|p| t.strip_prefix(p))
        .map(String::from)
        .unwrap_or_else(|| match t.find(':') {
            Some(i) if !t[..i].contains('/') => format!("{}/{}", &t[..i], &t[i + 1..]),
            _ => t.to_string(),
        });
    let no_user = match stripped.find('@') {
        Some(at) if !stripped[..at].contains('/') => &stripped[at + 1..],
        _ => stripped.as_str(),
    };
    let (host, path) = no_user.split_once('/').unwrap_or((no_user, ""));
    let host = [":22", ":443", ":80"]
        .iter()
        .find_map(|p| host.strip_suffix(p))
        .unwrap_or(host)
        .to_ascii_lowercase();
    let path = path.trim_end_matches('/').strip_suffix(".git").unwrap_or(path.trim_end_matches('/')).to_ascii_lowercase();
    match (host.is_empty(), path.is_empty()) {
        (true, true) => None,
        (_, true) => Some(host),
        _ => Some(format!("{host}/{path}")),
    }
}

fn slugify_segment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

pub fn make_remote_project_id(canonical_remote: &str) -> String {
    let hash = blake3::hash(canonical_remote.as_bytes()).to_hex();
    let slug: String = canonical_remote.split('/').filter(|s| !s.is_empty()).map(slugify_segment).collect::<Vec<_>>().join("--");
    format!("{}--{}", slug.chars().take(60).collect::<String>(), &hash[..8])
}

fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").current_dir(dir).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8(out.stdout).ok()).flatten()
        .map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Resolves portable cross-machine project identity: explicit override -> normalized remote ->
/// non-shallow root commit -> persistent git-common-dir ULID / local dir hash.
pub fn resolve_project_identity(input_path: &Path) -> Result<ProjectIdentity> {
    let canon = fs::canonicalize(input_path)
        .with_context(|| format!("failed to canonicalize path {}", input_path.display()))?;
    let start = if canon.is_file() { canon.parent().unwrap_or(&canon).to_path_buf() } else { canon };
    let (worktree_root, is_git_repo) = match run_git(&start, &["rev-parse", "--show-toplevel"]).map(PathBuf::from) {
        Some(r) => (fs::canonicalize(&r).unwrap_or(r), true),
        None => (start, false),
    };
    let git_common_dir = is_git_repo.then(|| {
        run_git(&worktree_root, &["rev-parse", "--path-format=absolute", "--git-common-dir"])
            .map(PathBuf::from)
            .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
    }).flatten();
    let is_shallow = is_git_repo && run_git(&worktree_root, &["rev-parse", "--is-shallow-repository"]).as_deref() == Some("true");
    let remote_url = is_git_repo.then(|| {
        run_git(&worktree_root, &["remote", "get-url", "origin"])
            .or_else(|| run_git(&worktree_root, &["remote", "get-url", "upstream"]))
            .and_then(|u| normalize_remote_url(&u))
    }).flatten();
    let root_commit = (is_git_repo && !is_shallow).then(|| {
        run_git(&worktree_root, &["rev-list", "--max-parents=0", "HEAD"]).and_then(|out| {
            let mut roots: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            roots.sort_unstable();
            roots.first().map(|s| (*s).to_string())
        })
    }).flatten();

    let explicit_id = fs::read_to_string(worktree_root.join(".codeatlas/project.toml")).ok()
        .and_then(|s| toml::from_str::<ExplicitProjectToml>(&s).ok())
        .and_then(|t| t.project_id)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| is_git_repo.then(|| run_git(&worktree_root, &["config", "--get", "codeatlas.projectId"])).flatten());

    let wt_hash = blake3::hash(worktree_root.to_string_lossy().as_bytes()).to_hex();
    let (project_id, identity_source) = if let Some(id) = explicit_id {
        (slugify_segment(&id), "explicit_override")
    } else if let Some(ref rem) = remote_url {
        (make_remote_project_id(rem), "remote_url")
    } else if let Some(ref c) = root_commit {
        (format!("root--{}", &c[..c.len().min(16)]), "root_commit")
    } else if let Some(ref common) = git_common_dir {
        let id_file = common.join("codeatlas-id");
        let id = fs::read_to_string(&id_file).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| {
            let generated = format!("local--{}", Ulid::generate().to_string().to_ascii_lowercase());
            let _ = fs::write(&id_file, format!("{generated}\n"));
            generated
        });
        (id, "local_git_ulid")
    } else {
        (format!("dir--{}", &wt_hash[..16]), "local_dir_hash")
    };

    Ok(ProjectIdentity {
        project_id, identity_source: identity_source.into(), worktree_root, git_common_dir,
        worktree_hash: wt_hash[..16].to_string(), is_git_repo, is_shallow, remote_url, root_commit,
    })
}

#[cfg(target_os = "linux")]
pub fn detect_unsafe_sqlite_fs(path: &Path) -> Option<&'static str> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let mut probe = path;
    while !probe.exists() { probe = probe.parent()?; }
    let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 { return None; }
    match stat.f_type as i64 {
        0x6969 => Some("NFS"),
        0x517b | 0xff53_4d42 | 0xfe53_4d42 => Some("SMB/CIFS"),
        0x6573_5546 => Some("FUSE"),
        0x0102_1997 => Some("9P"),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn detect_unsafe_sqlite_fs(_path: &Path) -> Option<&'static str> { None }

fn base_xdg_dir(env_key: &str, is_cache: bool) -> Result<PathBuf> {
    if let Ok(v) = std::env::var(env_key) {
        if !v.trim().is_empty() { return Ok(PathBuf::from(v)); }
    }
    let d = ProjectDirs::from("dev", "codeatlas", "codeatlas").context("failed to determine XDG directory")?;
    Ok(if is_cache { d.cache_dir() } else { d.data_dir() }.to_path_buf())
}

pub fn base_cache_dir() -> Result<PathBuf> { base_xdg_dir("CODEATLAS_CACHE_DIR", true) }
pub fn base_data_dir() -> Result<PathBuf> { base_xdg_dir("CODEATLAS_DATA_DIR", false) }

pub fn resolve_project_paths(identity: &ProjectIdentity) -> Result<ProjectPaths> {
    let mut cache_root = base_cache_dir()?;
    let data_root = base_data_dir()?;
    let mut fs_relocated_warning = None;
    if let Some(fs_kind) = detect_unsafe_sqlite_fs(&cache_root) {
        let fb = std::env::temp_dir().join("codeatlas-cache");
        fs_relocated_warning = Some(format!(
            "Detected {fs_kind} filesystem at {}; relocating SQLite WAL cache to {}",
            cache_root.display(), fb.display()
        ));
        cache_root = fb;
    }
    let project_cache_dir = cache_root.join("projects").join(&identity.project_id);
    let blobs_dir = project_cache_dir.join("blobs");
    let worktree_cache_dir = project_cache_dir.join("worktrees").join(&identity.worktree_hash);
    let db_path = worktree_cache_dir.join("graph.db");
    Ok(ProjectPaths {
        cache_root, project_cache_dir, blobs_dir, worktree_cache_dir, db_path,
        solo_data_dir: data_root.join("projects").join(&identity.project_id),
        vault_project_dir: data_root.join("vault").join("projects").join(&identity.project_id),
        team_data_dir: identity.worktree_root.join(".codeatlas"),
        backups_dir: data_root.join("backups"),
        fs_relocated_warning,
    })
}

pub fn get_or_create_machine_id() -> Result<String> {
    let data_root = base_data_dir()?;
    fs::create_dir_all(&data_root)?;
    let path = data_root.join("machine-id");
    if let Ok(s) = fs::read_to_string(&path) {
        if !s.trim().is_empty() { return Ok(s.trim().to_string()); }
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
        let (origin, shallow) = (tmp.path().join("origin"), tmp.path().join("shallow"));
        fs::create_dir_all(&origin).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            assert!(Command::new("git").current_dir(dir).args(args).status().unwrap().success());
        };
        git(&origin, &["init", "-b", "main"]);
        git(&origin, &["config", "user.name", "Test"]);
        git(&origin, &["config", "user.email", "test@example.com"]);
        fs::write(origin.join("a.txt"), "1").unwrap();
        git(&origin, &["add", "."]); git(&origin, &["commit", "-m", "c1"]);
        fs::write(origin.join("a.txt"), "2").unwrap();
        git(&origin, &["add", "."]); git(&origin, &["commit", "-m", "c2"]);
        let url = format!("file://{}", origin.display());
        assert!(Command::new("git").args(["clone", "--depth", "1", &url, shallow.to_str().unwrap()]).status().unwrap().success());
        let id = resolve_project_identity(&shallow).unwrap();
        assert!(id.is_shallow && id.root_commit.is_none());
    }
}

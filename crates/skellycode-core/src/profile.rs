//! Linux OS profile configuration model, fail-closed validation, filesystem magic classification,
//! hard sensitive denylist, and built-in `linux-desktop` preset.

use crate::fs_sec::atomic_write_private;
use crate::identity::normalize_path_key;
use anyhow::{Context, Result, bail};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[cfg(any(target_os = "linux", all(test, unix)))]
const MAX_PROFILE_BYTES: u64 = 64 * 1024;
const DEFAULT_MAX_FILES: usize = 25_000;
const DEFAULT_MAX_FILE_BYTES: u64 = 524_288;
const MIN_TTL_SECS: u64 = 300;
const MAX_TTL_SECS: u64 = 86_400;
const DEFAULT_TTL_SECS: u64 = 3_600;

fn default_max_files() -> usize {
    DEFAULT_MAX_FILES
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshPolicyMode {
    #[default]
    Manual,
    Ttl,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshPolicy {
    #[serde(default)]
    pub mode: RefreshPolicyMode,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileLimits {
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
}

impl Default for ProfileLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRoot {
    pub path: String,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsProfile {
    pub version: u32,
    #[serde(default)]
    pub anchor: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub refresh: RefreshPolicy,
    #[serde(default)]
    pub limits: ProfileLimits,
    #[serde(default, rename = "root")]
    pub roots: Vec<ProfileRoot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedRoot {
    pub raw_path: String,
    pub canon_path: PathBuf,
    pub exclude: Vec<String>,
    pub optional: bool,
    pub dev: u64,
    pub fs_type: String,
    pub is_anchor: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedProfile {
    pub name: String,
    pub profile: OsProfile,
    pub anchor: Option<PathBuf>,
    pub roots: Vec<ValidatedRoot>,
    pub warnings: Vec<String>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryStats {
    pub sensitive: usize,
    pub excluded: usize,
    pub permission_dirs: usize,
    pub permission_files: usize,
    pub xdev: usize,
    pub pseudo: usize,
    pub special: usize,
    pub too_large: usize,
    pub unclassified: usize,
    pub symlinks: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsClass {
    Local,
    Pseudo,
    Volatile,
    Network,
    Fuse,
}

/// Validates a profile name against `^[a-z0-9][a-z0-9_-]{0,31}$`.
pub fn validate_profile_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        bail!("invalid profile name '{name}': length must be 1..=32 ASCII chars");
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        bail!("invalid profile name '{name}': must start with [a-z0-9]");
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        bail!("invalid profile name '{name}': only [a-z0-9_-] characters are allowed");
    }
    Ok(())
}

/// Returns the user profiles directory (`$SKELLYCODE_CONFIG_DIR/profiles` or XDG config dir).
pub fn profiles_dir() -> Result<PathBuf> {
    if let Ok(v) = std::env::var("SKELLYCODE_CONFIG_DIR")
        && !v.trim().is_empty()
    {
        return Ok(PathBuf::from(v).join("profiles"));
    }
    let dirs = ProjectDirs::from("dev", "skellycode", "skellycode")
        .context("failed to determine XDG config directory")?;
    Ok(dirs.config_dir().join("profiles"))
}

/// Returns the canonical path `<profiles_dir>/<name>.toml` after validating `name`.
pub fn profile_path(name: &str) -> Result<PathBuf> {
    validate_profile_name(name)?;
    Ok(profiles_dir()?.join(format!("{name}.toml")))
}

/// Expands only a leading `~/` (or exact `~`) against `home`.
/// Rejects `~user`, relative paths, glob metacharacters (`*`, `?`, `[`), and `..` components.
pub fn expand_tilde_only(raw: &str, home: &Path) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("profile path must not be empty");
    }
    if raw.contains('*') || raw.contains('?') || raw.contains('[') {
        bail!("glob characters are not allowed in profile root path: {raw}");
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        bail!("parent directory component '..' is not allowed in profile path: {raw}");
    }
    let expanded = if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        if rest.starts_with(['/', '\\']) || Path::new(rest).is_absolute() {
            bail!("invalid absolute path after '~/': {raw}");
        }
        home.join(rest)
    } else if raw.starts_with('~') {
        bail!("unsupported tilde user expansion (only '~/' is allowed): {raw}");
    } else if raw.starts_with('/') || Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        bail!("profile path must be absolute or start with '~/': {raw}");
    };
    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("parent directory component '..' is not allowed in profile path: {raw}");
    }
    Ok(expanded)
}

#[cfg(target_os = "linux")]
pub mod linux_fs {
    use super::FsClass;
    use anyhow::{Context, Result};
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    // Linux uapi/linux/magic.h constants normalized to u64 for cross-arch safety.
    pub const PROC_SUPER_MAGIC: u64 = 0x9fa0;
    pub const SYSFS_MAGIC: u64 = 0x6265_6572;
    pub const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;
    pub const TMPFS_MAGIC: u64 = 0x0102_1994;
    pub const RAMFS_MAGIC: u64 = 0x8584_58f6;
    pub const CGROUP_SUPER_MAGIC: u64 = 0x0027_e0eb;
    pub const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
    pub const DEBUGFS_MAGIC: u64 = 0x6462_6720;
    pub const TRACEFS_MAGIC: u64 = 0x7472_6163;
    pub const SECURITYFS_MAGIC: u64 = 0x7363_6673;
    pub const PSTOREFS_MAGIC: u64 = 0x6165_676c;
    pub const BPF_FS_MAGIC: u64 = 0xcafe_4a11;
    pub const CONFIGFS_MAGIC: u64 = 0x6265_6570;
    pub const FUSE_CTL_SUPER_MAGIC: u64 = 0x6573_5543;
    pub const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
    pub const NFS_SUPER_MAGIC: u64 = 0x6969;
    pub const SMB_SUPER_MAGIC: u64 = 0x517b;
    pub const CIFS_SUPER_MAGIC: u64 = 0xff53_4d42;
    pub const SMB2_SUPER_MAGIC: u64 = 0xfe53_4d42;
    pub const CEPH_SUPER_MAGIC: u64 = 0x00c3_6400;
    pub const V9FS_MAGIC: u64 = 0x0102_1997;
    pub const AUTOFS_SUPER_MAGIC: u64 = 0x0187;
    pub const EFIVARFS_MAGIC: u64 = 0xde5e_81e4;
    pub const HUGETLBFS_MAGIC: u64 = 0x9584_58f6;
    pub const MQUEUE_MAGIC: u64 = 0x1980_0202;
    pub const NSFS_MAGIC: u64 = 0x6e73_6673;
    pub const PIPEFS_MAGIC: u64 = 0x5049_5045;
    pub const SOCKFS_MAGIC: u64 = 0x534f_434b;
    pub const SELINUX_MAGIC: u64 = 0xf97c_ff8c;
    pub const SMACK_MAGIC: u64 = 0x4341_5d53;
    pub const APPARMOR_MAGIC: u64 = 0x1aa1_9927;
    pub const NFSD_MAGIC: u64 = 0x6e66_7364;

    pub const EXT4_SUPER_MAGIC: u64 = 0xef53;
    pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    pub const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
    pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
    pub const EROFS_SUPER_MAGIC_V1: u64 = 0xe0f5_e1e2;
    pub const COMPOSEFS_MAGIC: u64 = 0x5073_6663;

    pub fn fs_class_from_magic(f_type: u64) -> FsClass {
        match f_type {
            PROC_SUPER_MAGIC | SYSFS_MAGIC | DEVPTS_SUPER_MAGIC | CGROUP_SUPER_MAGIC
            | CGROUP2_SUPER_MAGIC | DEBUGFS_MAGIC | TRACEFS_MAGIC | SECURITYFS_MAGIC
            | PSTOREFS_MAGIC | BPF_FS_MAGIC | CONFIGFS_MAGIC | FUSE_CTL_SUPER_MAGIC
            | AUTOFS_SUPER_MAGIC | EFIVARFS_MAGIC | HUGETLBFS_MAGIC | MQUEUE_MAGIC | NSFS_MAGIC
            | PIPEFS_MAGIC | SOCKFS_MAGIC | SELINUX_MAGIC | SMACK_MAGIC | APPARMOR_MAGIC => {
                FsClass::Pseudo
            }
            TMPFS_MAGIC | RAMFS_MAGIC => FsClass::Volatile,
            NFS_SUPER_MAGIC | NFSD_MAGIC | SMB_SUPER_MAGIC | CIFS_SUPER_MAGIC
            | SMB2_SUPER_MAGIC | CEPH_SUPER_MAGIC | V9FS_MAGIC => FsClass::Network,
            FUSE_SUPER_MAGIC => FsClass::Fuse,
            EXT4_SUPER_MAGIC
            | BTRFS_SUPER_MAGIC
            | XFS_SUPER_MAGIC
            | OVERLAYFS_SUPER_MAGIC
            | EROFS_SUPER_MAGIC_V1
            | COMPOSEFS_MAGIC => FsClass::Local,
            _ => FsClass::Local,
        }
    }

    pub fn fs_type_name(f_type: u64) -> &'static str {
        match f_type {
            PROC_SUPER_MAGIC => "proc",
            SYSFS_MAGIC => "sysfs",
            DEVPTS_SUPER_MAGIC => "devpts",
            TMPFS_MAGIC => "tmpfs",
            RAMFS_MAGIC => "ramfs",
            CGROUP_SUPER_MAGIC => "cgroup",
            CGROUP2_SUPER_MAGIC => "cgroup2",
            DEBUGFS_MAGIC => "debugfs",
            TRACEFS_MAGIC => "tracefs",
            SECURITYFS_MAGIC => "securityfs",
            PSTOREFS_MAGIC => "pstore",
            BPF_FS_MAGIC => "bpf",
            CONFIGFS_MAGIC => "configfs",
            FUSE_CTL_SUPER_MAGIC => "fusectl",
            FUSE_SUPER_MAGIC => "fuse",
            NFS_SUPER_MAGIC => "nfs",
            NFSD_MAGIC => "nfsd",
            SMB_SUPER_MAGIC => "smb",
            CIFS_SUPER_MAGIC => "cifs",
            SMB2_SUPER_MAGIC => "smb2",
            CEPH_SUPER_MAGIC => "ceph",
            V9FS_MAGIC => "9p",
            AUTOFS_SUPER_MAGIC => "autofs",
            EFIVARFS_MAGIC => "efivarfs",
            HUGETLBFS_MAGIC => "hugetlbfs",
            MQUEUE_MAGIC => "mqueue",
            NSFS_MAGIC => "nsfs",
            PIPEFS_MAGIC => "pipefs",
            SOCKFS_MAGIC => "sockfs",
            SELINUX_MAGIC => "selinuxfs",
            SMACK_MAGIC => "smackfs",
            APPARMOR_MAGIC => "apparmorfs",
            EXT4_SUPER_MAGIC => "ext4",
            BTRFS_SUPER_MAGIC => "btrfs",
            XFS_SUPER_MAGIC => "xfs",
            OVERLAYFS_SUPER_MAGIC => "overlay",
            EROFS_SUPER_MAGIC_V1 => "erofs",
            COMPOSEFS_MAGIC => "composefs",
            _ => "other",
        }
    }

    pub fn stat_path_fs(path: &Path) -> Result<(u64, u64)> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed stating {}", path.display()))?;
        let c_path = CString::new(path.as_os_str().as_bytes())
            .with_context(|| format!("path contains interior NUL byte: {}", path.display()))?;
        let mut st = MaybeUninit::<libc::statfs>::uninit();
        let rc = unsafe { libc::statfs(c_path.as_ptr(), st.as_mut_ptr()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("statfs failed for {}", path.display()));
        }
        let st = unsafe { st.assume_init() };
        let f_type = u64::try_from(st.f_type).unwrap_or(st.f_type as u64);
        Ok((meta.dev(), f_type))
    }
}

#[cfg(target_os = "linux")]
pub use linux_fs::{fs_class_from_magic, fs_type_name, stat_path_fs};

/// Returns `true` when an entry resides on the same filesystem device as its root.
pub fn entry_dev_matches(entry_dev: u64, root_dev: u64) -> bool {
    entry_dev == root_dev
}

/// Returns the current user's canonicalized home directory, if available.
pub fn current_home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| {
        let h = d.home_dir().to_path_buf();
        dunce::canonicalize(&h).unwrap_or(h)
    })
}

/// Hard non-overridable system path prefixes shared between absolute OS checks and repo mirrors.
pub const OS_SYSTEM_DENY_PREFIXES: &[&str] = &[
    "/etc/sudoers.d",
    "/etc/ssl/private",
    "/etc/pki/tls/private",
    "/etc/NetworkManager/system-connections",
    "/etc/wireguard",
    "/etc/openvpn",
    "/etc/ipsec.d",
    "/etc/credstore",
    "/etc/credstore.encrypted",
    "/etc/sssd",
    "/etc/userdb",
    "/etc/ppp",
    "/etc/cups/ssl",
    "/etc/polkit-1/localauthority",
    "/etc/lvm/archive",
    "/etc/lvm/backup",
    "/etc/lvm/cache",
    "/etc/lvm/devices",
    "/etc/audit",
    "/etc/sos/cleaner",
    "/etc/.pwd.lock",
    "/etc/machine-id",
    "/root",
];

/// Hard non-overridable home-relative credential and browser path prefixes.
pub const OS_HOME_DENY_PREFIXES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".password-store",
    ".pki",
    ".mozilla",
    ".local/share/keyrings",
    ".config/gh",
    ".config/gcloud",
    ".config/rclone",
    ".config/op",
    ".config/containers/auth.json",
    ".config/skellycode",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/vivaldi",
];

/// Built-in noise directory names skipped during OS profile discovery (user `exclude` negation can opt back in).
pub fn is_builtin_os_noise_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "__pycache__"
            | ".skellycode"
            | "vendor"
            | "thirdparty"
            | "third_party"
            | "Cache"
            | "cache"
            | "GPUCache"
            | "Code Cache"
            | "CachedData"
            | "IndexedDB"
            | "Local Storage"
            | "Session Storage"
            | "Service Worker"
            | "blob_storage"
            | "Crashpad"
            | "logs"
            | "workspaceStorage"
            | "globalStorage"
    )
}

/// Built-in generated noise filenames skipped during OS profile discovery.
pub fn is_builtin_os_noise_file(name: &str) -> bool {
    matches!(name, "mimeinfo.cache")
}

fn normalize_posix_trim(path: &Path) -> String {
    let norm = normalize_path_key(path);
    if norm == "/" {
        norm
    } else {
        norm.trim_end_matches('/').to_string()
    }
}

fn matches_exact_or_dir_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Hard non-overridable denylist for sensitive Linux OS and user credential/browser paths.
pub fn is_os_sensitive_abs(abs_path: &Path, home: &Path) -> bool {
    let norm = normalize_posix_trim(abs_path).to_ascii_lowercase();
    if OS_SYSTEM_DENY_PREFIXES
        .iter()
        .any(|p| matches_exact_or_dir_prefix(&norm, &p.to_ascii_lowercase()))
    {
        return true;
    }

    let home_norm = normalize_posix_trim(home).to_ascii_lowercase();
    if !home_norm.is_empty()
        && let Some(rel) = norm
            .strip_prefix(&home_norm)
            .and_then(|r| r.strip_prefix('/'))
    {
        if OS_HOME_DENY_PREFIXES
            .iter()
            .any(|p| matches_exact_or_dir_prefix(rel, &p.to_ascii_lowercase()))
        {
            return true;
        }
        if let Some(cfg_rest) = rel.strip_prefix(".config/") {
            let first = cfg_rest.split('/').next().unwrap_or("");
            if first.starts_with("bitwarden") || first.starts_with("google-chrome") {
                return true;
            }
        }
    }
    false
}

/// Rejects `/`, exact `$HOME`, and virtual/volatile/mount top-level prefixes as profile roots.
pub fn is_forbidden_root_prefix(canon: &Path, home: &Path) -> bool {
    const FORBIDDEN: &[&str] = &[
        "/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/mnt", "/media",
    ];
    let norm = normalize_posix_trim(canon);
    if norm == "/" {
        return true;
    }
    let home_norm = normalize_posix_trim(home);
    if !home_norm.is_empty() && norm == home_norm {
        return true;
    }
    FORBIDDEN
        .iter()
        .any(|p| matches_exact_or_dir_prefix(&norm, p))
}

/// Validates a parsed `OsProfile` document using injectable filesystem probes for deterministic testing.
pub fn validate_profile_doc<F, G>(
    name: &str,
    mut profile: OsProfile,
    home: &Path,
    stat_fs: F,
    is_dir_ok: G,
) -> Result<ValidatedProfile>
where
    F: Fn(&Path) -> Result<(u64, FsClass, String)>,
    G: Fn(&Path) -> bool,
{
    validate_profile_name(name)?;
    if profile.version != 1 {
        bail!(
            "unsupported profile version {} (expected 1)",
            profile.version
        );
    }
    if profile.limits.max_files == 0 {
        bail!("profile limits.max_files must be > 0");
    }
    if profile.limits.max_file_bytes == 0 {
        bail!("profile limits.max_file_bytes must be > 0");
    }
    if profile.roots.is_empty() {
        bail!("profile must declare at least one [[root]] entry");
    }
    if profile.refresh.mode == RefreshPolicyMode::Ttl {
        let clamped = profile
            .refresh
            .ttl_secs
            .unwrap_or(DEFAULT_TTL_SECS)
            .clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        profile.refresh.ttl_secs = Some(clamped);
    }

    let canon_home = dunce::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut validated_roots = Vec::with_capacity(profile.roots.len() + 1);
    let mut warnings = Vec::new();

    for root in &profile.roots {
        let expanded = expand_tilde_only(&root.path, &canon_home)?;
        if let Ok(meta) = fs::symlink_metadata(&expanded)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing symlink as profile root: {} ({})",
                root.path,
                expanded.display()
            );
        }
        let canon = match dunce::canonicalize(&expanded) {
            Ok(c) => c,
            Err(e) => {
                if root.optional {
                    warnings.push(format!(
                        "optional root missing or unreadable, skipping: {} ({e})",
                        root.path
                    ));
                    continue;
                }
                return Err(e).with_context(|| {
                    format!(
                        "required profile root does not exist or cannot be canonicalized: {}",
                        root.path
                    )
                });
            }
        };
        if !is_dir_ok(&canon) {
            bail!(
                "profile root is not an accessible directory: {}",
                canon.display()
            );
        }
        if is_forbidden_root_prefix(&canon, &canon_home) {
            bail!("forbidden profile root prefix: {}", canon.display());
        }
        if is_os_sensitive_abs(&canon, &canon_home) {
            bail!(
                "refusing sensitive OS path as profile root: {}",
                canon.display()
            );
        }
        let (dev, fs_class, fs_type) = stat_fs(&canon)?;
        if fs_class != FsClass::Local {
            bail!(
                "refusing non-local filesystem {:?} ({fs_type}) for profile root: {}",
                fs_class,
                canon.display()
            );
        }
        validated_roots.push(ValidatedRoot {
            raw_path: root.path.clone(),
            canon_path: canon,
            exclude: root.exclude.clone(),
            optional: root.optional,
            dev,
            fs_type,
            is_anchor: false,
        });
    }

    let mut anchor_canon: Option<PathBuf> = None;
    if let Some(ref anchor_raw) = profile.anchor {
        let expanded = expand_tilde_only(anchor_raw, &canon_home)?;
        if let Ok(meta) = fs::symlink_metadata(&expanded)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing symlink as profile anchor: {} ({})",
                anchor_raw,
                expanded.display()
            );
        }
        let canon = dunce::canonicalize(&expanded).with_context(|| {
            format!("profile anchor does not exist or cannot be canonicalized: {anchor_raw}")
        })?;
        if !is_dir_ok(&canon) {
            bail!(
                "profile anchor is not an accessible directory: {}",
                canon.display()
            );
        }
        if is_forbidden_root_prefix(&canon, &canon_home) {
            bail!("forbidden profile anchor prefix: {}", canon.display());
        }
        if is_os_sensitive_abs(&canon, &canon_home) {
            bail!(
                "refusing sensitive OS path as profile anchor: {}",
                canon.display()
            );
        }
        let (dev, fs_class, fs_type) = stat_fs(&canon)?;
        if fs_class != FsClass::Local {
            bail!(
                "refusing non-local filesystem {:?} ({fs_type}) for profile anchor: {}",
                fs_class,
                canon.display()
            );
        }
        if let Some(existing) = validated_roots.iter_mut().find(|r| r.canon_path == canon) {
            existing.is_anchor = true;
        } else {
            validated_roots.push(ValidatedRoot {
                raw_path: anchor_raw.clone(),
                canon_path: canon.clone(),
                exclude: Vec::new(),
                optional: false,
                dev,
                fs_type,
                is_anchor: true,
            });
        }
        anchor_canon = Some(canon);
    }

    if validated_roots.is_empty() {
        bail!("profile resolved to zero active roots");
    }

    // Reject duplicate or nested roots.
    for i in 0..validated_roots.len() {
        for j in (i + 1)..validated_roots.len() {
            let a = &validated_roots[i].canon_path;
            let b = &validated_roots[j].canon_path;
            if a == b || a.starts_with(b) || b.starts_with(a) {
                bail!(
                    "nested or duplicate profile roots are not allowed: {} and {}",
                    a.display(),
                    b.display()
                );
            }
        }
    }

    let fingerprint = compute_profile_fingerprint(&validated_roots, &profile.limits, &anchor_canon);
    Ok(ValidatedProfile {
        name: name.to_string(),
        profile,
        anchor: anchor_canon,
        roots: validated_roots,
        warnings,
        fingerprint,
    })
}

fn compute_profile_fingerprint(
    roots: &[ValidatedRoot],
    limits: &ProfileLimits,
    anchor: &Option<PathBuf>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    let mut sorted: Vec<&ValidatedRoot> = roots.iter().collect();
    sorted.sort_by_key(|r| normalize_path_key(&r.canon_path));
    for r in sorted {
        hasher.update(normalize_path_key(&r.canon_path).as_bytes());
        hasher.update(b"\0");
        let mut ex = r.exclude.clone();
        ex.sort();
        for e in ex {
            hasher.update(e.as_bytes());
            hasher.update(b"\x1f");
        }
        hasher.update(if r.is_anchor { b"1" } else { b"0" });
        hasher.update(b"\n");
    }
    hasher.update(limits.max_files.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(limits.max_file_bytes.to_string().as_bytes());
    hasher.update(b":");
    if let Some(a) = anchor {
        hasher.update(normalize_path_key(a).as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Loads, permission-checks, and validates an OS profile from disk (Linux only).
#[cfg(target_os = "linux")]
pub fn load_profile(name: &str) -> Result<ValidatedProfile> {
    use crate::fs_sec::read_private_owned_file_bounded;

    let path = profile_path(name)?;
    let bytes = read_private_owned_file_bounded(&path, MAX_PROFILE_BYTES)?;
    let raw = String::from_utf8(bytes)
        .with_context(|| format!("profile {} is not valid UTF-8", path.display()))?;
    let doc: OsProfile = toml::from_str(&raw)
        .with_context(|| format!("failed parsing profile TOML {}", path.display()))?;
    let home = current_home_dir().context("failed to determine user home directory")?;
    validate_profile_doc(
        name,
        doc,
        &home,
        |p| {
            let (dev, magic) = stat_path_fs(p)?;
            Ok((dev, fs_class_from_magic(magic), fs_type_name(magic).into()))
        },
        |p| p.is_dir(),
    )
}

#[cfg(not(target_os = "linux"))]
pub fn load_profile(_name: &str) -> Result<ValidatedProfile> {
    bail!("OS profiles are currently supported only on Linux")
}

/// Lists valid `<name>.toml` profile names in `profiles_dir()` (empty if directory does not exist).
pub fn list_profiles() -> Result<Vec<String>> {
    let dir = profiles_dir()?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("failed reading profiles directory {}", dir.display()))?
    {
        let Ok(entry) = entry else { continue };
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else { continue };
        if let Some(stem) = s.strip_suffix(".toml")
            && validate_profile_name(stem).is_ok()
        {
            names.push(stem.to_string());
        }
    }
    names.sort();
    Ok(names)
}

/// Returns the built-in `linux-desktop` profile template TOML.
pub fn preset_linux_desktop_toml(anchor: Option<&str>) -> String {
    let mut out = String::from("version = 1\npreset = \"linux-desktop\"\n");
    if let Some(a) = anchor {
        let escaped = a
            .replace(['\r', '\n'], "")
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        out.push_str(&format!("anchor = \"{escaped}\"\n"));
        out.push_str(
            "# Note: if your anchor repo mirrors system files, consider excluding\n\
             # system-refs/{etc,autostart,applications}/ in its [[root]] block to avoid duplicates.\n",
        );
    }
    out.push_str(
        r#"
[refresh]
mode = "manual"

[limits]
max_files = 25000
max_file_bytes = 524288

[[root]]
path = "/etc"
exclude = ["pki/", "selinux/", "ssl/certs/", "fonts/conf.d/", "*.rpmnew", "*.rpmsave"]

[[root]]
path = "~/.config"
exclude = [
  "Antigravity/",
  "antigravity/",
  "Code/",
  "Code - OSS/",
  "VSCodium/",
  "Cursor/",
  "Windsurf/",
  "google-chrome*/",
  "chromium/",
  "BraveSoftware/",
  "vivaldi/",
  "opera/",
  "microsoft-edge/",
  "discord/",
  "Slack/",
  "Signal/",
  "Element/",
  "JetBrains/",
  "evolution/",
  "goa-1.0/",
  "colab-cli/",
  "pulse/",
]

[[root]]
path = "~/.local/bin"

[[root]]
path = "~/.local/share/applications"
exclude = [
  "mimeinfo.cache",
  # Optional: uncomment to skip Chrome PWA launchers
  # "chrome-*.desktop",
]

[[root]]
path = "~/.local/share/gnome-shell/extensions"
optional = true

[[root]]
path = "/usr/lib/systemd/system"

[[root]]
path = "/usr/lib/systemd/user"

[[root]]
path = "/usr/share/applications"
exclude = ["mimeinfo.cache"]

[[root]]
path = "/usr/share/dbus-1"

[[root]]
path = "/usr/share/polkit-1"

[[root]]
path = "/usr/share/glib-2.0/schemas"

[[root]]
path = "/usr/share/wayland-sessions"

[[root]]
path = "/usr/share/xdg-desktop-portal"
optional = true

# Optional extra roots (uncomment as needed):
# [[root]]
# path = "/usr/lib/udev/rules.d"
# optional = true
#
# [[root]]
# path = "/usr/lib/sysctl.d"
# optional = true
#
# [[root]]
# path = "/usr/lib/tmpfiles.d"
# optional = true
#
# [[root]]
# path = "/usr/lib/environment.d"
# optional = true
#
# [[root]]
# path = "/usr/lib/systemd/system-preset"
# optional = true
#
# [[root]]
# path = "/usr/lib/systemd/user-preset"
# optional = true
#
# [[root]]
# path = "/usr/share/xsessions"
# optional = true
#
# [[root]]
# path = "/usr/share/gnome-shell/extensions"
# optional = true
#
# [[root]]
# path = "~/.config/environment.d"
# optional = true
#
# [[root]]
# path = "~/.local/share/dbus-1"
# optional = true
#
# [[root]]
# path = "~/.local/share/xdg-desktop-portal"
# optional = true
#
# [[root]]
# path = "/var/lib/flatpak/exports/share/applications"
# optional = true
"#,
    );
    out
}

fn save_preset_profile_in_dir(
    dir: &Path,
    name: &str,
    preset: &str,
    anchor: Option<&str>,
) -> Result<PathBuf> {
    validate_profile_name(name)?;
    if preset != "linux-desktop" {
        bail!("unknown OS profile preset '{preset}' (supported: linux-desktop)");
    }
    let path = dir.join(format!("{name}.toml"));
    if fs::symlink_metadata(&path).is_ok() {
        bail!(
            "refusing to overwrite existing OS profile at {}",
            path.display()
        );
    }
    let content = preset_linux_desktop_toml(anchor);
    atomic_write_private(&path, content.as_bytes())?;
    Ok(path)
}

/// Saves a preset profile atomically with `0600` permissions; never overwrites an existing profile.
pub fn save_preset_profile(name: &str, preset: &str, anchor: Option<&str>) -> Result<PathBuf> {
    let dir = profiles_dir()?;
    save_preset_profile_in_dir(&dir, name, preset, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tempdir_outside_tmp() -> tempfile::TempDir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-profile-tmp");
        fs::create_dir_all(&base).unwrap();
        let canon = dunce::canonicalize(&base).unwrap();
        tempfile::tempdir_in(canon).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fs_class_from_magic_rejects_pseudo_volatile_network_and_fuse() {
        use linux_fs::*;
        assert_eq!(fs_class_from_magic(PROC_SUPER_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(SYSFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(DEVPTS_SUPER_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(CGROUP_SUPER_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(CGROUP2_SUPER_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(DEBUGFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(TRACEFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(SECURITYFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(PSTOREFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(BPF_FS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(CONFIGFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(FUSE_CTL_SUPER_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(AUTOFS_SUPER_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(EFIVARFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(HUGETLBFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(MQUEUE_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(NSFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(PIPEFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(SOCKFS_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(SELINUX_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(SMACK_MAGIC), FsClass::Pseudo);
        assert_eq!(fs_class_from_magic(APPARMOR_MAGIC), FsClass::Pseudo);

        assert_eq!(fs_class_from_magic(TMPFS_MAGIC), FsClass::Volatile);

        assert_eq!(fs_class_from_magic(NFS_SUPER_MAGIC), FsClass::Network);
        assert_eq!(fs_class_from_magic(NFSD_MAGIC), FsClass::Network);
        assert_eq!(fs_class_from_magic(SMB_SUPER_MAGIC), FsClass::Network);
        assert_eq!(fs_class_from_magic(CIFS_SUPER_MAGIC), FsClass::Network);
        assert_eq!(fs_class_from_magic(SMB2_SUPER_MAGIC), FsClass::Network);
        assert_eq!(fs_class_from_magic(CEPH_SUPER_MAGIC), FsClass::Network);
        assert_eq!(fs_class_from_magic(V9FS_MAGIC), FsClass::Network);

        assert_eq!(fs_class_from_magic(FUSE_SUPER_MAGIC), FsClass::Fuse);

        assert_eq!(fs_class_from_magic(BTRFS_SUPER_MAGIC), FsClass::Local);
        assert_eq!(fs_class_from_magic(EXT4_SUPER_MAGIC), FsClass::Local);
        assert_eq!(fs_class_from_magic(XFS_SUPER_MAGIC), FsClass::Local);
        assert_eq!(fs_class_from_magic(OVERLAYFS_SUPER_MAGIC), FsClass::Local);
        assert_eq!(fs_class_from_magic(COMPOSEFS_MAGIC), FsClass::Local);
    }

    #[test]
    fn os_hard_denylist_matches_canonical_prefixes_with_injected_home() {
        let home = Path::new("/home/alice");
        assert!(is_os_sensitive_abs(Path::new("/etc/sudoers.d/wheel"), home));
        assert!(is_os_sensitive_abs(
            Path::new("/etc/wireguard/wg0.conf"),
            home
        ));
        assert!(is_os_sensitive_abs(Path::new("/etc/machine-id"), home));
        assert!(is_os_sensitive_abs(Path::new("/root/.bashrc"), home));
        assert!(is_os_sensitive_abs(
            Path::new("/home/alice/.ssh/id_ed25519"),
            home
        ));
        assert!(is_os_sensitive_abs(
            Path::new("/home/alice/.config/google-chrome-beta/Default/Login Data"),
            home
        ));
        assert!(is_os_sensitive_abs(
            Path::new("/home/alice/.config/Bitwarden/data.json"),
            home
        ));
        assert!(is_os_sensitive_abs(
            Path::new("/home/alice/.config/containers/auth.json"),
            home
        ));

        // Benign paths must not match
        assert!(!is_os_sensitive_abs(
            Path::new("/etc/systemd/system/sshd.service"),
            home
        ));
        assert!(!is_os_sensitive_abs(
            Path::new("/home/alice/.config/sway/config"),
            home
        ));
        // Prefix boundary check: /etc/auditd is not /etc/audit
        assert!(!is_os_sensitive_abs(Path::new("/etc/auditd.conf"), home));
    }

    #[test]
    fn profile_root_validation_fails_closed() {
        let tmp = test_tempdir_outside_tmp();
        let home = tmp.path().join("home");
        let dir_a = tmp.path().join("root_a");
        let dir_b = dir_a.join("nested");
        let dir_c = tmp.path().join("root_c");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&dir_c).unwrap();

        let ok_stat = |_: &Path| Ok((42u64, FsClass::Local, "ext4".to_string()));
        let make_doc = |paths: Vec<(&str, bool)>| OsProfile {
            version: 1,
            anchor: None,
            preset: None,
            refresh: RefreshPolicy::default(),
            limits: ProfileLimits::default(),
            roots: paths
                .into_iter()
                .map(|(p, optional)| ProfileRoot {
                    path: p.to_string(),
                    exclude: Vec::new(),
                    optional,
                })
                .collect(),
        };

        // Relative path & tilde escape
        assert!(expand_tilde_only("~//etc", &home).is_err());
        assert!(
            validate_profile_doc(
                "p1",
                make_doc(vec![("etc/systemd", false)]),
                &home,
                ok_stat,
                |p| p.is_dir()
            )
            .is_err()
        );
        // Traversal '..'
        assert!(
            validate_profile_doc(
                "p1",
                make_doc(vec![("/etc/../usr", false)]),
                &home,
                ok_stat,
                |p| p.is_dir()
            )
            .is_err()
        );
        // Forbidden prefixes
        assert!(is_forbidden_root_prefix(Path::new("/"), &home));
        assert!(is_forbidden_root_prefix(&home, &home));
        assert!(is_forbidden_root_prefix(Path::new("/proc/self"), &home));
        assert!(is_forbidden_root_prefix(Path::new("/run/user/1000"), &home));
        assert!(is_forbidden_root_prefix(Path::new("/tmp/foo"), &home));

        // Exact $HOME rejected via validate_profile_doc
        assert!(
            validate_profile_doc("p1", make_doc(vec![("~", false)]), &home, ok_stat, |p| p
                .is_dir())
            .is_err()
        );

        // Nested roots rejected
        assert!(
            validate_profile_doc(
                "p1",
                make_doc(vec![
                    (dir_a.to_str().unwrap(), false),
                    (dir_b.to_str().unwrap(), false),
                ]),
                &home,
                ok_stat,
                |p| p.is_dir(),
            )
            .is_err()
        );

        // Symlink root rejected
        #[cfg(unix)]
        {
            let link = tmp.path().join("link_root");
            std::os::unix::fs::symlink(&dir_c, &link).unwrap();
            assert!(
                validate_profile_doc(
                    "p1",
                    make_doc(vec![(link.to_str().unwrap(), false)]),
                    &home,
                    ok_stat,
                    |p| p.is_dir(),
                )
                .is_err()
            );
        }

        // Required missing fails; optional missing succeeds with warning
        let missing = tmp.path().join("does_not_exist");
        assert!(
            validate_profile_doc(
                "p1",
                make_doc(vec![(missing.to_str().unwrap(), false)]),
                &home,
                ok_stat,
                |p| p.is_dir(),
            )
            .is_err()
        );
        let validated = validate_profile_doc(
            "p1",
            make_doc(vec![
                (dir_c.to_str().unwrap(), false),
                (missing.to_str().unwrap(), true),
            ]),
            &home,
            ok_stat,
            |p| p.is_dir(),
        )
        .unwrap();
        assert_eq!(validated.roots.len(), 1);
        assert_eq!(validated.warnings.len(), 1);
    }

    #[test]
    fn profile_toml_rejects_unknown_fields_group_writable_and_symlink() {
        let bad_toml = "version = 1\nunknown_field = true\n[[root]]\npath = \"/etc\"\n";
        assert!(toml::from_str::<OsProfile>(bad_toml).is_err());

        #[cfg(unix)]
        {
            use crate::fs_sec::check_private_owned_file;
            use std::os::unix::fs::PermissionsExt;

            let tmp = test_tempdir_outside_tmp();
            let f = tmp.path().join("p.toml");
            fs::write(&f, "version = 1\n[[root]]\npath = \"/etc\"\n").unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o664)).unwrap();
            assert!(check_private_owned_file(&f, MAX_PROFILE_BYTES).is_err());

            let link = tmp.path().join("link.toml");
            std::os::unix::fs::symlink(&f, &link).unwrap();
            assert!(check_private_owned_file(&link, MAX_PROFILE_BYTES).is_err());
        }
    }

    #[test]
    fn entry_dev_matches_is_per_root() {
        assert!(entry_dev_matches(100, 100));
        assert!(!entry_dev_matches(101, 100));
    }

    #[test]
    fn preset_linux_desktop_parses_cleanly() {
        let raw = preset_linux_desktop_toml(Some("~/Dev/dotfiles"));
        let parsed: OsProfile = toml::from_str(&raw).expect("preset TOML must parse cleanly");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.preset.as_deref(), Some("linux-desktop"));
        assert_eq!(parsed.anchor.as_deref(), Some("~/Dev/dotfiles"));
        assert!(parsed.roots.len() >= 12);
    }

    #[cfg(unix)]
    #[test]
    fn save_preset_profile_never_overwrites_and_sets_0600() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = test_tempdir_outside_tmp();
        let dir = tmp.path().join("profiles");
        let path = save_preset_profile_in_dir(&dir, "workstation", "linux-desktop", None).unwrap();
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Second call must refuse to overwrite
        assert!(save_preset_profile_in_dir(&dir, "workstation", "linux-desktop", None).is_err());
        // Reject invalid name and unknown preset
        assert!(save_preset_profile_in_dir(&dir, "bad name", "linux-desktop", None).is_err());
        assert!(save_preset_profile_in_dir(&dir, "valid1", "unknown-preset", None).is_err());
    }
}

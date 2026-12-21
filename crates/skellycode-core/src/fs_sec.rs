//! Owner-only filesystem permissions (`0700` dirs, `0600` files on Unix; owner-only ACLs on Windows)
//! and symlink-safe atomic private writes without TOCTOU permission windows.

use anyhow::{Context, Result, bail};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use ulid::Ulid;

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Ensures `dir` exists as a real directory (not a symlink) owned by the current user with `0700` mode.
pub fn ensure_private_owned_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to use symlink as private directory: {}",
                    dir.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "expected directory at {}, found non-directory",
                    dir.display()
                );
            }
            let euid = current_euid();
            if meta.uid() != euid {
                bail!(
                    "refusing to use directory {} owned by uid {} (expected uid {euid})",
                    dir.display(),
                    meta.uid()
                );
            }
            if (meta.mode() & 0o077) != 0 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| {
                    format!("failed setting 0700 permissions on {}", dir.display())
                })?;
            }
            return Ok(());
        }
        if let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| {
                    format!("failed creating parent directory {}", parent.display())
                })?;
        }
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed creating private directory {}", dir.display())
                });
            }
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != current_euid() {
            bail!(
                "private directory verification failed for {}",
                dir.display()
            );
        }
        if (meta.mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
        harden_windows_acl(dir);
        Ok(())
    }
}

/// Creates a private directory hierarchy with owner-only `0700` permissions on the leaf directory.
pub fn create_dir_all_private(dir: &Path) -> Result<()> {
    ensure_private_owned_dir(dir)
}

/// Tightens an existing file to `0600` (owner read/write only) on Unix; best-effort owner ACL on Windows.
pub fn harden_file_mode_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.is_file()
            && (meta.permissions().mode() & 0o077) != 0
        {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    {
        if path.is_file() {
            harden_windows_acl(path);
        }
    }
}

fn open_regular_no_follow(path: &Path) -> Result<(fs::File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed stating {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing to read non-regular or symlink file: {}",
                path.display()
            );
        }
    }
    let file = opts.open(path).with_context(|| {
        format!(
            "failed opening {} without following symlinks",
            path.display()
        )
    })?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed fstat on {}", path.display()))?;
    if !meta.is_file() {
        bail!("refusing to read non-regular file: {}", path.display());
    }
    Ok((file, meta))
}

/// Reads a regular, non-symlink file into memory up to `max_bytes` without TOCTOU symlink/FIFO races.
pub fn read_bounded_no_follow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let (file, meta) = open_regular_no_follow(path)?;
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    let cap = (meta.len().min(max_bytes) as usize).min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "file {} grew beyond maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

/// Reads at most `max_bytes` from a regular, non-symlink file without blocking on FIFOs or special files.
pub fn read_prefix_no_follow(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let (file, meta) = open_regular_no_follow(path)?;
    let cap = (meta.len().min(max_bytes as u64) as usize).min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading prefix of {}", path.display()))?;
    Ok(buf)
}

/// Opens a regular non-symlink file, verifies ownership and non-group/world-writable mode via `fstat`
/// on the opened descriptor (zero TOCTOU gap), and reads up to `max_bytes`.
pub fn read_private_owned_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let (file, meta) = open_regular_no_follow(path)?;
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = current_euid();
        if meta.uid() != euid {
            bail!(
                "refusing file {} owned by uid {} (expected uid {euid})",
                path.display(),
                meta.uid()
            );
        }
        let mode = meta.mode();
        if (mode & 0o022) != 0 {
            bail!(
                "refusing group- or world-writable file {} (mode {:04o})",
                path.display(),
                mode & 0o777
            );
        }
    }
    let cap = (meta.len().min(max_bytes) as usize).min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "file {} grew beyond maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

/// Read-only verification that `path` is a regular, non-symlink file within `max_bytes`,
/// owned by the current effective UID and not writable by group or others on Unix.
pub fn check_private_owned_file(path: &Path, max_bytes: u64) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("failed stating {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlink file: {}", path.display());
    }
    if !meta.is_file() {
        bail!(
            "expected regular file, found non-regular: {}",
            path.display()
        );
    }
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = current_euid();
        if meta.uid() != euid {
            bail!(
                "refusing file {} owned by uid {} (expected uid {euid})",
                path.display(),
                meta.uid()
            );
        }
        let mode = meta.mode();
        if (mode & 0o022) != 0 {
            bail!(
                "refusing group- or world-writable file {} (mode {:04o})",
                path.display(),
                mode & 0o777
            );
        }
    }
    Ok(())
}

/// UTF-8 variant of `read_bounded_no_follow`.
pub fn read_to_string_bounded_no_follow(path: &Path, max_bytes: u64) -> Result<String> {
    let bytes = read_bounded_no_follow(path, max_bytes)?;
    String::from_utf8(bytes).with_context(|| format!("file {} is not valid UTF-8", path.display()))
}

/// Atomically writes `bytes` to `path` with optional `0600` owner-only permissions.
pub fn atomic_write(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if private {
            create_dir_all_private(parent)?;
        } else {
            fs::create_dir_all(parent)?;
        }
    }
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{fname}.{}.tmp", Ulid::generate()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("failed creating temp file {}", tmp.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("failed writing temp file {}", tmp.display()));
    }
    drop(file);
    #[cfg(not(unix))]
    if private {
        harden_file_mode_private(&tmp);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("failed renaming temp file into {}", path.display()));
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` with `0600` permissions from file creation (zero TOCTOU window).
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write(path, bytes, true)
}

/// Atomically writes `bytes` to `path` while preserving restrictive existing Unix file modes (e.g. `0600`),
/// defaulting to `0600` when creating a new file.
pub fn atomic_write_preserving_mode(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    let existing_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    };
    #[cfg(unix)]
    let mode = existing_mode.unwrap_or(0o600);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let tmp = path.with_file_name(format!(".{fname}.{}.tmp", Ulid::generate()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(mode);
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("failed creating temp file {}", tmp.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        if let Err(e) = file.write_all(bytes) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("failed writing temp file {}", tmp.display()));
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e)
                .with_context(|| format!("failed renaming temp file into {}", path.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        atomic_write_private(path, bytes)
    }
}

/// Enforces `0700` on the DB directory and `0600` on `graph.db`, `graph.db-wal`, `graph.db-shm`, and `index.lock`.
pub fn harden_sqlite_permissions(db_path: &Path) {
    if let Some(parent) = db_path.parent() {
        let _ = ensure_private_owned_dir(parent);
        harden_file_mode_private(&parent.join("index.lock"));
    }
    harden_file_mode_private(db_path);
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    harden_file_mode_private(Path::new(&wal));
    let mut shm = db_path.as_os_str().to_os_string();
    shm.push("-shm");
    harden_file_mode_private(Path::new(&shm));
}

#[cfg(windows)]
fn harden_windows_acl(path: &Path) {
    if let Ok(user) = std::env::var("USERNAME") {
        let grant = if path.is_dir() {
            format!("{user}:(OI)(CI)F")
        } else {
            format!("{user}:F")
        };
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .output();
    }
}

#[cfg(all(not(unix), not(windows)))]
fn harden_windows_acl(_path: &Path) {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn enforces_0700_dirs_and_0600_files_and_rejects_symlink_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let priv_dir = tmp.path().join("priv_dir");
        create_dir_all_private(&priv_dir).unwrap();
        assert_eq!(
            fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let f = priv_dir.join("secret.txt");
        atomic_write_private(&f, b"top-secret").unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link = tmp.path().join("link_dir");
        std::os::unix::fs::symlink(&priv_dir, &link).unwrap();
        assert!(ensure_private_owned_dir(&link).is_err());

        let link_file = priv_dir.join("link.txt");
        std::os::unix::fs::symlink(&f, &link_file).unwrap();
        assert!(read_bounded_no_follow(&link_file, 1024).is_err());
        assert_eq!(read_bounded_no_follow(&f, 1024).unwrap(), b"top-secret");
        assert!(read_bounded_no_follow(&f, 4).is_err());

        atomic_write_preserving_mode(&f, b"updated").unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn read_prefix_no_follow_caps_bytes_and_never_blocks_on_fifo() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("script.sh");
        fs::write(&reg, b"#!/usr/bin/env bash\necho hello world\n").unwrap();

        let pref = read_prefix_no_follow(&reg, 19).unwrap();
        assert_eq!(pref, b"#!/usr/bin/env bash");

        let fifo = tmp.path().join("pipe.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed");

        assert!(read_prefix_no_follow(&fifo, 64).is_err());
        assert!(read_bounded_no_follow(&fifo, 64).is_err());
    }

    #[test]
    fn check_private_owned_file_rejects_symlink_oversize_and_group_writable() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_file = tmp.path().join("profile.toml");
        atomic_write_private(&ok_file, b"version = 1\n").unwrap();
        check_private_owned_file(&ok_file, 64).unwrap();

        // Reject oversize
        assert!(check_private_owned_file(&ok_file, 4).is_err());

        // Reject symlink
        let link = tmp.path().join("link.toml");
        std::os::unix::fs::symlink(&ok_file, &link).unwrap();
        assert!(check_private_owned_file(&link, 1024).is_err());

        // Reject group-writable (0620) and world-writable (0602), without modifying mode
        fs::set_permissions(&ok_file, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(check_private_owned_file(&ok_file, 1024).is_err());
        assert_eq!(
            fs::symlink_metadata(&ok_file).unwrap().permissions().mode() & 0o777,
            0o620
        );

        fs::set_permissions(&ok_file, fs::Permissions::from_mode(0o602)).unwrap();
        assert!(check_private_owned_file(&ok_file, 1024).is_err());
    }
}

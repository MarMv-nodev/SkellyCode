//! Owner-only filesystem permissions (`0700` dirs, `0600` files on Unix; owner-only ACLs on Windows)
//! and symlink-safe atomic private writes without TOCTOU permission windows.

use anyhow::{Context, Result};
#[cfg(unix)]
use anyhow::bail;
use std::fs::{self, OpenOptions};
use std::io::Write;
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
                bail!("refusing to use symlink as private directory: {}", dir.display());
            }
            if !meta.is_dir() {
                bail!("expected directory at {}, found non-directory", dir.display());
            }
            let euid = current_euid();
            if meta.uid() != euid {
                bail!(
                    "refusing to use directory {} owned by uid {} (expected uid {euid})",
                    dir.display(), meta.uid()
                );
            }
            if (meta.mode() & 0o077) != 0 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("failed setting 0700 permissions on {}", dir.display()))?;
            }
            return Ok(());
        }
        if let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)
                .with_context(|| format!("failed creating parent directory {}", parent.display()))?;
        }
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("failed creating private directory {}", dir.display())),
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != current_euid() {
            bail!("private directory verification failed for {}", dir.display());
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

/// Atomically writes `bytes` to `path` with `0600` permissions from file creation (zero TOCTOU window).
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_dir_all_private(parent)?;
    }
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{fname}.{}.tmp", Ulid::generate()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).with_context(|| format!("failed creating private temp file {}", tmp.display()))?;
    if let Err(e) = file.write_all(bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("failed writing private temp file {}", tmp.display()));
    }
    drop(file);
    harden_file_mode_private(&tmp);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("failed renaming temp file into {}", path.display()));
    }
    Ok(())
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
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn enforces_0700_dirs_and_0600_files_and_rejects_symlink_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let priv_dir = tmp.path().join("priv_dir");
        create_dir_all_private(&priv_dir).unwrap();
        assert_eq!(fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777, 0o700);

        let f = priv_dir.join("secret.txt");
        atomic_write_private(&f, b"top-secret").unwrap();
        assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);

        let link = tmp.path().join("link_dir");
        std::os::unix::fs::symlink(&priv_dir, &link).unwrap();
        assert!(ensure_private_owned_dir(&link).is_err());
    }
}

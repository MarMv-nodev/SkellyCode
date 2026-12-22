//! Explicit, opt-in runtime snapshot storage for `VfsMode::OsProfile`.
//!
//! Security invariants:
//! - Closed slot enum (`SnapshotKind`): no arbitrary filenames or path traversal.
//! - Private cache storage under `<worktree_cache_dir>/snapshots/<kind>.snapshot`
//!   (`0700` directory via `ensure_private_owned_dir`, `0600` atomic writes via `atomic_write_private`).
//! - Strict `MAX_SNAPSHOT_BYTES` (2 MiB) cap on both file and stdin reads.
//! - File reads use `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` via `fs_sec` (rejects symlinks and FIFOs).
//! - SkellyCode NEVER executes OS commands; it only ingests user-exported text.

use crate::fs_sec::{
    atomic_write_private, ensure_private_owned_dir, read_to_string_bounded_no_follow,
};
use crate::identity::ProjectPaths;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::UNIX_EPOCH;

/// Strict upper bound for raw or normalized runtime snapshot text (2 MiB).
pub const MAX_SNAPSHOT_BYTES: u64 = 2 * 1024 * 1024;

/// Closed set of supported runtime snapshot slots (prevents arbitrary filenames / path traversal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotKind {
    SystemdSystemUnits,
    SystemdUserUnits,
    GnomeExtensions,
    Packages,
    Dconf,
}

impl SnapshotKind {
    pub const ALL: [Self; 5] = [
        Self::SystemdSystemUnits,
        Self::SystemdUserUnits,
        Self::GnomeExtensions,
        Self::Packages,
        Self::Dconf,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemdSystemUnits => "systemd-system-units",
            Self::SystemdUserUnits => "systemd-user-units",
            Self::GnomeExtensions => "gnome-extensions",
            Self::Packages => "packages",
            Self::Dconf => "dconf",
        }
    }

    pub fn filename(self) -> String {
        format!("{}.snapshot", self.as_str())
    }

    pub fn virtual_path(self) -> String {
        format!("snapshot/{}", self.as_str())
    }

    pub fn from_virtual_path(rel_path: &str) -> Option<Self> {
        let rest = rel_path.strip_prefix("snapshot/")?;
        rest.parse().ok()
    }
}

impl fmt::Display for SnapshotKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SnapshotKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim() {
            "systemd-system-units" => Ok(Self::SystemdSystemUnits),
            "systemd-user-units" => Ok(Self::SystemdUserUnits),
            "gnome-extensions" => Ok(Self::GnomeExtensions),
            "packages" => Ok(Self::Packages),
            "dconf" => Ok(Self::Dconf),
            other => bail!(
                "unknown snapshot kind '{other}' (expected one of: systemd-system-units, systemd-user-units, gnome-extensions, packages, dconf)"
            ),
        }
    }
}

/// Lightweight metadata stored in `meta["profile_snapshots"]` for read-only reporting (`doctor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetaEntry {
    pub kind: String,
    pub mtime_secs: i64,
    pub items: usize,
}

/// Returns the private snapshots directory inside a profile's worktree cache.
pub fn snapshots_dir(paths: &ProjectPaths) -> PathBuf {
    paths.worktree_cache_dir.join("snapshots")
}

/// Returns the fixed closed-slot path for a given snapshot kind.
pub fn snapshot_path(paths: &ProjectPaths, kind: SnapshotKind) -> PathBuf {
    snapshots_dir(paths).join(kind.filename())
}

/// Reads UTF-8 snapshot text from any `Read` source with a strict `MAX_SNAPSHOT_BYTES` cap.
pub fn read_snapshot_reader_bounded<R: Read>(reader: R, label: &str) -> Result<String> {
    let mut buf = Vec::new();
    reader
        .take(MAX_SNAPSHOT_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading snapshot input from {label}"))?;
    if buf.len() as u64 > MAX_SNAPSHOT_BYTES {
        bail!(
            "snapshot input from {label} exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)"
        );
    }
    String::from_utf8(buf)
        .with_context(|| format!("snapshot input from {label} is not valid UTF-8"))
}

/// Reads snapshot text from stdin (`"-"`) or from a regular non-symlink file path, enforcing `MAX_SNAPSHOT_BYTES`.
pub fn read_snapshot_input_bounded(from: &str) -> Result<String> {
    if from == "-" {
        read_snapshot_reader_bounded(std::io::stdin().lock(), "stdin")
    } else {
        read_to_string_bounded_no_follow(Path::new(from), MAX_SNAPSHOT_BYTES)
    }
}

/// Atomically writes already-normalized snapshot text to `<worktree_cache_dir>/snapshots/<kind>.snapshot`
/// with `0700` directory and `0600` file permissions, rejecting symlinks.
pub fn write_snapshot_private(
    paths: &ProjectPaths,
    kind: SnapshotKind,
    normalized_content: &str,
) -> Result<PathBuf> {
    if normalized_content.len() as u64 > MAX_SNAPSHOT_BYTES {
        bail!(
            "normalized snapshot '{}' exceeds maximum allowed size ({} > {} bytes)",
            kind,
            normalized_content.len(),
            MAX_SNAPSHOT_BYTES
        );
    }
    let dir = snapshots_dir(paths);
    ensure_private_owned_dir(&dir)?;
    let target = dir.join(kind.filename());
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlink snapshot target: {}",
            target.display()
        );
    }
    atomic_write_private(&target, normalized_content.as_bytes())?;
    Ok(target)
}

/// Verifies an existing `snapshots/` directory is a real directory (not a symlink) owned by the current user on Unix.
/// Returns `Ok(false)` if the directory does not exist yet.
fn check_snapshots_dir_existing(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("failed stating {}", dir.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "refusing non-directory or symlink snapshots dir: {}",
                    dir.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let euid = unsafe { libc::geteuid() };
                if meta.uid() != euid {
                    bail!(
                        "refusing snapshots dir {} owned by uid {} (expected uid {euid})",
                        dir.display(),
                        meta.uid()
                    );
                }
            }
            Ok(true)
        }
    }
}

/// Deletes a single snapshot slot if present. Returns `true` if a file was removed.
pub fn delete_snapshot(paths: &ProjectPaths, kind: SnapshotKind) -> Result<bool> {
    let dir = snapshots_dir(paths);
    if !check_snapshots_dir_existing(&dir)? {
        return Ok(false);
    }
    let target = dir.join(kind.filename());
    match fs::remove_file(&target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("failed removing snapshot {}", target.display())),
    }
}

/// Deletes all known snapshot slots under `<worktree_cache_dir>/snapshots/`.
pub fn clear_all_snapshots(paths: &ProjectPaths) -> Result<Vec<SnapshotKind>> {
    let mut removed = Vec::new();
    for kind in SnapshotKind::ALL {
        if delete_snapshot(paths, kind)? {
            removed.push(kind);
        }
    }
    Ok(removed)
}

/// Lists existing closed-slot snapshot regular files (read-only, never follows symlinks).
/// Returns `(kind, path, size_bytes, mtime_secs)` in canonical `SnapshotKind::ALL` order.
pub fn list_snapshot_files(paths: &ProjectPaths) -> Result<Vec<(SnapshotKind, PathBuf, u64, i64)>> {
    let dir = snapshots_dir(paths);
    if !check_snapshots_dir_existing(&dir)? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for kind in SnapshotKind::ALL {
        let p = dir.join(kind.filename());
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_SNAPSHOT_BYTES {
            continue;
        }
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push((kind, p, meta.len(), mtime_secs));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths(dir: &Path) -> ProjectPaths {
        ProjectPaths {
            cache_root: dir.join("cache"),
            project_cache_dir: dir.join("cache/p"),
            blobs_dir: dir.join("cache/b"),
            worktree_cache_dir: dir.join("cache/w"),
            db_path: dir.join("cache/w/graph.db"),
            data_dir: dir.join("data"),
            backups_dir: dir.join("backups"),
        }
    }

    #[test]
    fn snapshot_kind_is_closed_and_rejects_traversal() {
        for kind in SnapshotKind::ALL {
            assert_eq!(kind.as_str().parse::<SnapshotKind>().unwrap(), kind);
            assert_eq!(
                SnapshotKind::from_virtual_path(&kind.virtual_path()),
                Some(kind)
            );
        }
        for bad in ["../etc/passwd", "foo/bar", "systemd", "", "dconf.snapshot"] {
            assert!(bad.parse::<SnapshotKind>().is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn bounded_reader_rejects_oversize_input() {
        let over = vec![b'a'; (MAX_SNAPSHOT_BYTES as usize) + 1];
        let err = read_snapshot_reader_bounded(&over[..], "stdin").unwrap_err();
        assert!(err.to_string().contains("exceeds maximum allowed size"));

        let exact = vec![b'a'; MAX_SNAPSHOT_BYTES as usize];
        let ok = read_snapshot_reader_bounded(&exact[..], "stdin").unwrap();
        assert_eq!(ok.len(), MAX_SNAPSHOT_BYTES as usize);

        let tmp = tempfile::tempdir().unwrap();
        let big_file = tmp.path().join("big.txt");
        fs::write(&big_file, &over).unwrap();
        assert!(read_snapshot_input_bounded(big_file.to_str().unwrap()).is_err());

        let paths = test_paths(tmp.path());
        let big_str = "a".repeat((MAX_SNAPSHOT_BYTES as usize) + 1);
        assert!(write_snapshot_private(&paths, SnapshotKind::Packages, &big_str).is_err());
    }

    #[test]
    fn write_list_and_clear_snapshots_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());

        let p = write_snapshot_private(
            &paths,
            SnapshotKind::SystemdSystemUnits,
            "sshd.service enabled\n",
        )
        .unwrap();
        assert!(p.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(snapshots_dir(&paths))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let listed = list_snapshot_files(&paths).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, SnapshotKind::SystemdSystemUnits);

        assert!(delete_snapshot(&paths, SnapshotKind::SystemdSystemUnits).unwrap());
        assert!(!delete_snapshot(&paths, SnapshotKind::SystemdSystemUnits).unwrap());
        assert!(list_snapshot_files(&paths).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_input_and_symlink_snapshot_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real.txt");
        fs::write(&real, "sshd.service enabled\n").unwrap();
        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(read_snapshot_input_bounded(link.to_str().unwrap()).is_err());

        let paths = test_paths(tmp.path());
        fs::create_dir_all(&paths.worktree_cache_dir).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, snapshots_dir(&paths)).unwrap();

        assert!(write_snapshot_private(&paths, SnapshotKind::Dconf, "[org/gnome]\n").is_err());
        assert!(list_snapshot_files(&paths).is_err());
        assert!(delete_snapshot(&paths, SnapshotKind::Dconf).is_err());

        // Also reject a symlink target leaf inside a real snapshots dir
        fs::remove_file(snapshots_dir(&paths)).unwrap();
        ensure_private_owned_dir(&snapshots_dir(&paths)).unwrap();
        std::os::unix::fs::symlink(&real, snapshot_path(&paths, SnapshotKind::Dconf)).unwrap();
        assert!(write_snapshot_private(&paths, SnapshotKind::Dconf, "[org/gnome]\n").is_err());
    }
}

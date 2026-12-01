use crate::ops;
use crate::setup::{Harness, resolve_harness_paths, resolve_write_target};
use anyhow::Result;
use codeatlas_core::{
    AtlasStore, base_cache_dir, default_vault_dir, detect_active_mode, detect_unsafe_sqlite_fs,
    is_code_workspace, resolve_project_identity, resolve_project_paths, vault_status,
};
use std::fs;
use std::path::Path;

/// Strictly read-only diagnostic check: NEVER mutates files, configs, or permissions.
pub fn run_doctor(root: Option<&Path>) -> Result<String> {
    let mut lines = Vec::new();
    lines.push(format!("CODEATLAS DOCTOR v{} (read-only)", env!("CARGO_PKG_VERSION")));

    // 1. Binary check
    if let Ok(exe) = std::env::current_exe() {
        lines.push(format!("[OK]   binary: {}", exe.display()));
    } else {
        lines.push("[WARN] binary: could not resolve current executable path".to_string());
    }

    // 2. Cache filesystem check (statfs guard)
    match base_cache_dir() {
        Ok(cache) => {
            if let Some(fs_kind) = detect_unsafe_sqlite_fs(&cache) {
                lines.push(format!(
                    "[WARN] cache fs: {} is on {fs_kind} (auto-relocates SQLite WAL to local /tmp)",
                    cache.display()
                ));
            } else {
                lines.push(format!("[OK]   cache fs: {} (local-safe)", cache.display()));
            }
        }
        Err(e) => lines.push(format!("[FAIL] cache dir: {e}")),
    }

    // 3. Workspace check (strictly read-only: only inspects existing DB if present)
    if let Ok(target) = ops::resolve_root(root) {
        if !is_code_workspace(&target) {
            lines.push(format!(
                "[INFO] workspace: {} is not a code project (CodeAtlas stays silent)",
                target.display()
            ));
        } else if let Ok(identity) = resolve_project_identity(&target) {
            lines.push(format!(
                "[OK]   project_id: {} (source={}, shallow={})",
                identity.project_id, identity.identity_source, identity.is_shallow
            ));
            if let Ok(paths) = resolve_project_paths(&identity) {
                let mode = detect_active_mode(&paths);
                lines.push(format!("[OK]   mode: {}", mode.as_str()));
                if paths.db_path.exists() {
                    match AtlasStore::open(&paths.db_path) {
                        Ok(store) => {
                            let jm = store.journal_mode().unwrap_or_else(|_| "unknown".into());
                            let fc = store.file_count().unwrap_or(0);
                            lines.push(format!(
                                "[OK]   index db: {} (journal={}, {} files)",
                                paths.db_path.display(),
                                jm,
                                fc
                            ));
                        }
                        Err(e) => lines.push(format!(
                            "[FAIL] index db unreadable ({e}); fix: remove {} and run `codeatlas index`",
                            paths.db_path.display()
                        )),
                    }
                } else {
                    lines.push(format!(
                        "[INFO] index db: not yet built; run `codeatlas index` (target: {})",
                        paths.db_path.display()
                    ));
                }
            }
        }
    }

    // 3b. Personal Vault status (read-only)
    if let Ok(vdir) = default_vault_dir() {
        if let Ok(st) = vault_status(&vdir) {
            if st.initialized {
                lines.push(format!(
                    "[OK]   vault: {} (remote={}, projects={}, dirty={})",
                    st.vault_dir.display(),
                    st.remote_url.as_deref().unwrap_or("none"),
                    st.project_count,
                    st.dirty
                ));
            } else {
                lines.push("[INFO] vault: not configured (optional multi-PC sync: `codeatlas vault init <private-repo>`)".to_string());
            }
        }
    }

    // 4. Harness wiring check (read-only)
    for harness in [Harness::Antigravity, Harness::Codex, Harness::Claude, Harness::Pi] {
        let Ok(hp) = resolve_harness_paths(harness) else {
            continue;
        };
        let cfg = resolve_write_target(&hp.config_file);
        if cfg.exists() {
            let valid = fs::read_to_string(&cfg)
                .ok()
                .map(|raw| {
                    let has_entry = raw.contains("codeatlas");
                    let syntax_ok = if harness == Harness::Codex {
                        raw.parse::<toml_edit::DocumentMut>().is_ok()
                    } else {
                        serde_json::from_str::<serde_json::Value>(&raw).is_ok()
                    };
                    (has_entry, syntax_ok)
                });
            match valid {
                Some((true, true)) => {
                    lines.push(format!(
                        "[OK]   harness/{}: configured at {}",
                        harness.as_str(),
                        cfg.display()
                    ));
                }
                Some((false, true)) => {
                    lines.push(format!(
                        "[INFO] harness/{}: not wired yet (run `codeatlas setup {}`)",
                        harness.as_str(),
                        harness.as_str()
                    ));
                }
                _ => {
                    lines.push(format!(
                        "[FAIL] harness/{}: invalid syntax in {}",
                        harness.as_str(),
                        cfg.display()
                    ));
                }
            }
        } else {
            lines.push(format!(
                "[INFO] harness/{}: not installed (run `codeatlas setup {}`)",
                harness.as_str(),
                harness.as_str()
            ));
        }
    }

    Ok(lines.join("\n"))
}

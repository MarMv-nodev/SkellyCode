use crate::ops;
use crate::setup::{Harness, resolve_harness_paths, resolve_write_target};
use anyhow::Result;
use codeatlas_core::{
    AtlasStore, base_cache_dir, default_vault_dir, detect_active_mode, detect_unsafe_sqlite_fs,
    is_code_workspace, resolve_project_identity, resolve_project_paths, vault_status,
};
use std::{fs, path::Path};

/// Strictly read-only diagnostic check: NEVER mutates files, configs, or permissions.
pub fn run_doctor(root: Option<&Path>) -> Result<String> {
    let mut out = vec![format!("CODEATLAS DOCTOR v{} (read-only)", env!("CARGO_PKG_VERSION"))];

    match std::env::current_exe() {
        Ok(exe) => out.push(format!("[OK]   binary: {}", exe.display())),
        Err(_) => out.push("[WARN] binary: could not resolve current executable path".into()),
    }

    match base_cache_dir() {
        Ok(c) => out.push(match detect_unsafe_sqlite_fs(&c) {
            Some(fs_kind) => format!("[WARN] cache fs: {} is on {fs_kind} (auto-relocates SQLite WAL to local /tmp)", c.display()),
            None => format!("[OK]   cache fs: {} (local-safe)", c.display()),
        }),
        Err(e) => out.push(format!("[FAIL] cache dir: {e}")),
    }

    if let Ok(target) = ops::resolve_root(root) {
        if !is_code_workspace(&target) {
            out.push(format!("[INFO] workspace: {} is not a code project (CodeAtlas stays silent)", target.display()));
        } else if let Ok(id) = resolve_project_identity(&target) {
            out.push(format!("[OK]   project_id: {} (source={}, shallow={})", id.project_id, id.identity_source, id.is_shallow));
            if let Ok(paths) = resolve_project_paths(&id) {
                out.push(format!("[OK]   mode: {}", detect_active_mode(&paths).as_str()));
                if paths.db_path.exists() {
                    out.push(match AtlasStore::open(&paths.db_path) {
                        Ok(s) => format!(
                            "[OK]   index db: {} (journal={}, {} files)",
                            paths.db_path.display(),
                            s.journal_mode().unwrap_or_else(|_| "unknown".into()),
                            s.file_count().unwrap_or(0)
                        ),
                        Err(e) => format!("[FAIL] index db unreadable ({e}); fix: remove {} and run `codeatlas index`", paths.db_path.display()),
                    });
                } else {
                    out.push(format!("[INFO] index db: not yet built; run `codeatlas index` (target: {})", paths.db_path.display()));
                }
            }
        }
    }

    if let Ok(vdir) = default_vault_dir()
        && let Ok(st) = vault_status(&vdir)
    {
        out.push(if st.initialized {
            format!(
                "[OK]   vault: {} (remote={}, projects={}, dirty={})",
                st.vault_dir.display(), st.remote_url.as_deref().unwrap_or("none"), st.project_count, st.dirty
            )
        } else {
            "[INFO] vault: not configured (optional multi-PC sync: `codeatlas vault init <private-repo>`)".into()
        });
    }

    for h in Harness::all() {
        let Ok(hp) = resolve_harness_paths(h) else { continue };
        let cfg = resolve_write_target(&hp.config_file);
        let name = h.as_str();
        if !cfg.exists() {
            out.push(format!("[INFO] harness/{name}: not installed (run `codeatlas setup {name}`)"));
            continue;
        }
        let check = fs::read_to_string(&cfg).ok().map(|raw| {
            let ok = if h == Harness::Codex {
                raw.parse::<toml_edit::DocumentMut>().is_ok()
            } else {
                serde_json::from_str::<serde_json::Value>(&raw).is_ok()
            };
            (raw.contains("codeatlas"), ok)
        });
        out.push(match check {
            Some((true, true)) => format!("[OK]   harness/{name}: configured at {}", cfg.display()),
            Some((false, true)) => format!("[INFO] harness/{name}: not wired yet (run `codeatlas setup {name}`)"),
            _ => format!("[FAIL] harness/{name}: invalid syntax in {}", cfg.display()),
        });
    }

    Ok(out.join("\n"))
}

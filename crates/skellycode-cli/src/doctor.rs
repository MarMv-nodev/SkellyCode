use crate::ops;
use crate::setup::{
    Harness, HarnessPaths, resolve_harness_paths, resolve_write_target, strip_jsonc,
};
use anyhow::Result;
use skellycode_core::{
    SkellyStore, VfsMode, base_cache_dir, default_vault_dir, detect_active_mode,
    detect_unsafe_sqlite_fs, is_code_workspace, resolve_project_paths, vault_status,
};
use std::{fs, path::Path};

fn extract_hook_binary(raw_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let cmd = val
        .pointer("/skellycode-refresh/SessionStart/0/command")?
        .as_str()?;
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().map(String::from)
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\'' {
                if rest[out.len()..].starts_with("'\\''") {
                    out.push('\'');
                    for _ in 0..3 {
                        let _ = chars.next();
                    }
                    continue;
                }
                break;
            }
            out.push(c);
        }
        (!out.is_empty()).then_some(out)
    } else {
        trimmed.split_whitespace().next().map(String::from)
    }
}

pub(crate) fn check_harness(hp: &HarnessPaths) -> String {
    let name = hp.harness.as_str();
    let cfg = resolve_write_target(&hp.config_file);
    if !cfg.exists() {
        return format!("[INFO] harness/{name}: not installed (run `skellycode setup {name}`)");
    }
    let check = fs::read_to_string(&cfg).ok().map(|raw| {
        let ok = match hp.harness {
            Harness::Codex => raw.parse::<toml_edit::DocumentMut>().is_ok(),
            Harness::Continue => serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&raw).is_ok(),
            Harness::Zed => serde_json::from_str::<serde_json::Value>(&strip_jsonc(&raw)).is_ok(),
            _ => serde_json::from_str::<serde_json::Value>(&raw).is_ok(),
        };
        (raw.contains("skellycode"), ok)
    });
    match check {
        Some((false, true)) => {
            return format!("[INFO] harness/{name}: not wired yet (run `skellycode setup {name}`)");
        }
        Some((true, true)) => {}
        _ => return format!("[FAIL] harness/{name}: invalid syntax in {}", cfg.display()),
    }

    let mut warnings = Vec::new();
    if let Some(ref sf) = hp.skill_file
        && !resolve_write_target(sf).exists()
    {
        warnings.push("missing SKILL.md".to_string());
    }
    if let Some(ref rf) = hp.rules_file {
        let rt = resolve_write_target(rf);
        let ok = fs::read_to_string(&rt)
            .ok()
            .is_some_and(|s| s.contains("<!-- skellycode:start -->"));
        if !ok {
            warnings.push(format!("missing SkellyCode rule block in {}", rt.display()));
        }
    }
    if let Some(ref hf) = hp.hooks_file {
        let ht = resolve_write_target(hf);
        match fs::read_to_string(&ht) {
            Ok(raw)
                if serde_json::from_str::<serde_json::Value>(&raw).is_ok()
                    && raw.contains("skellycode") =>
            {
                if let Some(bin) = extract_hook_binary(&raw)
                    && !Path::new(&bin).exists()
                {
                    warnings.push(format!("hooks.json binary not found: {bin}"));
                }
            }
            Ok(_) => warnings.push(format!("invalid or unwired hooks.json at {}", ht.display())),
            Err(_) => warnings.push(format!("missing hooks.json at {}", ht.display())),
        }
    }

    if warnings.is_empty() {
        format!("[OK]   harness/{name}: configured at {}", cfg.display())
    } else {
        format!(
            "[WARN] harness/{name}: incomplete ({}) — run `skellycode setup {name}`",
            warnings.join("; ")
        )
    }
}

/// Strictly read-only diagnostic check: NEVER mutates files, configs, or permissions.
pub fn run_doctor(root: Option<&Path>) -> Result<String> {
    let mut out = vec![format!(
        "SKELLYCODE DOCTOR v{} (read-only)",
        env!("CARGO_PKG_VERSION")
    )];

    match std::env::current_exe() {
        Ok(exe) => out.push(format!("[OK]   binary: {}", exe.display())),
        Err(_) => out.push("[WARN] binary: could not resolve current executable path".into()),
    }

    match base_cache_dir() {
        Ok(c) => out.push(match detect_unsafe_sqlite_fs(&c) {
            Some(fs_kind) => format!("[WARN] cache fs: {} is on {fs_kind} (auto-relocates SQLite WAL to private local temp cache)", c.display()),
            None => format!("[OK]   cache fs: {} (local-safe)", c.display()),
        }),
        Err(e) => out.push(format!("[FAIL] cache dir: {e}")),
    }

    if let Ok(target) = ops::resolve_root(root) {
        if !is_code_workspace(&target) {
            out.push(format!(
                "[INFO] workspace: {} is not a code project (SkellyCode stays silent)",
                target.display()
            ));
        } else if let Ok(id) = skellycode_core::resolve_project_identity_read_only(&target) {
            out.push(format!(
                "[OK]   project_id: {} (source={}, shallow={})",
                id.project_id, id.identity_source, id.is_shallow
            ));
            if id.vfs_mode != VfsMode::Standard {
                out.push(format!(
                    "[OK]   sparse-checkout: {} (Git-driven incremental discovery; blind tree walk disabled)",
                    id.vfs_mode.as_str()
                ));
            } else {
                let (w_ok, w_msg) = ops::check_watcher_health(&id.worktree_root);
                out.push(format!(
                    "{} watcher: {w_msg}",
                    if w_ok { "[OK]  " } else { "[WARN]" }
                ));
            }
            if let Ok(paths) = resolve_project_paths(&id) {
                out.push(format!(
                    "[OK]   mode: {}",
                    detect_active_mode(&paths).as_str()
                ));
                if paths.db_path.exists() {
                    out.push(match SkellyStore::open_read_only(&paths.db_path) {
                        Ok(s) => {
                            let notes_str = s.load_indexed_annotations().ok().map(|m| {
                                let stale = m.values().filter(|a| a.stale).count();
                                let active = m.len().saturating_sub(stale);
                                format!(", notes={active} active/{stale} stale")
                            }).unwrap_or_default();
                            format!(
                                "[OK]   index db: {} (journal={}, {} files{notes_str})",
                                paths.db_path.display(),
                                s.journal_mode().unwrap_or_else(|_| "unknown".into()),
                                s.file_count().unwrap_or(0)
                            )
                        }
                        Err(e) => format!("[FAIL] index db unreadable ({e}); fix: remove {} and run `skellycode index`", paths.db_path.display()),
                    });
                } else {
                    out.push(format!(
                        "[INFO] index db: not yet built; run `skellycode index` (target: {})",
                        paths.db_path.display()
                    ));
                }
            }
        }
    }

    if let Ok(vdir) = default_vault_dir()
        && let Ok(st) = vault_status(&vdir)
    {
        out.push(if st.initialized {
            let safe_remote = st.remote_url.as_deref().map(skellycode_core::strip_url_credentials);
            format!(
                "[OK]   vault: {} (remote={}, projects={}, dirty={})",
                st.vault_dir.display(), safe_remote.as_deref().unwrap_or("none"), st.project_count, st.dirty
            )
        } else {
            "[INFO] vault: not configured (optional multi-PC sync: `skellycode vault init <private-repo>`)".into()
        });
    }

    for h in Harness::all() {
        let Ok(hp) = resolve_harness_paths(h) else {
            continue;
        };
        out.push(check_harness(&hp));
    }

    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::{resolve_harness_paths_with_home, run_setup};

    #[test]
    fn doctor_detects_missing_hooks_rules_or_missing_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, backups) = (tmp.path().join("home"), tmp.path().join("backups"));
        let fake_bin = tmp.path().join("skellycode");
        fs::write(&fake_bin, "bin").unwrap();
        let hp = resolve_harness_paths_with_home(Harness::Antigravity, &home);
        run_setup(&hp, fake_bin.to_str().unwrap(), false, &backups).unwrap();
        assert!(check_harness(&hp).starts_with("[OK]"));

        // Removing rules/AGENTS.md must surface [WARN]
        fs::remove_file(hp.rules_file.as_ref().unwrap()).unwrap();
        let w1 = check_harness(&hp);
        assert!(
            w1.starts_with("[WARN]") && w1.contains("rule block"),
            "got: {w1}"
        );

        // Removing the referenced binary must also surface [WARN]
        fs::remove_file(&fake_bin).unwrap();
        let w2 = check_harness(&hp);
        assert!(
            w2.starts_with("[WARN]") && w2.contains("binary not found"),
            "got: {w2}"
        );
    }

    #[test]
    fn doctor_validates_zed_jsonc_and_continue_yaml() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, backups) = (tmp.path().join("home"), tmp.path().join("backups"));

        let zed = resolve_harness_paths_with_home(Harness::Zed, &home);
        fs::create_dir_all(&zed.root_dir).unwrap();
        fs::write(&zed.config_file, "{\n  // comment\n  \"context_servers\": { \"skellycode\": { \"command\": \"skellycode\" } },\n}\n").unwrap();
        assert!(
            check_harness(&zed).starts_with("[OK]"),
            "got: {}",
            check_harness(&zed)
        );

        let cont = resolve_harness_paths_with_home(Harness::Continue, &home);
        run_setup(&cont, "/usr/local/bin/skellycode", false, &backups).unwrap();
        assert!(
            check_harness(&cont).starts_with("[OK]"),
            "got: {}",
            check_harness(&cont)
        );
    }
}

use crate::ops;
use crate::setup::{
    Harness, HarnessPaths, resolve_harness_paths, resolve_write_target, strip_jsonc,
};
use anyhow::Result;
use skellycode_core::{
    SkellyStore, VfsMode, base_cache_dir, is_code_workspace, resolve_project_paths,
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

fn format_profile_snapshots_info(
    name: &str,
    store: Option<&SkellyStore>,
    paths: &skellycode_core::ProjectPaths,
) -> Option<String> {
    let from_meta = store
        .and_then(|s| s.get_meta("profile_snapshots").ok().flatten())
        .and_then(|raw| serde_json::from_str::<Vec<skellycode_core::SnapshotMetaEntry>>(&raw).ok())
        .filter(|v| !v.is_empty());
    if let Some(entries) = from_meta {
        let parts: Vec<String> = entries
            .iter()
            .map(|e| {
                format!(
                    "{}={} items",
                    skellycode_core::redact_sensitive(&skellycode_core::sanitize_inline_untrusted(
                        &e.kind
                    )),
                    e.items
                )
            })
            .collect();
        return Some(format!(
            "[INFO] profile/{name} snapshots: {} ({})",
            entries.len(),
            parts.join(", ")
        ));
    }
    if let Ok(files) = skellycode_core::list_snapshot_files(paths)
        && !files.is_empty()
    {
        let parts: Vec<String> = files
            .iter()
            .map(|(k, _, _, _)| k.as_str().to_string())
            .collect();
        return Some(format!(
            "[INFO] profile/{name} snapshots: {} on disk ({}; run `skellycode index --profile {name}`)",
            files.len(),
            parts.join(", ")
        ));
    }
    None
}

fn check_profile_read_only(name: &str, out: &mut Vec<String>) {
    let path = match skellycode_core::profile_path(name) {
        Ok(p) => p,
        Err(e) => {
            out.push(format!("[FAIL] profile/{name}: invalid name ({e})"));
            return;
        }
    };
    let prof = match skellycode_core::load_profile(name) {
        Ok(p) => p,
        Err(e) => {
            out.push(format!("[FAIL] profile/{name}: {e}"));
            return;
        }
    };
    let anchor_str = prof
        .anchor
        .as_ref()
        .map(|a| format!(", anchor={}", a.display()))
        .unwrap_or_default();
    out.push(format!(
        "[OK]   profile/{name}: {} (private owner ok, v{}{anchor_str})",
        path.display(),
        prof.profile.version
    ));
    let mut fs_summary: Vec<String> = prof
        .roots
        .iter()
        .map(|r| format!("{}={}:{}", r.canon_path.display(), r.fs_type, r.dev))
        .collect();
    fs_summary.truncate(6);
    let extra_roots = prof.roots.len().saturating_sub(fs_summary.len());
    let suffix = if extra_roots > 0 {
        format!(" (+{extra_roots} more)")
    } else {
        String::new()
    };
    out.push(format!(
        "[OK]   profile/{name} roots: {} active, {} missing warning(s) [{}{suffix}]",
        prof.roots.len(),
        prof.warnings.len(),
        fs_summary.join(", ")
    ));
    let refresh_desc = match prof.profile.refresh.mode {
        skellycode_core::RefreshPolicyMode::Manual => {
            "manual (no watcher, no periodic rescan)".to_string()
        }
        skellycode_core::RefreshPolicyMode::Ttl => {
            format!(
                "ttl:{}s (no watcher)",
                prof.profile.refresh.ttl_secs.unwrap_or(3600)
            )
        }
    };
    out.push(format!("[OK]   profile/{name} refresh: {refresh_desc}"));

    let id = skellycode_core::profile_identity(&prof.name);
    if let Ok(paths) = resolve_project_paths(&id) {
        if paths.db_path.exists() {
            match SkellyStore::open_read_only(&paths.db_path) {
                Ok(s) => {
                    let fcount = s.file_count().unwrap_or(0);
                    let tier = skellycode_core::ScaleTier::from_file_count(fcount);
                    let pv = s
                        .get_meta("parser_version")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "?".into());
                    let indexed_at = s
                        .get_meta("profile_indexed_at")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "unknown".into());
                    let runs = s
                        .get_meta("profile_index_runs")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "0".into());
                    let db_bytes = fs::metadata(&paths.db_path).map(|m| m.len()).unwrap_or(0);
                    let pv_ok = pv == skellycode_parse::PARSER_VERSION;
                    let fp_db = s.get_meta("profile_fingerprint").ok().flatten();
                    let fp_ok = fp_db.as_deref() == Some(prof.fingerprint.as_str());
                    let tag = if !pv_ok {
                        "[FAIL]"
                    } else if !fp_ok {
                        "[WARN]"
                    } else {
                        "[OK]  "
                    };
                    let drift_note = if !pv_ok {
                        format!(" (stale parser, expected v{}; run `skellycode index --profile {name}`)", skellycode_parse::PARSER_VERSION)
                    } else if !fp_ok {
                        format!(" (profile config changed; run `skellycode index --profile {name}`)")
                    } else {
                        String::new()
                    };
                    out.push(format!(
                        "{tag} profile/{name} index: {fcount} files, {}, parser v{pv}, indexed={indexed_at}, runs={runs}, db={:.2} MB{drift_note}",
                        tier.as_str(),
                        db_bytes as f64 / (1024.0 * 1024.0)
                    ));
                    if let Some(raw_stats) = s.get_meta("profile_stats").ok().flatten()
                        && let Ok(sk) =
                            serde_json::from_str::<skellycode_core::DiscoveryStats>(&raw_stats)
                    {
                        out.push(format!(
                            "[INFO] profile/{name} skipped: sensitive={} permission={}f/{}d excluded={} xdev={} pseudo={} special={} too_large={} unclassified={} symlinks={}",
                            sk.sensitive,
                            sk.permission_files,
                            sk.permission_dirs,
                            sk.excluded,
                            sk.xdev,
                            sk.pseudo,
                            sk.special,
                            sk.too_large,
                            sk.unclassified,
                            sk.symlinks
                        ));
                    }
                    if let Some(snap_line) = format_profile_snapshots_info(name, Some(&s), &paths) {
                        out.push(snap_line);
                    }
                }
                Err(e) => out.push(format!(
                    "[FAIL] profile/{name} index db unreadable ({e}); run `skellycode index --profile {name}`"
                )),
            }
        } else {
            out.push(format!(
                "[INFO] profile/{name} index: not yet built; run `skellycode index --profile {name}`"
            ));
            if let Some(snap_line) = format_profile_snapshots_info(name, None, &paths) {
                out.push(snap_line);
            }
        }
    }
    if let Some(ref a) = prof.anchor {
        out.push(format!(
            "[INFO] profile/{name} mcp: opt-in with `skellycode mcp --allowed-root {} --profile {name}`",
            a.display()
        ));
    }
}

/// Strictly read-only diagnostic check with optional OS profile inspection.
pub fn run_doctor_with_profile(root: Option<&Path>, profile: Option<&str>) -> Result<String> {
    let mut out = vec![format!(
        "SKELLYCODE DOCTOR v{} (read-only)",
        env!("CARGO_PKG_VERSION")
    )];

    match std::env::current_exe() {
        Ok(exe) => out.push(format!("[OK]   binary: {}", exe.display())),
        Err(_) => out.push("[WARN] binary: could not resolve current executable path".into()),
    }

    match base_cache_dir() {
        Ok(c) => out.push(format!("[OK]   cache dir: {}", c.display())),
        Err(e) => out.push(format!("[FAIL] cache dir: {e}")),
    }

    if let Some(name) = profile {
        check_profile_read_only(name, &mut out);
    } else if let Ok(target) = ops::resolve_root(root) {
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

    if profile.is_none()
        && let Ok(names) = skellycode_core::list_profiles()
    {
        for name in names {
            check_profile_read_only(&name, &mut out);
        }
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

    #[test]
    fn doctor_reports_missing_profile_read_only() {
        let mut out = Vec::new();
        check_profile_read_only("nonexistent_profile_xyz", &mut out);
        assert!(out.len() == 1 && out[0].starts_with("[FAIL] profile/nonexistent_profile_xyz"));
    }

    #[test]
    fn doctor_reports_profile_snapshots_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = skellycode_core::ProjectPaths {
            cache_root: tmp.path().join("cache"),
            project_cache_dir: tmp.path().join("cache/p"),
            blobs_dir: tmp.path().join("cache/b"),
            worktree_cache_dir: tmp.path().join("cache/w"),
            db_path: tmp.path().join("cache/w/graph.db"),
            data_dir: tmp.path().join("data"),
            backups_dir: tmp.path().join("backups"),
        };

        // No snapshots yet -> None
        assert!(format_profile_snapshots_info("os", None, &paths).is_none());

        // On-disk snapshot before DB exists -> reports disk snapshot without creating DB
        skellycode_core::write_snapshot_private(
            &paths,
            skellycode_core::SnapshotKind::Packages,
            "systemd\t255\n",
        )
        .unwrap();
        let disk_line = format_profile_snapshots_info("os", None, &paths).unwrap();
        assert!(
            disk_line.contains("[INFO] profile/os snapshots: 1 on disk (packages"),
            "got: {disk_line}"
        );
        assert!(
            !paths.db_path.exists(),
            "doctor must remain strictly read-only"
        );

        // With DB meta["profile_snapshots"] -> reports indexed counts
        {
            let mut store = SkellyStore::open(&paths.db_path).unwrap();
            let entries = vec![skellycode_core::SnapshotMetaEntry {
                kind: "packages".into(),
                mtime_secs: 1700000000,
                items: 42,
            }];
            store
                .set_meta(
                    "profile_snapshots",
                    &serde_json::to_string(&entries).unwrap(),
                )
                .unwrap();
        }
        let ro_store = SkellyStore::open_read_only(&paths.db_path).unwrap();
        let meta_line = format_profile_snapshots_info("os", Some(&ro_store), &paths).unwrap();
        assert_eq!(
            meta_line,
            "[INFO] profile/os snapshots: 1 (packages=42 items)"
        );
    }
}

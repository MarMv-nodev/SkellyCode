use anyhow::{Context, Result, bail};
use chrono::Utc;
use codeatlas_core::base_data_dir;
use codeatlas_core::notes::atomic_write;
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const CANONICAL_SKILL_MD: &str = include_str!("../../../skills/codeatlas/SKILL.md");

const MARKER_START: &str = "<!-- codeatlas:start -->";
const MARKER_END: &str = "<!-- codeatlas:end -->";

const MICRO_RULE_BODY: &str = r#"# CodeAtlas Navigation

When exploring or modifying an unfamiliar or multi-file repository, consult CodeAtlas before broad grepping:
- Call `map_overview` (or `codeatlas overview`) first to orient on subsystems, scale tier, and existing/stale domain notes.
- Use `map_search` for concepts/symbols and `map_traverse` for callers, callees, and imports within tight token budgets.
- Optionally call `map_annotate` when you uncover a module's real architectural role or refresh a `[STALE]` note (never include secrets)."#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Antigravity,
    Codex,
    Claude,
    Pi,
}

impl Harness {
    pub fn all() -> [Self; 4] {
        [Self::Antigravity, Self::Codex, Self::Claude, Self::Pi]
    }

    pub fn parse_many(s: &str) -> Result<Vec<Self>> {
        if s.eq_ignore_ascii_case("all") {
            Ok(Self::all().to_vec())
        } else {
            Ok(vec![Self::parse(s)?])
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "codex" => Ok(Self::Codex),
            "claude" | "claude-code" => Ok(Self::Claude),
            "pi" => Ok(Self::Pi),
            other => bail!("unsupported harness '{other}'; expected: antigravity, codex, claude, pi"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Pi => "pi",
        }
    }
}

/// Single shared path-resolver used identically by `setup`, `verify`, `doctor`, `restore`, and `uninstall`.
#[derive(Debug, Clone)]
pub struct HarnessPaths {
    pub harness: Harness,
    pub root_dir: PathBuf,
    pub config_file: PathBuf,
    pub skill_file: PathBuf,
    pub rules_file: Option<PathBuf>,
    pub hooks_file: Option<PathBuf>,
    pub plugin_manifest: Option<PathBuf>,
}

pub fn resolve_harness_paths_with_home(harness: Harness, home: &Path) -> HarnessPaths {
    match harness {
        Harness::Antigravity => {
            let plugin_dir = home.join(".gemini/config/plugins/codeatlas");
            HarnessPaths {
                harness,
                root_dir: plugin_dir.clone(),
                config_file: plugin_dir.join("mcp_config.json"),
                skill_file: plugin_dir.join("skills/codeatlas/SKILL.md"),
                rules_file: Some(plugin_dir.join("rules/AGENTS.md")),
                hooks_file: Some(plugin_dir.join("hooks.json")),
                plugin_manifest: Some(plugin_dir.join("plugin.json")),
            }
        }
        Harness::Codex => {
            let codex_dir = home.join(".codex");
            HarnessPaths {
                harness,
                root_dir: codex_dir.clone(),
                config_file: codex_dir.join("config.toml"),
                skill_file: codex_dir.join("skills/codeatlas/SKILL.md"),
                rules_file: None,
                hooks_file: None,
                plugin_manifest: None,
            }
        }
        Harness::Claude => {
            let claude_dir = home.join(".claude");
            HarnessPaths {
                harness,
                root_dir: claude_dir.clone(),
                config_file: home.join(".claude.json"),
                skill_file: claude_dir.join("skills/codeatlas/SKILL.md"),
                rules_file: None,
                hooks_file: None,
                plugin_manifest: None,
            }
        }
        Harness::Pi => {
            let pi_dir = home.join(".pi/agent");
            HarnessPaths {
                harness,
                root_dir: pi_dir.clone(),
                config_file: pi_dir.join("mcp.json"),
                skill_file: pi_dir.join("skills/codeatlas/SKILL.md"),
                rules_file: None,
                hooks_file: None,
                plugin_manifest: None,
            }
        }
    }
}

pub fn resolve_harness_paths(harness: Harness) -> Result<HarnessPaths> {
    let base = BaseDirs::new().context("failed to determine user home directory")?;
    Ok(resolve_harness_paths_with_home(harness, base.home_dir()))
}

/// Resolves symlinks cleanly before reading/writing so symlinked harness configs
/// (e.g., Antigravity's `mcp_config.json`) are never broken or overwritten as regular files.
pub fn resolve_write_target(path: &Path) -> PathBuf {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let Ok(canonical) = fs::canonicalize(path) {
                return canonical;
            }
        }
    }
    path.to_path_buf()
}

pub fn upsert_marked_markdown(existing: &str, body: &str) -> String {
    let block = format!("{MARKER_START}\n{body}\n{MARKER_END}");
    if let (Some(start), Some(end)) = (existing.find(MARKER_START), existing.find(MARKER_END)) {
        if start <= end {
            let after_end = end + MARKER_END.len();
            let mut out = String::new();
            out.push_str(&existing[..start]);
            out.push_str(&block);
            out.push_str(&existing[after_end..]);
            return out;
        }
    }
    if existing.trim().is_empty() {
        format!("{block}\n")
    } else {
        format!("{}\n\n{block}\n", existing.trim_end())
    }
}

pub fn remove_marked_markdown(existing: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(MARKER_START), existing.find(MARKER_END)) {
        if start <= end {
            let after_end = end + MARKER_END.len();
            let before = existing[..start].trim_end();
            let after = existing[after_end..].trim_start();
            return match (before.is_empty(), after.is_empty()) {
                (true, true) => String::new(),
                (false, true) => format!("{before}\n"),
                (true, false) => format!("{after}\n"),
                (false, false) => format!("{before}\n\n{after}\n"),
            };
        }
    }
    existing.to_string()
}

/// Key-scoped JSON upsert touching ONLY `mcpServers.codeatlas` without modifying other entries.
pub fn upsert_mcp_json(existing: Option<&str>, binary_path: &str) -> Result<String> {
    let mut root: serde_json::Value = match existing {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s)
            .context("existing MCP JSON config is invalid; refusing to overwrite")?,
        _ => serde_json::json!({}),
    };
    let obj = root
        .as_object_mut()
        .context("MCP JSON root must be a JSON object")?;
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .context("mcpServers must be a JSON object")?;

    servers.insert(
        "codeatlas".to_string(),
        serde_json::json!({
            "command": binary_path,
            "args": ["mcp"]
        }),
    );

    Ok(format!("{}\n", serde_json::to_string_pretty(&root)?))
}

pub fn remove_mcp_json(existing: &str) -> Result<Option<String>> {
    let mut root: serde_json::Value = serde_json::from_str(existing)?;
    let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) else {
        return Ok(None);
    };
    if servers.remove("codeatlas").is_none() {
        return Ok(None);
    }
    Ok(Some(format!("{}\n", serde_json::to_string_pretty(&root)?)))
}

/// Format-preserving TOML upsert (`toml_edit`) touching ONLY `[mcp_servers.codeatlas]`.
/// Never modifies permissions, sandbox settings, or user comments.
pub fn upsert_codex_toml(existing: Option<&str>, binary_path: &str) -> Result<String> {
    let mut doc = match existing {
        Some(s) if !s.trim().is_empty() => s
            .parse::<toml_edit::DocumentMut>()
            .context("existing Codex config.toml is invalid TOML")?,
        _ => toml_edit::DocumentMut::new(),
    };
    if !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(tbl);
    }
    let servers = doc["mcp_servers"]
        .as_table_mut()
        .context("mcp_servers in config.toml must be a table")?;

    let mut entry = toml_edit::Table::new();
    entry["command"] = toml_edit::value(binary_path);
    let mut args = toml_edit::Array::new();
    args.push("mcp");
    entry["args"] = toml_edit::value(args);
    servers.insert("codeatlas", toml_edit::Item::Table(entry));

    Ok(doc.to_string())
}

pub fn remove_codex_toml(existing: &str) -> Result<Option<String>> {
    let mut doc = existing.parse::<toml_edit::DocumentMut>()?;
    let Some(servers) = doc.get_mut("mcp_servers").and_then(|i| i.as_table_mut()) else {
        return Ok(None);
    };
    if servers.remove("codeatlas").is_none() {
        return Ok(None);
    }
    Ok(Some(doc.to_string()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEntry {
    original_path: String,
    resolved_target: String,
    existed: bool,
    backup_filename: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    id: String,
    created_at: String,
    harness: String,
    action: String,
    entries: Vec<BackupEntry>,
}

#[derive(Debug, Clone)]
struct PlannedWrite {
    original_path: PathBuf,
    content: String,
    kind: WriteValidation,
}

#[derive(Debug, Clone, Copy)]
enum WriteValidation {
    Json,
    Toml,
    Markdown,
}

fn plan_setup_writes(paths: &HarnessPaths, binary_path: &str) -> Result<Vec<PlannedWrite>> {
    let mut writes = Vec::new();
    match paths.harness {
        Harness::Antigravity => {
            if let Some(ref manifest) = paths.plugin_manifest {
                let plugin_json = serde_json::to_string_pretty(&serde_json::json!({
                    "name": "codeatlas",
                    "author": "MarMV",
                    "repository": "https://github.com/MarMV/codeatlas"
                }))? + "\n";
                writes.push(PlannedWrite {
                    original_path: manifest.clone(),
                    content: plugin_json,
                    kind: WriteValidation::Json,
                });
            }
            let existing_mcp = fs::read_to_string(resolve_write_target(&paths.config_file)).ok();
            writes.push(PlannedWrite {
                original_path: paths.config_file.clone(),
                content: upsert_mcp_json(existing_mcp.as_deref(), binary_path)?,
                kind: WriteValidation::Json,
            });
            if let Some(ref hooks) = paths.hooks_file {
                let hooks_json = serde_json::to_string_pretty(&serde_json::json!({
                    "codeatlas-refresh": {
                        "SessionStart": [
                            {
                                "type": "command",
                                "command": format!("\"{binary_path}\" hook"),
                                "timeout": 10
                            }
                        ],
                        "PostToolUse": [
                            {
                                "matcher": "write_file|edit_file",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": format!("\"{binary_path}\" hook"),
                                        "timeout": 10
                                    }
                                ]
                            }
                        ]
                    }
                }))? + "\n";
                writes.push(PlannedWrite {
                    original_path: hooks.clone(),
                    content: hooks_json,
                    kind: WriteValidation::Json,
                });
            }
            if let Some(ref rules) = paths.rules_file {
                let existing = fs::read_to_string(resolve_write_target(rules)).unwrap_or_default();
                writes.push(PlannedWrite {
                    original_path: rules.clone(),
                    content: upsert_marked_markdown(&existing, MICRO_RULE_BODY),
                    kind: WriteValidation::Markdown,
                });
            }
            writes.push(PlannedWrite {
                original_path: paths.skill_file.clone(),
                content: CANONICAL_SKILL_MD.to_string(),
                kind: WriteValidation::Markdown,
            });
        }
        Harness::Codex => {
            let existing = fs::read_to_string(resolve_write_target(&paths.config_file)).ok();
            writes.push(PlannedWrite {
                original_path: paths.config_file.clone(),
                content: upsert_codex_toml(existing.as_deref(), binary_path)?,
                kind: WriteValidation::Toml,
            });
            writes.push(PlannedWrite {
                original_path: paths.skill_file.clone(),
                content: CANONICAL_SKILL_MD.to_string(),
                kind: WriteValidation::Markdown,
            });
        }
        Harness::Claude | Harness::Pi => {
            let existing = fs::read_to_string(resolve_write_target(&paths.config_file)).ok();
            writes.push(PlannedWrite {
                original_path: paths.config_file.clone(),
                content: upsert_mcp_json(existing.as_deref(), binary_path)?,
                kind: WriteValidation::Json,
            });
            writes.push(PlannedWrite {
                original_path: paths.skill_file.clone(),
                content: CANONICAL_SKILL_MD.to_string(),
                kind: WriteValidation::Markdown,
            });
        }
    }
    Ok(writes)
}

fn validate_written_file(path: &Path, kind: WriteValidation) -> Result<()> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("verify failed: could not read {}", path.display()))?;
    match kind {
        WriteValidation::Json => {
            let _: serde_json::Value = serde_json::from_str(&raw)
                .with_context(|| format!("verify failed: invalid JSON in {}", path.display()))?;
        }
        WriteValidation::Toml => {
            let _: toml_edit::DocumentMut = raw
                .parse()
                .with_context(|| format!("verify failed: invalid TOML in {}", path.display()))?;
        }
        WriteValidation::Markdown => {
            if raw.trim().is_empty() {
                bail!("verify failed: empty markdown at {}", path.display());
            }
        }
    }
    Ok(())
}

/// Transactional 4-stage setup pipeline: `prepare -> apply -> verify -> rollback`.
/// Snapshots are stored under `<data_dir>/backups/<timestamp-id>/` (never `/tmp`).
pub fn run_setup(
    paths: &HarnessPaths,
    binary_path: &str,
    dry_run: bool,
    backups_root: &Path,
) -> Result<String> {
    let planned = plan_setup_writes(paths, binary_path)?;

    if dry_run {
        let mut out = format!(
            "DRY-RUN setup {} (binary: {binary_path}) — no files modified:\n",
            paths.harness.as_str()
        );
        for w in &planned {
            let target = resolve_write_target(&w.original_path);
            let status = if target.exists() { "update" } else { "create" };
            out.push_str(&format!(
                "  [{status}] {} ({} bytes)\n",
                target.display(),
                w.content.len()
            ));
        }
        return Ok(out);
    }

    // 1. PREPARE: snapshot existing target files into durable backups dir
    let backup_id = format!(
        "{}-{}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        paths.harness.as_str()
    );
    let backup_dir = backups_root.join(&backup_id);
    fs::create_dir_all(&backup_dir)?;

    let mut manifest = BackupManifest {
        id: backup_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        harness: paths.harness.as_str().to_string(),
        action: "setup".to_string(),
        entries: Vec::new(),
    };

    for (idx, w) in planned.iter().enumerate() {
        let resolved = resolve_write_target(&w.original_path);
        let existed = resolved.exists();
        let backup_filename = if existed {
            let name = format!("file_{idx}.bak");
            fs::copy(&resolved, backup_dir.join(&name))?;
            Some(name)
        } else {
            None
        };
        manifest.entries.push(BackupEntry {
            original_path: w.original_path.to_string_lossy().to_string(),
            resolved_target: resolved.to_string_lossy().to_string(),
            existed,
            backup_filename,
        });
    }
    atomic_write(
        &backup_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?.as_bytes(),
    )?;

    // 2. APPLY + 3. VERIFY (with automatic ROLLBACK on any error)
    let apply_and_verify = || -> Result<()> {
        for w in &planned {
            let resolved = resolve_write_target(&w.original_path);
            atomic_write(&resolved, w.content.as_bytes())?;
            validate_written_file(&resolved, w.kind)?;
        }
        Ok(())
    };

    if let Err(err) = apply_and_verify() {
        let _ = rollback_from_backup_dir(&backup_dir);
        return Err(err.context(format!(
            "setup failed and was rolled back cleanly using backup {backup_id}"
        )));
    }

    Ok(format!(
        "SETUP OK [{}] — wrote {} file(s) atomically.\nbackup: {}\nTo undo: codeatlas restore {backup_id}",
        paths.harness.as_str(),
        planned.len(),
        backup_dir.display()
    ))
}

fn rollback_from_backup_dir(backup_dir: &Path) -> Result<usize> {
    let raw = fs::read_to_string(backup_dir.join("manifest.json"))?;
    let manifest: BackupManifest = serde_json::from_str(&raw)?;
    let mut restored = 0usize;
    for entry in &manifest.entries {
        let target = PathBuf::from(&entry.resolved_target);
        if entry.existed {
            if let Some(ref bname) = entry.backup_filename {
                let bytes = fs::read(backup_dir.join(bname))?;
                atomic_write(&target, &bytes)?;
                restored += 1;
            }
        } else if target.exists() {
            let _ = fs::remove_file(&target);
            restored += 1;
        }
    }
    Ok(restored)
}

pub fn list_backups(backups_root: &Path) -> Result<Vec<String>> {
    if !backups_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for e in fs::read_dir(backups_root)?.flatten() {
        if e.path().join("manifest.json").exists() {
            if let Some(name) = e.file_name().to_str() {
                ids.push(name.to_string());
            }
        }
    }
    ids.sort();
    ids.reverse();
    Ok(ids)
}

pub fn run_restore(target_id: Option<&str>, list_only: bool) -> Result<String> {
    let backups_root = base_data_dir()?.join("backups");
    let ids = list_backups(&backups_root)?;
    if list_only || target_id.is_none() {
        if ids.is_empty() {
            return Ok("No CodeAtlas backups found.".to_string());
        }
        return Ok(format!("Available backups:\n  {}", ids.join("\n  ")));
    }

    let chosen = match target_id {
        Some("latest") => ids
            .first()
            .cloned()
            .context("no backups available to restore")?,
        Some(id) => id.to_string(),
        None => unreachable!(),
    };
    let dir = backups_root.join(&chosen);
    if !dir.join("manifest.json").exists() {
        bail!("backup '{chosen}' not found in {}", backups_root.display());
    }
    let count = rollback_from_backup_dir(&dir)?;
    Ok(format!(
        "RESTORED backup '{chosen}' ({count} file(s) reverted)."
    ))
}

pub fn run_uninstall(paths: &HarnessPaths, dry_run: bool) -> Result<String> {
    let mut actions = Vec::new();
    match paths.harness {
        Harness::Antigravity => {
            if let Some(ref rules) = paths.rules_file {
                let target = resolve_write_target(rules);
                if let Ok(raw) = fs::read_to_string(&target) {
                    let cleaned = remove_marked_markdown(&raw);
                    if cleaned != raw && !cleaned.trim().is_empty() && !dry_run {
                        let _ = atomic_write(&target, cleaned.as_bytes());
                    }
                }
            }
            if paths.root_dir.exists() {
                actions.push(format!("remove plugin dir {}", paths.root_dir.display()));
                if !dry_run {
                    fs::remove_dir_all(&paths.root_dir)?;
                }
            }
        }
        Harness::Codex => {
            let target = resolve_write_target(&paths.config_file);
            if let Ok(raw) = fs::read_to_string(&target) {
                if let Some(updated) = remove_codex_toml(&raw)? {
                    actions.push(format!("remove [mcp_servers.codeatlas] from {}", target.display()));
                    if !dry_run {
                        atomic_write(&target, updated.as_bytes())?;
                    }
                }
            }
            if let Some(skill_dir) = paths.skill_file.parent() {
                if skill_dir.exists() {
                    actions.push(format!("remove skill dir {}", skill_dir.display()));
                    if !dry_run {
                        fs::remove_dir_all(skill_dir)?;
                    }
                }
            }
        }
        Harness::Claude | Harness::Pi => {
            let target = resolve_write_target(&paths.config_file);
            if let Ok(raw) = fs::read_to_string(&target) {
                if let Some(updated) = remove_mcp_json(&raw)? {
                    actions.push(format!("remove mcpServers.codeatlas from {}", target.display()));
                    if !dry_run {
                        atomic_write(&target, updated.as_bytes())?;
                    }
                }
            }
            if let Some(skill_dir) = paths.skill_file.parent() {
                if skill_dir.exists() {
                    actions.push(format!("remove skill dir {}", skill_dir.display()));
                    if !dry_run {
                        fs::remove_dir_all(skill_dir)?;
                    }
                }
            }
        }
    }
    if actions.is_empty() {
        return Ok(format!(
            "Nothing to uninstall for {}.",
            paths.harness.as_str()
        ));
    }
    let prefix = if dry_run { "DRY-RUN uninstall" } else { "UNINSTALLED" };
    Ok(format!(
        "{prefix} [{}]:\n  - {}",
        paths.harness.as_str(),
        actions.join("\n  - ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_user_markdown_and_removes_markers_cleanly() {
        let orig = "# User Rules\nAlways write tests.\n";
        let merged = upsert_marked_markdown(orig, "CodeAtlas snippet");
        assert!(merged.contains("Always write tests."));
        assert!(merged.contains(MARKER_START));
        let cleaned = remove_marked_markdown(&merged);
        assert_eq!(cleaned, orig);
    }

    #[test]
    fn preserves_codex_toml_comments_and_other_servers() {
        let orig = "# User Codex config\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"foo\"\n";
        let merged = upsert_codex_toml(Some(orig), "/usr/local/bin/codeatlas").unwrap();
        assert!(merged.contains("# User Codex config"));
        assert!(merged.contains("[mcp_servers.other]"));
        assert!(merged.contains("[mcp_servers.codeatlas]"));
        let removed = remove_codex_toml(&merged).unwrap().unwrap();
        assert!(removed.contains("[mcp_servers.other]"));
        assert!(!removed.contains("codeatlas"));
    }

    #[test]
    fn symlink_safe_setup_and_restore_preserves_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let real_dir = tmp.path().join("real_cfg");
        let backups = tmp.path().join("backups");
        fs::create_dir_all(&real_dir).unwrap();

        let paths = resolve_harness_paths_with_home(Harness::Pi, &home);
        fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();

        let real_mcp = real_dir.join("mcp.json");
        fs::write(&real_mcp, "{\"mcpServers\":{\"keep\":{\"command\":\"ok\"}}}\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_mcp, &paths.config_file).unwrap();

        let out = run_setup(&paths, "/bin/codeatlas", false, &backups).unwrap();
        assert!(out.contains("SETUP OK"));

        // Symlink must still be a symlink!
        assert!(
            fs::symlink_metadata(&paths.config_file)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let updated = fs::read_to_string(&real_mcp).unwrap();
        assert!(updated.contains("\"keep\""));
        assert!(updated.contains("\"codeatlas\""));

        // Rollback must revert real_mcp to original without breaking symlink
        let ids = list_backups(&backups).unwrap();
        assert_eq!(ids.len(), 1);
        rollback_from_backup_dir(&backups.join(&ids[0])).unwrap();
        let reverted = fs::read_to_string(&real_mcp).unwrap();
        assert!(reverted.contains("\"keep\""));
        assert!(!reverted.contains("\"codeatlas\""));
    }

    #[test]
    fn setup_all_and_uninstall_all_work_cleanly_across_four_harnesses() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let backups = tmp.path().join("backups");
        let all = Harness::parse_many("all").unwrap();
        assert_eq!(all.len(), 4);

        for h in &all {
            let p = resolve_harness_paths_with_home(*h, &home);
            let res = run_setup(&p, "/usr/local/bin/codeatlas", false, &backups).unwrap();
            assert!(res.contains("SETUP OK"));
            assert!(p.skill_file.exists());
            assert!(p.config_file.exists());
        }
        for h in &all {
            let p = resolve_harness_paths_with_home(*h, &home);
            let res = run_uninstall(&p, false).unwrap();
            assert!(res.contains("UNINSTALLED"));
        }
    }
}

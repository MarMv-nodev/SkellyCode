use anyhow::{Context, Result, bail};
use chrono::Utc;
use skellycode_core::{atomic_write_private, base_data_dir, create_dir_all_private, harden_file_mode_private, notes::atomic_write};
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use std::{fs, path::{Path, PathBuf}};

const CANONICAL_SKILL_MD: &str = include_str!("../../../skills/skellycode/SKILL.md");
const MARKER_START: &str = "<!-- skellycode:start -->";
const MARKER_END: &str = "<!-- skellycode:end -->";
const MICRO_RULE_BODY: &str = "# SkellyCode Navigation\n\nFor any code repository (exploration, architecture questions, or multi-file changes), use SkellyCode BEFORE broad grepping or reading many files. On MCP calls (server `skellycode` / `skellycode_skellycode`), always pass `project_root` set to the active workspace path (or run the equivalent `skellycode` CLI):\n- **Orient first:** `skelly_overview` (`skellycode overview`) for scale tier, module tree, outlines, and active/`[STALE]` domain notes.\n- **Locate & trace:** `skelly_search` for concepts/symbols, `skelly_traverse` for callers/callees/imports, and `skelly_bridge` for cross-subsystem paths or shared substrates.\n- **Keep domain notes current:** Whenever you inspect/modify a module with a `[STALE]` note, or uncover/change a subsystem's architectural role or invariants, save/refresh a concise note with `skelly_annotate` (never include secrets).\n- **Visual maps only on request:** Only call `skelly_view` when the user explicitly asks to visualize the map.";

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
        if s.eq_ignore_ascii_case("all") { Ok(Self::all().to_vec()) } else { Ok(vec![Self::parse(s)?]) }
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
    let (root_dir, config_file, rules_file, hooks_file, plugin_manifest) = match harness {
        Harness::Antigravity => {
            let d = home.join(".gemini/config/plugins/skellycode");
            (d.clone(), d.join("mcp_config.json"), Some(d.join("rules/AGENTS.md")), Some(d.join("hooks.json")), Some(d.join("plugin.json")))
        }
        Harness::Codex => {
            let d = home.join(".codex");
            (d.clone(), d.join("config.toml"), Some(d.join("AGENTS.md")), None, None)
        }
        Harness::Claude => {
            let d = home.join(".claude");
            (d.clone(), home.join(".claude.json"), Some(d.join("CLAUDE.md")), None, None)
        }
        Harness::Pi => {
            let d = home.join(".pi/agent");
            (d.clone(), d.join("mcp.json"), None, None, None)
        }
    };
    HarnessPaths {
        harness, skill_file: root_dir.join("skills/skellycode/SKILL.md"),
        root_dir, config_file, rules_file, hooks_file, plugin_manifest,
    }
}

pub fn resolve_harness_paths(harness: Harness) -> Result<HarnessPaths> {
    Ok(resolve_harness_paths_with_home(harness, BaseDirs::new().context("failed to determine user home directory")?.home_dir()))
}

/// Resolves symlinks before reading/writing so symlinked harness configs are never replaced as regular files.
pub fn resolve_write_target(path: &Path) -> PathBuf {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
        && let Ok(canon) = dunce::canonicalize(path)
    {
        return canon;
    }
    path.to_path_buf()
}

pub fn upsert_marked_markdown(existing: &str, body: &str) -> String {
    let block = format!("{MARKER_START}\n{body}\n{MARKER_END}");
    if let (Some(s), Some(e)) = (existing.find(MARKER_START), existing.find(MARKER_END))
        && s <= e
    {
        return format!("{}{block}{}", &existing[..s], &existing[e + MARKER_END.len()..]);
    }
    if existing.trim().is_empty() { format!("{block}\n") } else { format!("{}\n\n{block}\n", existing.trim_end()) }
}

pub fn remove_marked_markdown(existing: &str) -> String {
    if let (Some(s), Some(e)) = (existing.find(MARKER_START), existing.find(MARKER_END))
        && s <= e
    {
        let (before, after) = (existing[..s].trim_end(), existing[e + MARKER_END.len()..].trim_start());
        return match (before.is_empty(), after.is_empty()) {
            (true, true) => String::new(),
            (false, true) => format!("{before}\n"),
            (true, false) => format!("{after}\n"),
            (false, false) => format!("{before}\n\n{after}\n"),
        };
    }
    existing.to_string()
}

pub fn upsert_mcp_json(existing: Option<&str>, binary_path: &str) -> Result<String> {
    let mut root: serde_json::Value = match existing {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s).context("existing MCP JSON config is invalid; refusing to overwrite")?,
        _ => serde_json::json!({}),
    };
    let servers = root.as_object_mut().context("MCP JSON root must be a JSON object")?
        .entry("mcpServers").or_insert_with(|| serde_json::json!({}))
        .as_object_mut().context("mcpServers must be a JSON object")?;
    servers.insert("skellycode".into(), serde_json::json!({ "command": binary_path, "args": ["mcp"] }));
    Ok(format!("{}\n", serde_json::to_string_pretty(&root)?))
}

pub fn remove_mcp_json(existing: &str) -> Result<Option<String>> {
    let mut root: serde_json::Value = serde_json::from_str(existing)?;
    let removed = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()).and_then(|m| m.remove("skellycode"));
    Ok(removed.map(|_| format!("{}\n", serde_json::to_string_pretty(&root).unwrap_or_default())))
}

pub fn upsert_codex_toml(existing: Option<&str>, binary_path: &str) -> Result<String> {
    let mut doc = match existing {
        Some(s) if !s.trim().is_empty() => s.parse::<toml_edit::DocumentMut>().context("existing Codex config.toml is invalid TOML")?,
        _ => toml_edit::DocumentMut::new(),
    };
    if !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(tbl);
    }
    let servers = doc["mcp_servers"].as_table_mut().context("mcp_servers in config.toml must be a table")?;
    let mut entry = toml_edit::Table::new();
    entry["command"] = toml_edit::value(binary_path);
    let mut args = toml_edit::Array::new();
    args.push("mcp");
    entry["args"] = toml_edit::value(args);
    servers.insert("skellycode", toml_edit::Item::Table(entry));
    Ok(doc.to_string())
}

pub fn remove_codex_toml(existing: &str) -> Result<Option<String>> {
    let mut doc = existing.parse::<toml_edit::DocumentMut>()?;
    let removed = doc.get_mut("mcp_servers").and_then(|i| i.as_table_mut()).and_then(|t| t.remove("skellycode"));
    Ok(removed.map(|_| doc.to_string()))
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

#[derive(Debug, Clone, Copy)]
enum Kind { Json, Toml, Md }

struct PlannedWrite {
    path: PathBuf,
    content: String,
    kind: Kind,
}

fn plan_setup_writes(paths: &HarnessPaths, bin: &str) -> Result<Vec<PlannedWrite>> {
    let mut w = Vec::new();
    let existing_cfg = fs::read_to_string(resolve_write_target(&paths.config_file)).ok();
    match paths.harness {
        Harness::Antigravity => {
            if let Some(ref m) = paths.plugin_manifest {
                let s = serde_json::to_string_pretty(&serde_json::json!({
                    "name": "skellycode", "author": "MarMV", "repository": "https://github.com/MarMV/skellycode"
                }))? + "\n";
                w.push(PlannedWrite { path: m.clone(), content: s, kind: Kind::Json });
            }
            w.push(PlannedWrite { path: paths.config_file.clone(), content: upsert_mcp_json(existing_cfg.as_deref(), bin)?, kind: Kind::Json });
            if let Some(ref h) = paths.hooks_file {
                let start_hook = serde_json::json!({ "type": "command", "command": format!("\"{bin}\" hook"), "timeout": 15 });
                let edit_hook = serde_json::json!({ "type": "command", "command": format!("\"{bin}\" hook"), "timeout": 10 });
                let s = serde_json::to_string_pretty(&serde_json::json!({
                    "skellycode-refresh": {
                        "SessionStart": [start_hook],
                        "PostToolUse": [{
                            "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
                            "hooks": [edit_hook]
                        }]
                    }
                }))? + "\n";
                w.push(PlannedWrite { path: h.clone(), content: s, kind: Kind::Json });
            }
        }
        Harness::Codex => w.push(PlannedWrite { path: paths.config_file.clone(), content: upsert_codex_toml(existing_cfg.as_deref(), bin)?, kind: Kind::Toml }),
        Harness::Claude | Harness::Pi => w.push(PlannedWrite { path: paths.config_file.clone(), content: upsert_mcp_json(existing_cfg.as_deref(), bin)?, kind: Kind::Json }),
    }
    if let Some(ref r) = paths.rules_file {
        let cur = fs::read_to_string(resolve_write_target(r)).unwrap_or_default();
        w.push(PlannedWrite { path: r.clone(), content: upsert_marked_markdown(&cur, MICRO_RULE_BODY), kind: Kind::Md });
    }
    w.push(PlannedWrite { path: paths.skill_file.clone(), content: CANONICAL_SKILL_MD.to_string(), kind: Kind::Md });
    Ok(w)
}

fn validate_written(path: &Path, kind: Kind) -> Result<()> {
    let raw = fs::read_to_string(path).with_context(|| format!("verify failed: could not read {}", path.display()))?;
    match kind {
        Kind::Json => { serde_json::from_str::<serde_json::Value>(&raw).with_context(|| format!("verify failed: invalid JSON in {}", path.display()))?; }
        Kind::Toml => { raw.parse::<toml_edit::DocumentMut>().with_context(|| format!("verify failed: invalid TOML in {}", path.display()))?; }
        Kind::Md if raw.trim().is_empty() => bail!("verify failed: empty markdown at {}", path.display()),
        Kind::Md => {}
    }
    Ok(())
}

/// Transactional 4-stage setup pipeline: `prepare -> apply -> verify -> rollback`.
pub fn run_setup(paths: &HarnessPaths, binary_path: &str, dry_run: bool, backups_root: &Path) -> Result<String> {
    let planned = plan_setup_writes(paths, binary_path)?;
    if dry_run {
        let mut out = format!("DRY-RUN setup {} (binary: {binary_path}) — no files modified:\n", paths.harness.as_str());
        for w in &planned {
            let t = resolve_write_target(&w.path);
            out.push_str(&format!("  [{}] {} ({} bytes)\n", if t.exists() { "update" } else { "create" }, t.display(), w.content.len()));
        }
        return Ok(out);
    }

    let backup_id = format!("{}-{}", Utc::now().format("%Y%m%dT%H%M%SZ"), paths.harness.as_str());
    let backup_dir = backups_root.join(&backup_id);
    create_dir_all_private(&backup_dir)?;

    let mut entries = Vec::new();
    for (idx, w) in planned.iter().enumerate() {
        let resolved = resolve_write_target(&w.path);
        let existed = resolved.exists();
        let backup_filename = if existed {
            let name = format!("file_{idx}.bak");
            let dst = backup_dir.join(&name);
            fs::copy(&resolved, &dst)?;
            harden_file_mode_private(&dst);
            Some(name)
        } else {
            None
        };
        entries.push(BackupEntry {
            original_path: w.path.to_string_lossy().into(),
            resolved_target: resolved.to_string_lossy().into(),
            existed,
            backup_filename,
        });
    }
    let manifest = BackupManifest {
        id: backup_id.clone(), created_at: Utc::now().to_rfc3339(),
        harness: paths.harness.as_str().into(), action: "setup".into(), entries,
    };
    atomic_write_private(&backup_dir.join("manifest.json"), serde_json::to_string_pretty(&manifest)?.as_bytes())?;

    let apply = || -> Result<()> {
        for w in &planned {
            let resolved = resolve_write_target(&w.path);
            atomic_write(&resolved, w.content.as_bytes())?;
            validate_written(&resolved, w.kind)?;
        }
        Ok(())
    };
    if let Err(err) = apply() {
        let _ = rollback_from_backup_dir(&backup_dir);
        return Err(err.context(format!("setup failed and was rolled back cleanly using backup {backup_id}")));
    }
    Ok(format!(
        "SETUP OK [{}] — wrote {} file(s) atomically.\nbackup: {}\nTo undo: skellycode restore {backup_id}",
        paths.harness.as_str(), planned.len(), backup_dir.display()
    ))
}

fn rollback_from_backup_dir(backup_dir: &Path) -> Result<usize> {
    let manifest: BackupManifest = serde_json::from_str(&fs::read_to_string(backup_dir.join("manifest.json"))?)?;
    let mut restored = 0usize;
    for e in &manifest.entries {
        let target = PathBuf::from(&e.resolved_target);
        if e.existed {
            if let Some(ref bname) = e.backup_filename {
                atomic_write(&target, &fs::read(backup_dir.join(bname))?)?;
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
    let mut ids: Vec<String> = fs::read_dir(backups_root)?.flatten()
        .filter(|e| e.path().join("manifest.json").exists())
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .collect();
    ids.sort();
    ids.reverse();
    Ok(ids)
}

pub fn run_restore(target_id: Option<&str>, list_only: bool) -> Result<String> {
    let backups_root = base_data_dir()?.join("backups");
    let ids = list_backups(&backups_root)?;
    if list_only || target_id.is_none() {
        return Ok(if ids.is_empty() { "No SkellyCode backups found.".into() } else { format!("Available backups:\n  {}", ids.join("\n  ")) });
    }
    let chosen = match target_id {
        Some("latest") => ids.first().cloned().context("no backups available to restore")?,
        Some(id) => id.to_string(),
        None => unreachable!(),
    };
    let dir = backups_root.join(&chosen);
    if !dir.join("manifest.json").exists() {
        bail!("backup '{chosen}' not found in {}", backups_root.display());
    }
    Ok(format!("RESTORED backup '{chosen}' ({} file(s) reverted).", rollback_from_backup_dir(&dir)?))
}

pub fn run_uninstall(paths: &HarnessPaths, dry_run: bool) -> Result<String> {
    let mut actions = Vec::new();
    match paths.harness {
        Harness::Antigravity => {
            if let Some(ref rules) = paths.rules_file {
                let t = resolve_write_target(rules);
                if let Ok(raw) = fs::read_to_string(&t) {
                    let cleaned = remove_marked_markdown(&raw);
                    if cleaned != raw && !cleaned.trim().is_empty() && !dry_run {
                        let _ = atomic_write(&t, cleaned.as_bytes());
                    }
                }
            }
            if paths.root_dir.exists() {
                actions.push(format!("remove plugin dir {}", paths.root_dir.display()));
                if !dry_run { fs::remove_dir_all(&paths.root_dir)?; }
            }
        }
        Harness::Codex | Harness::Claude | Harness::Pi => {
            let t = resolve_write_target(&paths.config_file);
            if let Ok(raw) = fs::read_to_string(&t) {
                let (label, updated) = if paths.harness == Harness::Codex {
                    ("[mcp_servers.skellycode]", remove_codex_toml(&raw)?)
                } else {
                    ("mcpServers.skellycode", remove_mcp_json(&raw)?)
                };
                if let Some(updated) = updated {
                    actions.push(format!("remove {label} from {}", t.display()));
                    if !dry_run { atomic_write(&t, updated.as_bytes())?; }
                }
            }
            if let Some(ref rules) = paths.rules_file {
                let rt = resolve_write_target(rules);
                if let Ok(raw) = fs::read_to_string(&rt) {
                    let cleaned = remove_marked_markdown(&raw);
                    if cleaned != raw {
                        actions.push(format!("remove SkellyCode rule block from {}", rt.display()));
                        if !dry_run {
                            if cleaned.trim().is_empty() { let _ = fs::remove_file(&rt); }
                            else { atomic_write(&rt, cleaned.as_bytes())?; }
                        }
                    }
                }
            }
            if let Some(skill_dir) = paths.skill_file.parent().filter(|p| p.exists()) {
                actions.push(format!("remove skill dir {}", skill_dir.display()));
                if !dry_run { fs::remove_dir_all(skill_dir)?; }
            }
        }
    }
    if actions.is_empty() {
        return Ok(format!("Nothing to uninstall for {}.", paths.harness.as_str()));
    }
    let prefix = if dry_run { "DRY-RUN uninstall" } else { "UNINSTALLED" };
    Ok(format!("{prefix} [{}]:\n  - {}", paths.harness.as_str(), actions.join("\n  - ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_user_markdown_and_removes_markers_cleanly() {
        let orig = "# User Rules\nAlways write tests.\n";
        let merged = upsert_marked_markdown(orig, "SkellyCode snippet");
        assert!(merged.contains("Always write tests.") && merged.contains(MARKER_START));
        assert_eq!(remove_marked_markdown(&merged), orig);
    }

    #[test]
    fn preserves_codex_toml_comments_and_other_servers() {
        let orig = "# User Codex config\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"foo\"\n";
        let merged = upsert_codex_toml(Some(orig), "/usr/local/bin/skellycode").unwrap();
        assert!(merged.contains("# User Codex config") && merged.contains("[mcp_servers.other]") && merged.contains("[mcp_servers.skellycode]"));
        let removed = remove_codex_toml(&merged).unwrap().unwrap();
        assert!(removed.contains("[mcp_servers.other]") && !removed.contains("skellycode"));
    }

    #[test]
    fn symlink_safe_setup_and_restore_preserves_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, real_dir, backups) = (tmp.path().join("home"), tmp.path().join("real_cfg"), tmp.path().join("backups"));
        fs::create_dir_all(&real_dir).unwrap();
        let paths = resolve_harness_paths_with_home(Harness::Pi, &home);
        fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        let real_mcp = real_dir.join("mcp.json");
        fs::write(&real_mcp, "{\"mcpServers\":{\"keep\":{\"command\":\"ok\"}}}\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_mcp, &paths.config_file).unwrap();

        assert!(run_setup(&paths, "/bin/skellycode", false, &backups).unwrap().contains("SETUP OK"));
        assert!(fs::symlink_metadata(&paths.config_file).unwrap().file_type().is_symlink());
        let updated = fs::read_to_string(&real_mcp).unwrap();
        assert!(updated.contains("\"keep\"") && updated.contains("\"skellycode\""));

        let ids = list_backups(&backups).unwrap();
        assert_eq!(ids.len(), 1);
        rollback_from_backup_dir(&backups.join(&ids[0])).unwrap();
        let reverted = fs::read_to_string(&real_mcp).unwrap();
        assert!(reverted.contains("\"keep\"") && !reverted.contains("\"skellycode\""));
    }

    #[test]
    fn setup_all_and_uninstall_all_work_cleanly_across_four_harnesses() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, backups) = (tmp.path().join("home"), tmp.path().join("backups"));
        let all = Harness::parse_many("all").unwrap();
        assert_eq!(all.len(), 4);
        for h in &all {
            let p = resolve_harness_paths_with_home(*h, &home);
            assert!(run_setup(&p, "/usr/local/bin/skellycode", false, &backups).unwrap().contains("SETUP OK"));
            assert!(p.skill_file.exists() && p.config_file.exists());
            if let Some(ref rf) = p.rules_file {
                let raw = fs::read_to_string(rf).unwrap();
                assert!(raw.contains(MARKER_START) && raw.contains("skelly_bridge"));
            }
            if let Some(ref hf) = p.hooks_file {
                let raw = fs::read_to_string(hf).unwrap();
                assert!(raw.contains("write_to_file") && raw.contains("replace_file_content") && raw.contains("\"timeout\": 15"));
            }
        }
        // Verify user rules in Codex AGENTS.md & Claude CLAUDE.md survive setup + uninstall
        let codex_p = resolve_harness_paths_with_home(Harness::Codex, &home);
        fs::write(codex_p.rules_file.as_ref().unwrap(), "# My Codex Rules\nKeep this.\n").unwrap();
        run_setup(&codex_p, "/usr/local/bin/skellycode", false, &backups).unwrap();
        let after_setup = fs::read_to_string(codex_p.rules_file.as_ref().unwrap()).unwrap();
        assert!(after_setup.contains("Keep this.") && after_setup.contains(MARKER_START));
        for h in &all {
            let p = resolve_harness_paths_with_home(*h, &home);
            assert!(run_uninstall(&p, false).unwrap().contains("UNINSTALLED"));
        }
        assert_eq!(fs::read_to_string(codex_p.rules_file.as_ref().unwrap()).unwrap(), "# My Codex Rules\nKeep this.\n");
    }
}

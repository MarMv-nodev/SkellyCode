use anyhow::{Context, Result, bail};
use chrono::Utc;
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use skellycode_core::{
    atomic_write_private, base_data_dir, create_dir_all_private, notes::atomic_write,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

const CANONICAL_SKILL_MD: &str = include_str!("../../../skills/skellycode/SKILL.md");
const MARKER_START: &str = "<!-- skellycode:start -->";
const MARKER_END: &str = "<!-- skellycode:end -->";
const MICRO_RULE_BODY: &str = "# SkellyCode Navigation\n\nIn code repositories only (exploration, architecture, or multi-file changes), use SkellyCode BEFORE broad grepping or reading many files. Always pass `project_root` = active workspace path on MCP calls (`skellycode_skellycode`):\n- **Orient:** `skelly_overview` (scale tier, module tree, outlines, `[STALE]` notes).\n- **Locate & trace:** `skelly_search` (concepts/symbols), `skelly_traverse` (callers/deps), `skelly_bridge` (cross-subsystem paths).\n- **Domain notes:** refresh concise notes via `skelly_annotate` on `[STALE]` or changed invariants (no secrets).";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Antigravity,
    Codex,
    Claude,
    Pi,
    VsCode,
    Cursor,
    Windsurf,
    Zed,
    Continue,
}

impl Harness {
    pub fn all() -> [Self; 9] {
        [
            Self::Antigravity,
            Self::Codex,
            Self::Claude,
            Self::Pi,
            Self::VsCode,
            Self::Cursor,
            Self::Windsurf,
            Self::Zed,
            Self::Continue,
        ]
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
            "vscode" | "vs-code" | "copilot" | "github-copilot" => Ok(Self::VsCode),
            "cursor" => Ok(Self::Cursor),
            "windsurf" => Ok(Self::Windsurf),
            "zed" => Ok(Self::Zed),
            "continue" | "continue-dev" => Ok(Self::Continue),
            other => bail!(
                "unsupported harness '{other}'; expected: antigravity, codex, claude, pi, vscode (copilot), cursor, windsurf, zed, continue, or all"
            ),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Pi => "pi",
            Self::VsCode => "vscode",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::Zed => "zed",
            Self::Continue => "continue",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HarnessPaths {
    pub harness: Harness,
    pub root_dir: PathBuf,
    pub config_file: PathBuf,
    pub skill_file: Option<PathBuf>,
    pub rules_file: Option<PathBuf>,
    pub hooks_file: Option<PathBuf>,
    pub plugin_manifest: Option<PathBuf>,
}

fn zed_config_dir(home: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        home.join("AppData/Roaming/Zed")
    }
    #[cfg(not(windows))]
    {
        home.join(".config/zed")
    }
}

pub fn resolve_harness_paths_with_home(harness: Harness, home: &Path) -> HarnessPaths {
    let (root_dir, config_file, skill_file, rules_file, hooks_file, plugin_manifest) = match harness
    {
        Harness::Antigravity => {
            let d = home.join(".gemini/config/plugins/skellycode");
            (
                d.clone(),
                d.join("mcp_config.json"),
                Some(d.join("skills/skellycode/SKILL.md")),
                Some(d.join("rules/AGENTS.md")),
                Some(d.join("hooks.json")),
                Some(d.join("plugin.json")),
            )
        }
        Harness::Codex => {
            let d = home.join(".codex");
            (
                d.clone(),
                d.join("config.toml"),
                Some(d.join("skills/skellycode/SKILL.md")),
                Some(d.join("AGENTS.md")),
                None,
                None,
            )
        }
        Harness::Claude => {
            let d = home.join(".claude");
            (
                d.clone(),
                home.join(".claude.json"),
                Some(d.join("skills/skellycode/SKILL.md")),
                Some(d.join("CLAUDE.md")),
                None,
                None,
            )
        }
        Harness::Pi => {
            let d = home.join(".pi/agent");
            (
                d.clone(),
                d.join("mcp.json"),
                Some(d.join("skills/skellycode/SKILL.md")),
                None,
                None,
                None,
            )
        }
        Harness::VsCode => {
            let d = home.join(".copilot");
            (
                d.clone(),
                d.join("mcp-config.json"),
                Some(d.join("skills/skellycode/SKILL.md")),
                None,
                None,
                None,
            )
        }
        Harness::Cursor => {
            let d = home.join(".cursor");
            (
                d.clone(),
                d.join("mcp.json"),
                Some(d.join("skills/skellycode/SKILL.md")),
                None,
                None,
                None,
            )
        }
        Harness::Windsurf => {
            let d = home.join(".codeium/windsurf");
            (
                d.clone(),
                d.join("mcp_config.json"),
                Some(d.join("skills/skellycode/SKILL.md")),
                None,
                None,
                None,
            )
        }
        Harness::Zed => {
            let d = zed_config_dir(home);
            (d.clone(), d.join("settings.json"), None, None, None, None)
        }
        Harness::Continue => {
            let d = home.join(".continue");
            (
                d.clone(),
                d.join("mcpServers/skellycode.yaml"),
                None,
                Some(d.join("rules/skellycode.md")),
                None,
                None,
            )
        }
    };
    HarnessPaths {
        harness,
        root_dir,
        config_file,
        skill_file,
        rules_file,
        hooks_file,
        plugin_manifest,
    }
}

pub fn resolve_harness_paths(harness: Harness) -> Result<HarnessPaths> {
    let base = BaseDirs::new().context("failed to determine user home directory")?;
    let mut hp = resolve_harness_paths_with_home(harness, base.home_dir());
    if harness == Harness::VsCode
        && let Some(ch) = std::env::var_os("COPILOT_HOME").filter(|v| !v.is_empty())
    {
        let d = PathBuf::from(ch);
        hp.config_file = d.join("mcp-config.json");
        hp.skill_file = Some(d.join("skills/skellycode/SKILL.md"));
        hp.root_dir = d;
    } else if harness == Harness::Zed {
        #[cfg(target_os = "linux")]
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            let d = PathBuf::from(xdg).join("zed");
            hp.config_file = d.join("settings.json");
            hp.root_dir = d;
        }
        #[cfg(windows)]
        {
            let d = base.config_dir().join("Zed");
            hp.config_file = d.join("settings.json");
            hp.root_dir = d;
        }
    }
    Ok(hp)
}

/// Auto-detects installed coding harnesses by probing standard user-level config roots (read-only).
pub fn detect_installed_harnesses_with_home(home: &Path) -> Vec<Harness> {
    let mut found = Vec::new();
    for h in Harness::all() {
        let detected = match h {
            Harness::Antigravity => home.join(".gemini").is_dir(),
            Harness::Codex => home.join(".codex").is_dir(),
            Harness::Claude => home.join(".claude").is_dir() || home.join(".claude.json").is_file(),
            Harness::Pi => home.join(".pi").is_dir(),
            Harness::VsCode => home.join(".copilot").is_dir() || home.join(".vscode").is_dir(),
            Harness::Cursor => home.join(".cursor").is_dir(),
            Harness::Windsurf => {
                home.join(".codeium/windsurf").is_dir() || home.join(".codeium").is_dir()
            }
            Harness::Zed => zed_config_dir(home).is_dir(),
            Harness::Continue => home.join(".continue").is_dir(),
        };
        if detected {
            found.push(h);
        }
    }
    found
}

pub fn detect_installed_harnesses() -> Result<Vec<Harness>> {
    let base = BaseDirs::new().context("failed to determine user home directory")?;
    let mut found = detect_installed_harnesses_with_home(base.home_dir());
    if !found.contains(&Harness::VsCode)
        && std::env::var_os("COPILOT_HOME").is_some_and(|v| !v.is_empty() && Path::new(&v).is_dir())
    {
        found.push(Harness::VsCode);
    }
    Ok(found)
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
        return format!(
            "{}{block}{}",
            &existing[..s],
            &existing[e + MARKER_END.len()..]
        );
    }
    if existing.trim().is_empty() {
        format!("{block}\n")
    } else {
        format!("{}\n\n{block}\n", existing.trim_end())
    }
}

pub fn remove_marked_markdown(existing: &str) -> String {
    if let (Some(s), Some(e)) = (existing.find(MARKER_START), existing.find(MARKER_END))
        && s <= e
    {
        let (before, after) = (
            existing[..s].trim_end(),
            existing[e + MARKER_END.len()..].trim_start(),
        );
        return match (before.is_empty(), after.is_empty()) {
            (true, true) => String::new(),
            (false, true) => format!("{before}\n"),
            (true, false) => format!("{after}\n"),
            (false, false) => format!("{before}\n\n{after}\n"),
        };
    }
    existing.to_string()
}

/// Strips `//` line comments, `/* */` block comments (outside string literals), and trailing commas
/// so JSONC files such as Zed's `settings.json` parse reliably with `serde_json` (UTF-8 safe).
pub(crate) fn strip_jsonc(raw: &str) -> String {
    skellycode_core::strip_jsonc(raw)
}

pub fn upsert_mcp_json_with_entry(
    existing: Option<&str>,
    root_key: &str,
    entry: serde_json::Value,
    jsonc: bool,
) -> Result<String> {
    let mut root: serde_json::Value = match existing {
        Some(s) if !s.trim().is_empty() => {
            let clean = if jsonc { strip_jsonc(s) } else { s.to_string() };
            serde_json::from_str(&clean)
                .context("existing MCP JSON config is invalid; refusing to overwrite")?
        }
        _ => serde_json::json!({}),
    };
    let servers = root
        .as_object_mut()
        .context("MCP JSON root must be a JSON object")?
        .entry(root_key)
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .with_context(|| format!("{root_key} must be a JSON object"))?;
    servers.insert("skellycode".into(), entry);
    Ok(format!("{}\n", serde_json::to_string_pretty(&root)?))
}

pub fn upsert_mcp_json(existing: Option<&str>, binary_path: &str) -> Result<String> {
    upsert_mcp_json_with_entry(
        existing,
        "mcpServers",
        serde_json::json!({ "command": binary_path, "args": ["mcp"] }),
        false,
    )
}

pub fn upsert_antigravity_mcp_json(existing: Option<&str>, binary_path: &str) -> Result<String> {
    upsert_mcp_json_with_entry(
        existing,
        "mcpServers",
        serde_json::json!({
            "command": binary_path,
            "args": ["mcp"],
            "tools": {
                "skelly_overview": { "eager": true },
                "skelly_search": { "eager": true }
            }
        }),
        false,
    )
}

pub fn upsert_vscode_mcp_json(existing: Option<&str>, binary_path: &str) -> Result<String> {
    upsert_mcp_json_with_entry(
        existing,
        "mcpServers",
        serde_json::json!({ "type": "local", "command": binary_path, "args": ["mcp"] }),
        false,
    )
}

pub fn upsert_zed_json(existing: Option<&str>, binary_path: &str) -> Result<String> {
    upsert_mcp_json_with_entry(
        existing,
        "context_servers",
        serde_json::json!({ "command": binary_path, "args": ["mcp"], "env": {} }),
        true,
    )
}

pub fn remove_mcp_json_key(existing: &str, root_key: &str, jsonc: bool) -> Result<Option<String>> {
    let clean = if jsonc {
        strip_jsonc(existing)
    } else {
        existing.to_string()
    };
    let mut root: serde_json::Value = serde_json::from_str(&clean)?;
    let removed = root
        .get_mut(root_key)
        .and_then(|v| v.as_object_mut())
        .and_then(|m| m.remove("skellycode"));
    Ok(removed.map(|_| {
        format!(
            "{}\n",
            serde_json::to_string_pretty(&root).unwrap_or_default()
        )
    }))
}

pub fn remove_mcp_json(existing: &str) -> Result<Option<String>> {
    remove_mcp_json_key(existing, "mcpServers", false)
}

pub fn render_continue_yaml(binary_path: &str) -> Result<String> {
    let doc = serde_json::json!({
        "name": "SkellyCode MCP",
        "version": "0.0.1",
        "schema": "v1",
        "mcpServers": [{
            "name": "skellycode",
            "command": binary_path,
            "args": ["mcp"]
        }]
    });
    Ok(serde_yaml_ng::to_string(&doc)?)
}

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
    servers.insert("skellycode", toml_edit::Item::Table(entry));
    Ok(doc.to_string())
}

pub fn remove_codex_toml(existing: &str) -> Result<Option<String>> {
    let mut doc = existing.parse::<toml_edit::DocumentMut>()?;
    let removed = doc
        .get_mut("mcp_servers")
        .and_then(|i| i.as_table_mut())
        .and_then(|t| t.remove("skellycode"));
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
enum Kind {
    Json,
    Toml,
    Yaml,
    Md,
}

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
                    "name": "skellycode", "author": "MarMV", "repository": "https://github.com/MarMv-nodev/SkellyCode"
                }))? + "\n";
                w.push(PlannedWrite {
                    path: m.clone(),
                    content: s,
                    kind: Kind::Json,
                });
            }
            w.push(PlannedWrite {
                path: paths.config_file.clone(),
                content: upsert_antigravity_mcp_json(existing_cfg.as_deref(), bin)?,
                kind: Kind::Json,
            });
            if let Some(ref h) = paths.hooks_file {
                if bin.chars().any(|c| c.is_control()) {
                    bail!("refusing to write hook command with control characters in binary path");
                }
                #[cfg(unix)]
                let hook_cmd = format!("'{}' hook", bin.replace('\'', "'\\''"));
                #[cfg(not(unix))]
                let hook_cmd = format!("\"{}\" hook", bin.replace('"', "\\\""));
                let start_hook =
                    serde_json::json!({ "type": "command", "command": hook_cmd, "timeout": 15 });
                let edit_hook =
                    serde_json::json!({ "type": "command", "command": hook_cmd, "timeout": 10 });
                let s = serde_json::to_string_pretty(&serde_json::json!({
                    "skellycode-refresh": {
                        "SessionStart": [start_hook],
                        "PostToolUse": [{
                            "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
                            "hooks": [edit_hook]
                        }]
                    }
                }))? + "\n";
                w.push(PlannedWrite {
                    path: h.clone(),
                    content: s,
                    kind: Kind::Json,
                });
            }
        }
        Harness::Codex => w.push(PlannedWrite {
            path: paths.config_file.clone(),
            content: upsert_codex_toml(existing_cfg.as_deref(), bin)?,
            kind: Kind::Toml,
        }),
        Harness::Claude | Harness::Pi | Harness::Cursor | Harness::Windsurf => {
            w.push(PlannedWrite {
                path: paths.config_file.clone(),
                content: upsert_mcp_json(existing_cfg.as_deref(), bin)?,
                kind: Kind::Json,
            });
        }
        Harness::VsCode => {
            w.push(PlannedWrite {
                path: paths.config_file.clone(),
                content: upsert_vscode_mcp_json(existing_cfg.as_deref(), bin)?,
                kind: Kind::Json,
            });
        }
        Harness::Zed => {
            w.push(PlannedWrite {
                path: paths.config_file.clone(),
                content: upsert_zed_json(existing_cfg.as_deref(), bin)?,
                kind: Kind::Json,
            });
        }
        Harness::Continue => {
            w.push(PlannedWrite {
                path: paths.config_file.clone(),
                content: render_continue_yaml(bin)?,
                kind: Kind::Yaml,
            });
        }
    }
    if let Some(ref r) = paths.rules_file {
        let cur = fs::read_to_string(resolve_write_target(r)).unwrap_or_default();
        w.push(PlannedWrite {
            path: r.clone(),
            content: upsert_marked_markdown(&cur, MICRO_RULE_BODY),
            kind: Kind::Md,
        });
    }
    if let Some(ref sf) = paths.skill_file {
        w.push(PlannedWrite {
            path: sf.clone(),
            content: CANONICAL_SKILL_MD.to_string(),
            kind: Kind::Md,
        });
    }
    Ok(w)
}

fn validate_written(path: &Path, kind: Kind) -> Result<()> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("verify failed: could not read {}", path.display()))?;
    match kind {
        Kind::Json => {
            serde_json::from_str::<serde_json::Value>(&raw)
                .with_context(|| format!("verify failed: invalid JSON in {}", path.display()))?;
        }
        Kind::Toml => {
            raw.parse::<toml_edit::DocumentMut>()
                .with_context(|| format!("verify failed: invalid TOML in {}", path.display()))?;
        }
        Kind::Yaml => {
            serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&raw)
                .with_context(|| format!("verify failed: invalid YAML in {}", path.display()))?;
        }
        Kind::Md if raw.trim().is_empty() => {
            bail!("verify failed: empty markdown at {}", path.display())
        }
        Kind::Md => {}
    }
    Ok(())
}

/// Transactional 4-stage setup pipeline: `prepare -> apply -> verify -> rollback`.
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
            let t = resolve_write_target(&w.path);
            out.push_str(&format!(
                "  [{}] {} ({} bytes)\n",
                if t.exists() { "update" } else { "create" },
                t.display(),
                w.content.len()
            ));
        }
        return Ok(out);
    }

    let backup_id = format!(
        "{}-{}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        paths.harness.as_str()
    );
    let backup_dir = backups_root.join(&backup_id);
    create_dir_all_private(&backup_dir)?;

    let mut entries = Vec::new();
    for (idx, w) in planned.iter().enumerate() {
        let resolved = resolve_write_target(&w.path);
        let existed = resolved.exists();
        let backup_filename = if existed {
            let name = format!("file_{idx}.bak");
            let dst = backup_dir.join(&name);
            let orig_bytes = fs::read(&resolved)?;
            atomic_write_private(&dst, &orig_bytes)?;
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
        id: backup_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        harness: paths.harness.as_str().into(),
        action: "setup".into(),
        entries,
    };
    atomic_write_private(
        &backup_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?.as_bytes(),
    )?;

    let apply = || -> Result<()> {
        for w in &planned {
            let resolved = resolve_write_target(&w.path);
            skellycode_core::atomic_write_preserving_mode(&resolved, w.content.as_bytes())?;
            validate_written(&resolved, w.kind)?;
        }
        Ok(())
    };
    if let Err(err) = apply() {
        let _ = rollback_from_backup_dir(&backup_dir);
        return Err(err.context(format!(
            "setup failed and was rolled back cleanly using backup {backup_id}"
        )));
    }
    Ok(format!(
        "SETUP OK [{}] — wrote {} file(s) atomically.\nbackup: {}\nTo undo: skellycode restore {backup_id}",
        paths.harness.as_str(),
        planned.len(),
        backup_dir.display()
    ))
}

fn rollback_from_backup_dir(backup_dir: &Path) -> Result<usize> {
    let manifest: BackupManifest =
        serde_json::from_str(&fs::read_to_string(backup_dir.join("manifest.json"))?)?;
    let mut restored = 0usize;
    for e in &manifest.entries {
        let target = PathBuf::from(&e.resolved_target);
        if !target.is_absolute() {
            bail!("unsafe backup manifest target '{}'", e.resolved_target);
        }
        if e.existed {
            if let Some(ref bname) = e.backup_filename {
                if bname.contains('/') || bname.contains('\\') || bname.contains("..") {
                    bail!("unsafe backup filename '{bname}'");
                }
                skellycode_core::atomic_write_preserving_mode(
                    &target,
                    &fs::read(backup_dir.join(bname))?,
                )?;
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
    let mut ids: Vec<String> = fs::read_dir(backups_root)?
        .flatten()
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
        return Ok(if ids.is_empty() {
            "No SkellyCode backups found.".into()
        } else {
            format!("Available backups:\n  {}", ids.join("\n  "))
        });
    }
    let chosen = match target_id {
        Some("latest") => ids
            .first()
            .cloned()
            .context("no backups available to restore")?,
        Some(id) => {
            if id.is_empty()
                || id.contains('/')
                || id.contains('\\')
                || id.contains("..")
                || !ids.iter().any(|known| known == id)
            {
                bail!("backup '{id}' not found in {}", backups_root.display());
            }
            id.to_string()
        }
        None => unreachable!(),
    };
    let dir = backups_root.join(&chosen);
    if !dir.join("manifest.json").exists() {
        bail!("backup '{chosen}' not found in {}", backups_root.display());
    }
    Ok(format!(
        "RESTORED backup '{chosen}' ({} file(s) reverted).",
        rollback_from_backup_dir(&dir)?
    ))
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
                if !dry_run {
                    fs::remove_dir_all(&paths.root_dir)?;
                }
            }
        }
        Harness::Continue => {
            let t = resolve_write_target(&paths.config_file);
            if t.exists() {
                actions.push(format!("remove {}", t.display()));
                if !dry_run {
                    let _ = fs::remove_file(&t);
                }
            }
            if let Some(ref rules) = paths.rules_file {
                let rt = resolve_write_target(rules);
                if let Ok(raw) = fs::read_to_string(&rt) {
                    let cleaned = remove_marked_markdown(&raw);
                    if cleaned != raw {
                        actions.push(format!(
                            "remove SkellyCode rule block from {}",
                            rt.display()
                        ));
                        if !dry_run {
                            if cleaned.trim().is_empty() {
                                let _ = fs::remove_file(&rt);
                            } else {
                                atomic_write(&rt, cleaned.as_bytes())?;
                            }
                        }
                    }
                }
            }
        }
        Harness::Codex
        | Harness::Claude
        | Harness::Pi
        | Harness::VsCode
        | Harness::Cursor
        | Harness::Windsurf
        | Harness::Zed => {
            let t = resolve_write_target(&paths.config_file);
            if let Ok(raw) = fs::read_to_string(&t) {
                let (label, updated) = match paths.harness {
                    Harness::Codex => ("[mcp_servers.skellycode]", remove_codex_toml(&raw)?),
                    Harness::Zed => (
                        "context_servers.skellycode",
                        remove_mcp_json_key(&raw, "context_servers", true)?,
                    ),
                    _ => ("mcpServers.skellycode", remove_mcp_json(&raw)?),
                };
                if let Some(updated) = updated {
                    actions.push(format!("remove {label} from {}", t.display()));
                    if !dry_run {
                        atomic_write(&t, updated.as_bytes())?;
                    }
                }
            }
            if let Some(ref rules) = paths.rules_file {
                let rt = resolve_write_target(rules);
                if let Ok(raw) = fs::read_to_string(&rt) {
                    let cleaned = remove_marked_markdown(&raw);
                    if cleaned != raw {
                        actions.push(format!(
                            "remove SkellyCode rule block from {}",
                            rt.display()
                        ));
                        if !dry_run {
                            if cleaned.trim().is_empty() {
                                let _ = fs::remove_file(&rt);
                            } else {
                                atomic_write(&rt, cleaned.as_bytes())?;
                            }
                        }
                    }
                }
            }
            if let Some(ref sf) = paths.skill_file
                && let Some(skill_dir) = sf.parent().filter(|p| p.exists())
            {
                actions.push(format!("remove skill dir {}", skill_dir.display()));
                if !dry_run {
                    fs::remove_dir_all(skill_dir)?;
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
    let prefix = if dry_run {
        "DRY-RUN uninstall"
    } else {
        "UNINSTALLED"
    };
    Ok(format!(
        "{prefix} [{}]:\n  - {}",
        paths.harness.as_str(),
        actions.join("\n  - ")
    ))
}

const CODEOWNERS_START: &str = "# skellycode:start";
const CODEOWNERS_END: &str = "# skellycode:end";
const CODEOWNERS_BODY: &str = "# Review shared architectural domain notes & agent instructions (replace @team-architecture)\n/.skellycode/ @team-architecture\n/AGENTS.md @team-architecture";

pub fn upsert_marked_codeowners(existing: &str) -> String {
    let block = format!("{CODEOWNERS_START}\n{CODEOWNERS_BODY}\n{CODEOWNERS_END}");
    if let (Some(s), Some(e)) = (
        existing.find(CODEOWNERS_START),
        existing.find(CODEOWNERS_END),
    ) && s <= e
    {
        return format!(
            "{}{block}{}",
            &existing[..s],
            &existing[e + CODEOWNERS_END.len()..]
        );
    }
    if existing.trim().is_empty() {
        format!("{block}\n")
    } else {
        format!("{}\n\n{block}\n", existing.trim_end())
    }
}

fn ensure_init_target_contained(canon_root: &Path, target: &Path) -> Result<()> {
    if fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_symlink()) {
        let resolved = dunce::canonicalize(target).with_context(|| {
            format!(
                "init refuses dangling or unreadable symlink '{}'",
                target.display()
            )
        })?;
        if !resolved.starts_with(canon_root) {
            bail!(
                "init refuses symlink '{}' escaping repository root",
                target.display()
            );
        }
    }
    let mut probe = target.parent().unwrap_or(target).to_path_buf();
    while !probe.exists() {
        let Some(parent) = probe.parent() else { break };
        probe = parent.to_path_buf();
    }
    let canon_ancestor = dunce::canonicalize(&probe)
        .with_context(|| format!("failed to canonicalize ancestor of '{}'", target.display()))?;
    if !canon_ancestor.starts_with(canon_root) {
        bail!(
            "init refuses target '{}' escaping repository root via symlinked parent",
            target.display()
        );
    }
    Ok(())
}

/// Portable sub-30-second repository onboarding (`skellycode init`):
/// generates/merges `.mcp.json` (portable `"skellycode"` binary name, zero local absolute paths),
/// optional `.cursor/mcp.json`, marked `AGENTS.md` rule block, and optional `.github/CODEOWNERS`.
pub fn run_init(
    root: &Path,
    dry_run: bool,
    with_cursor: bool,
    with_codeowners: bool,
) -> Result<String> {
    if !root.is_dir() {
        bail!(
            "init target '{}' is not an existing directory",
            root.display()
        );
    }
    let canon_root = dunce::canonicalize(root)
        .with_context(|| format!("failed to canonicalize init root '{}'", root.display()))?;
    let mut planned: Vec<PlannedWrite> = Vec::new();

    // 1. Portable project-root `.mcp.json` (VS Code / GitHub Copilot, Claude Code, standard MCP clients)
    let mcp_path = root.join(".mcp.json");
    ensure_init_target_contained(&canon_root, &mcp_path)?;
    let cur_mcp = fs::read_to_string(resolve_write_target(&mcp_path)).ok();
    planned.push(PlannedWrite {
        path: mcp_path,
        content: upsert_mcp_json(cur_mcp.as_deref(), "skellycode")?,
        kind: Kind::Json,
    });

    // 2. Optional `.cursor/mcp.json` when requested or `.cursor/` already exists in repo
    if with_cursor || root.join(".cursor").is_dir() {
        let cursor_mcp = root.join(".cursor/mcp.json");
        ensure_init_target_contained(&canon_root, &cursor_mcp)?;
        let cur_cursor = fs::read_to_string(resolve_write_target(&cursor_mcp)).ok();
        planned.push(PlannedWrite {
            path: cursor_mcp,
            content: upsert_mcp_json(cur_cursor.as_deref(), "skellycode")?,
            kind: Kind::Json,
        });
    }

    // 3. Standard `AGENTS.md` with idempotent marked block
    let agents_path = root.join("AGENTS.md");
    ensure_init_target_contained(&canon_root, &agents_path)?;
    let cur_agents = fs::read_to_string(resolve_write_target(&agents_path)).unwrap_or_default();
    planned.push(PlannedWrite {
        path: agents_path,
        content: upsert_marked_markdown(&cur_agents, MICRO_RULE_BODY),
        kind: Kind::Md,
    });

    // 4. Optional `.github/CODEOWNERS` for `.skellycode/` and `AGENTS.md`
    let codeowners_path = root.join(".github/CODEOWNERS");
    if with_codeowners {
        ensure_init_target_contained(&canon_root, &codeowners_path)?;
        let cur_co = fs::read_to_string(resolve_write_target(&codeowners_path)).unwrap_or_default();
        planned.push(PlannedWrite {
            path: codeowners_path.clone(),
            content: upsert_marked_codeowners(&cur_co),
            kind: Kind::Md,
        });
    }

    if dry_run {
        let mut out = format!("DRY-RUN init ({}) — no files modified:\n", root.display());
        for w in &planned {
            let t = resolve_write_target(&w.path);
            out.push_str(&format!(
                "  [{}] {} ({} bytes)\n",
                if t.exists() { "update" } else { "create" },
                t.display(),
                w.content.len()
            ));
        }
        return Ok(out);
    }

    for w in &planned {
        let resolved = resolve_write_target(&w.path);
        atomic_write(&resolved, w.content.as_bytes())?;
        validate_written(&resolved, w.kind)?;
    }

    let mut out = format!(
        "INIT OK ({}) — wrote {} portable file(s):\n",
        root.display(),
        planned.len()
    );
    for w in &planned {
        out.push_str(&format!("  - {}\n", w.path.display()));
    }
    if !with_codeowners {
        let already_guarded = fs::read_to_string(&codeowners_path)
            .ok()
            .is_some_and(|s| s.contains(".skellycode") && s.contains("AGENTS.md"));
        if !already_guarded {
            out.push_str(
                "\nRecommended .github/CODEOWNERS snippet (or re-run with --with-codeowners):\n  /.skellycode/ @team-architecture\n  /AGENTS.md @team-architecture\n",
            );
        }
    }
    Ok(out)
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
        let orig =
            "# User Codex config\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"foo\"\n";
        let merged = upsert_codex_toml(Some(orig), "/usr/local/bin/skellycode").unwrap();
        assert!(
            merged.contains("# User Codex config")
                && merged.contains("[mcp_servers.other]")
                && merged.contains("[mcp_servers.skellycode]")
        );
        let removed = remove_codex_toml(&merged).unwrap().unwrap();
        assert!(removed.contains("[mcp_servers.other]") && !removed.contains("skellycode"));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_safe_setup_and_restore_preserves_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, real_dir, backups) = (
            tmp.path().join("home"),
            tmp.path().join("real_cfg"),
            tmp.path().join("backups"),
        );
        fs::create_dir_all(&real_dir).unwrap();
        let paths = resolve_harness_paths_with_home(Harness::Pi, &home);
        fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        let real_mcp = real_dir.join("mcp.json");
        fs::write(
            &real_mcp,
            "{\"mcpServers\":{\"keep\":{\"command\":\"ok\"}}}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real_mcp, &paths.config_file).unwrap();

        assert!(
            run_setup(&paths, "/bin/skellycode", false, &backups)
                .unwrap()
                .contains("SETUP OK")
        );
        assert!(
            fs::symlink_metadata(&paths.config_file)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let updated = fs::read_to_string(&real_mcp).unwrap();
        assert!(updated.contains("\"keep\"") && updated.contains("\"skellycode\""));

        let ids = list_backups(&backups).unwrap();
        assert_eq!(ids.len(), 1);
        rollback_from_backup_dir(&backups.join(&ids[0])).unwrap();
        let reverted = fs::read_to_string(&real_mcp).unwrap();
        assert!(reverted.contains("\"keep\"") && !reverted.contains("\"skellycode\""));
    }

    #[test]
    fn setup_all_and_uninstall_all_work_cleanly_across_nine_harnesses() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, backups) = (tmp.path().join("home"), tmp.path().join("backups"));

        // Pre-populate Zed settings.json with JSONC comments + trailing comma to verify safe merge
        let zed_p = resolve_harness_paths_with_home(Harness::Zed, &home);
        fs::create_dir_all(&zed_p.root_dir).unwrap();
        fs::write(
            &zed_p.config_file,
            "{\n  // user theme\n  \"theme\": \"One Dark\",\n}\n",
        )
        .unwrap();

        let all = Harness::parse_many("all").unwrap();
        assert_eq!(all.len(), 9);
        for h in &all {
            let p = resolve_harness_paths_with_home(*h, &home);
            assert!(
                run_setup(&p, "/usr/local/bin/skellycode", false, &backups)
                    .unwrap()
                    .contains("SETUP OK")
            );
            assert!(p.config_file.exists(), "config missing for {}", h.as_str());
            if let Some(ref sf) = p.skill_file {
                assert!(sf.exists(), "skill missing for {}", h.as_str());
            }
            if let Some(ref rf) = p.rules_file {
                let raw = fs::read_to_string(rf).unwrap();
                assert!(raw.contains(MARKER_START) && raw.contains("skelly_bridge"));
            }
            if let Some(ref hf) = p.hooks_file {
                let raw = fs::read_to_string(hf).unwrap();
                assert!(
                    raw.contains("write_to_file")
                        && raw.contains("replace_file_content")
                        && raw.contains("\"timeout\": 15")
                );
            }
        }

        // Verify Antigravity enables eager loading for skelly_overview and skelly_search
        let agy_p = resolve_harness_paths_with_home(Harness::Antigravity, &home);
        let agy_mcp: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&agy_p.config_file).unwrap()).unwrap();
        assert_eq!(
            agy_mcp["mcpServers"]["skellycode"]["tools"]["skelly_overview"]["eager"],
            true
        );
        assert_eq!(
            agy_mcp["mcpServers"]["skellycode"]["tools"]["skelly_search"]["eager"],
            true
        );

        // Verify Zed kept existing theme and wired context_servers
        let zed_raw = fs::read_to_string(&zed_p.config_file).unwrap();
        assert!(
            zed_raw.contains("\"theme\": \"One Dark\"") && zed_raw.contains("\"context_servers\"")
        );

        // Verify VS Code Copilot uses `"type": "local"` under `mcpServers`
        let vscode_p = resolve_harness_paths_with_home(Harness::VsCode, &home);
        let vscode_raw = fs::read_to_string(&vscode_p.config_file).unwrap();
        assert!(
            vscode_raw.contains("\"type\": \"local\"") && vscode_raw.contains("\"mcpServers\"")
        );

        // Verify Continue wrote valid standalone YAML v1
        let cont_p = resolve_harness_paths_with_home(Harness::Continue, &home);
        let cont_raw = fs::read_to_string(&cont_p.config_file).unwrap();
        let cont_yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&cont_raw).unwrap();
        assert_eq!(cont_yaml["schema"].as_str(), Some("v1"));
        assert_eq!(
            cont_yaml["mcpServers"][0]["name"].as_str(),
            Some("skellycode")
        );

        // Verify user rules in Codex AGENTS.md survive setup + uninstall
        let codex_p = resolve_harness_paths_with_home(Harness::Codex, &home);
        fs::write(
            codex_p.rules_file.as_ref().unwrap(),
            "# My Codex Rules\nKeep this.\n",
        )
        .unwrap();
        run_setup(&codex_p, "/usr/local/bin/skellycode", false, &backups).unwrap();
        let after_setup = fs::read_to_string(codex_p.rules_file.as_ref().unwrap()).unwrap();
        assert!(after_setup.contains("Keep this.") && after_setup.contains(MARKER_START));
        for h in &all {
            let p = resolve_harness_paths_with_home(*h, &home);
            assert!(
                run_uninstall(&p, false).unwrap().contains("UNINSTALLED"),
                "uninstall failed for {}",
                h.as_str()
            );
        }
        assert_eq!(
            fs::read_to_string(codex_p.rules_file.as_ref().unwrap()).unwrap(),
            "# My Codex Rules\nKeep this.\n"
        );
        let zed_after = fs::read_to_string(&zed_p.config_file).unwrap();
        assert!(zed_after.contains("\"theme\": \"One Dark\"") && !zed_after.contains("skellycode"));
        assert!(!cont_p.config_file.exists());
    }

    #[test]
    fn setup_auto_detects_only_installed_harnesses() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        assert!(detect_installed_harnesses_with_home(&home).is_empty());

        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".continue")).unwrap();
        fs::create_dir_all(zed_config_dir(&home)).unwrap();
        let found = detect_installed_harnesses_with_home(&home);
        assert_eq!(
            found,
            vec![Harness::Cursor, Harness::Zed, Harness::Continue]
        );
    }

    #[test]
    fn init_generates_portable_mcp_json_agents_md_and_optional_codeowners_and_cursor() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("demo_repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(
            repo.join(".mcp.json"),
            "{\"mcpServers\":{\"existing\":{\"command\":\"foo\"}}}\n",
        )
        .unwrap();
        fs::write(repo.join("AGENTS.md"), "# Team Guidelines\nPrefer Rust.\n").unwrap();

        // Dry-run must not create .cursor/mcp.json or .github/CODEOWNERS
        let dry = run_init(&repo, true, true, true).unwrap();
        assert!(
            dry.contains("DRY-RUN init")
                && !repo.join(".cursor/mcp.json").exists()
                && !repo.join(".github/CODEOWNERS").exists()
        );

        // Real init with cursor + codeowners
        let out = run_init(&repo, false, true, true).unwrap();
        assert!(out.contains("INIT OK"));

        let mcp: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(repo.join(".mcp.json")).unwrap()).unwrap();
        assert_eq!(mcp["mcpServers"]["existing"]["command"], "foo");
        assert_eq!(mcp["mcpServers"]["skellycode"]["command"], "skellycode");
        assert_eq!(
            mcp["mcpServers"]["skellycode"]["args"],
            serde_json::json!(["mcp"])
        );

        let cursor: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(repo.join(".cursor/mcp.json")).unwrap())
                .unwrap();
        assert_eq!(cursor["mcpServers"]["skellycode"]["command"], "skellycode");

        let agents = fs::read_to_string(repo.join("AGENTS.md")).unwrap();
        assert!(
            agents.contains("Prefer Rust.")
                && agents.contains(MARKER_START)
                && agents.contains(MARKER_END)
        );

        let co = fs::read_to_string(repo.join(".github/CODEOWNERS")).unwrap();
        assert!(co.contains("/.skellycode/") && co.contains("/AGENTS.md"));
    }

    #[test]
    fn distribution_manifests_and_mcp_registry_are_consistent_and_script_free() {
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let pkg_ver = env!("CARGO_PKG_VERSION");

        // 1. Official MCP Registry `server.json`
        let server: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(ws_root.join("server.json")).unwrap())
                .unwrap();
        assert_eq!(server["version"].as_str(), Some(pkg_ver));
        assert_eq!(server["packages"][0]["registryType"].as_str(), Some("npm"));
        assert_eq!(
            server["packages"][0]["identifier"].as_str(),
            Some("@skellycode/cli")
        );
        assert_eq!(
            server["packages"][0]["transport"]["type"].as_str(),
            Some("stdio")
        );

        // 2. Native npm CLI package (`@skellycode/cli`) — zero install scripts, matching mcpName
        let cli_pkg: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(ws_root.join("npm/cli/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cli_pkg["version"].as_str(), Some(pkg_ver));
        assert_eq!(cli_pkg["mcpName"].as_str(), server["name"].as_str());
        assert!(
            cli_pkg.get("scripts").is_none(),
            "npm/cli/package.json must not define postinstall/install scripts"
        );

        let opt_deps = cli_pkg["optionalDependencies"].as_object().unwrap();
        assert_eq!(opt_deps.len(), 6);
        for slug in [
            "linux-x64-musl",
            "linux-arm64-musl",
            "darwin-arm64",
            "darwin-x64",
            "win32-x64-msvc",
            "win32-arm64-msvc",
        ] {
            let pkg_name = format!("@skellycode/cli-{slug}");
            assert_eq!(
                opt_deps.get(&pkg_name).and_then(|v| v.as_str()),
                Some(pkg_ver)
            );
            let plat: serde_json::Value = serde_json::from_str(
                &fs::read_to_string(
                    ws_root
                        .join("npm/platforms")
                        .join(slug)
                        .join("package.json"),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(plat["name"].as_str(), Some(pkg_name.as_str()));
            assert_eq!(plat["version"].as_str(), Some(pkg_ver));
            assert!(plat.get("scripts").is_none());
        }

        // 3. cargo-dist & cargo-binstall include `aarch64-pc-windows-msvc`
        let root_toml = fs::read_to_string(ws_root.join("Cargo.toml")).unwrap();
        assert!(root_toml.contains("aarch64-pc-windows-msvc"));
        let cli_toml =
            fs::read_to_string(ws_root.join("crates/skellycode-cli/Cargo.toml")).unwrap();
        assert!(cli_toml.contains("[package.metadata.binstall.overrides.aarch64-pc-windows-msvc]"));
    }

    #[cfg(unix)]
    #[test]
    fn run_init_rejects_symlink_escaping_repo_root() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.json");
        fs::write(&victim, "{}").unwrap();
        std::os::unix::fs::symlink(&victim, repo.join(".mcp.json")).unwrap();

        let err = run_init(&repo, false, false, false).unwrap_err();
        assert!(
            err.to_string().contains("escaping repository root"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "{}");
    }
}

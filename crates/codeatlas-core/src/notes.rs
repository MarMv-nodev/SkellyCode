use crate::identity::{ProjectIdentity, ProjectPaths, get_or_create_machine_id};
use crate::model::SemanticAnnotation;
use crate::redact::redact_sensitive;
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use ulid::Ulid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceMode {
    Solo,
    Team,
}

impl PersistenceMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Solo => "solo",
            Self::Team => "team",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualConfig {
    #[serde(default)]
    pub auto_update: bool,
}

impl Default for VisualConfig {
    fn default() -> Self {
        Self { auto_update: false }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default = "default_mode")]
    pub mode: PersistenceMode,
    #[serde(default)]
    pub visual: VisualConfig,
    #[serde(default = "default_embeddings")]
    pub embeddings: String,
}

fn default_mode() -> PersistenceMode {
    PersistenceMode::Solo
}

fn default_embeddings() -> String {
    "auto".to_string()
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            mode: PersistenceMode::Solo,
            visual: VisualConfig::default(),
            embeddings: default_embeddings(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectManifest {
    pub project_id: String,
    pub canonical_remote: Option<String>,
    pub root_commit: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DomainFrontmatter {
    target_id: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    invariants: Vec<String>,
    content_hash: String,
    lamport: u64,
    machine_id: String,
    updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AnnotationEvent {
    ulid: String,
    action: String,
    target_id: String,
    content_hash: String,
    lamport: u64,
    machine_id: String,
    updated_at: String,
}

/// Determines active persistence mode:
/// - If local solo config explicitly sets `mode = "solo"`, honor it.
/// - Else if `<repo>/.codeatlas/` exists, auto-detect `Team` mode.
/// - Else default to `Solo`.
pub fn detect_active_mode(paths: &ProjectPaths) -> PersistenceMode {
    let solo_cfg_path = paths.solo_data_dir.join("config.toml");
    if let Ok(raw) = fs::read_to_string(&solo_cfg_path) {
        if let Ok(cfg) = toml::from_str::<ProjectConfig>(&raw) {
            if cfg.mode == PersistenceMode::Solo && paths.team_data_dir.exists() {
                return PersistenceMode::Solo;
            }
            if cfg.mode == PersistenceMode::Team {
                return PersistenceMode::Team;
            }
        }
    }
    if paths.team_data_dir.exists() {
        PersistenceMode::Team
    } else {
        PersistenceMode::Solo
    }
}

pub fn load_effective_config(paths: &ProjectPaths) -> ProjectConfig {
    let mode = detect_active_mode(paths);
    let primary = match mode {
        PersistenceMode::Team => paths.team_data_dir.join("config.toml"),
        PersistenceMode::Solo => paths.solo_data_dir.join("config.toml"),
    };
    let mut cfg = fs::read_to_string(&primary)
        .ok()
        .and_then(|s| toml::from_str::<ProjectConfig>(&s).ok())
        .unwrap_or_default();
    cfg.mode = mode;
    cfg
}

pub fn ensure_manifest(identity: &ProjectIdentity, dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let manifest_path = dir.join("manifest.toml");
    let mut manifest = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| toml::from_str::<ProjectManifest>(&s).ok())
        .unwrap_or(ProjectManifest {
            project_id: identity.project_id.clone(),
            canonical_remote: identity.remote_url.clone(),
            root_commit: identity.root_commit.clone(),
            aliases: Vec::new(),
        });

    if manifest.project_id != identity.project_id {
        if !manifest.aliases.contains(&manifest.project_id) {
            manifest.aliases.push(manifest.project_id.clone());
        }
        manifest.project_id = identity.project_id.clone();
    }
    if manifest.canonical_remote.is_none() {
        manifest.canonical_remote = identity.remote_url.clone();
    }
    if manifest.root_commit.is_none() {
        manifest.root_commit = identity.root_commit.clone();
    }
    manifest.aliases.sort();
    manifest.aliases.dedup();

    let rendered = toml::to_string_pretty(&manifest)?;
    atomic_write(&manifest_path, rendered.as_bytes())
}

pub fn slug_for_target(target_id: &str) -> String {
    let mut out = String::with_capacity(target_id.len());
    for ch in target_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    let hash = blake3::hash(target_id.as_bytes()).to_hex();
    let prefix: String = trimmed.chars().take(48).collect();
    format!("{prefix}_{}", &hash[..6])
}

fn render_domain_markdown(fm: &DomainFrontmatter, summary: &str) -> Result<String> {
    let yaml = serde_yaml_ng::to_string(fm)?;
    Ok(format!("---\n{yaml}---\n\n{}\n", summary.trim()))
}

fn parse_domain_markdown(raw: &str, source_layer: &str) -> Option<SemanticAnnotation> {
    let rest = raw.strip_prefix("---\n")?;
    let end = rest.find("\n---\n")?;
    let yaml_str = &rest[..end];
    let body = rest[end + 5..].trim().to_string();
    let fm: DomainFrontmatter = serde_yaml_ng::from_str(yaml_str).ok()?;
    Some(SemanticAnnotation {
        target_id: fm.target_id,
        source_layer: source_layer.to_string(),
        summary: body,
        tags: fm.tags,
        invariants: fm.invariants,
        content_hash: fm.content_hash,
        lamport: fm.lamport,
        machine_id: fm.machine_id,
        updated_at: fm.updated_at,
        stale: false,
    })
}

fn read_annotations_from_dir(dir: &Path, source_layer: &str) -> Vec<SemanticAnnotation> {
    let domains_dir = dir.join("domains");
    let Ok(entries) = fs::read_dir(&domains_dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Some(ann) = parse_domain_markdown(&raw, source_layer) {
                list.push(ann);
            }
        }
    }
    list
}

/// Loads unified 3-tier overlay of annotations:
/// Tier 3 (Team `.codeatlas/`) -> overlaid by Tier 2 (Personal Vault) -> overlaid by Tier 1 (Solo Local).
pub fn load_merged_annotations(paths: &ProjectPaths) -> Vec<SemanticAnnotation> {
    let mut merged: BTreeMap<String, SemanticAnnotation> = BTreeMap::new();
    for ann in read_annotations_from_dir(&paths.team_data_dir, "team") {
        merged.insert(ann.target_id.clone(), ann);
    }
    for ann in read_annotations_from_dir(&paths.vault_project_dir, "vault") {
        merged.insert(ann.target_id.clone(), ann);
    }
    for ann in read_annotations_from_dir(&paths.solo_data_dir, "solo") {
        merged.insert(ann.target_id.clone(), ann);
    }
    merged.into_values().collect()
}

/// Writes an annotation to the currently active persistence layer (Solo Local, Personal Vault when
/// initialized, or Team `.codeatlas/`), applying mandatory `<private>` and secret redaction.
pub fn write_annotation(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    target_id: &str,
    summary: &str,
    tags: &[String],
    invariants: &[String],
    content_hash: &str,
) -> Result<(SemanticAnnotation, PathBuf)> {
    let mode = detect_active_mode(paths);
    let vault_root = paths
        .vault_project_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&paths.vault_project_dir);
    let (base_dir, layer_label) = match mode {
        PersistenceMode::Team => (&paths.team_data_dir, "team"),
        PersistenceMode::Solo if crate::vault::is_vault_initialized(vault_root) => {
            (&paths.vault_project_dir, "vault")
        }
        PersistenceMode::Solo => (&paths.solo_data_dir, "solo"),
    };
    ensure_manifest(identity, base_dir)?;

    let domains_dir = base_dir.join("domains");
    let events_dir = base_dir.join("events");
    fs::create_dir_all(&domains_dir)?;
    fs::create_dir_all(&events_dir)?;

    let slug = slug_for_target(target_id);
    let md_path = domains_dir.join(format!("{slug}.md"));

    // Compute next Lamport clock
    let prev_lamport = fs::read_to_string(&md_path)
        .ok()
        .and_then(|raw| parse_domain_markdown(&raw, mode.as_str()))
        .map(|a| a.lamport)
        .unwrap_or(0);
    let lamport = prev_lamport + 1;
    let machine_id = get_or_create_machine_id()?;
    let updated_at = Utc::now().to_rfc3339();

    let clean_summary = redact_sensitive(summary);
    let clean_tags: Vec<String> = tags
        .iter()
        .map(|t| redact_sensitive(t).trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let clean_invariants: Vec<String> = invariants
        .iter()
        .map(|i| redact_sensitive(i).trim().to_string())
        .filter(|i| !i.is_empty())
        .collect();

    let fm = DomainFrontmatter {
        target_id: target_id.to_string(),
        tags: clean_tags.clone(),
        invariants: clean_invariants.clone(),
        content_hash: content_hash.to_string(),
        lamport,
        machine_id: machine_id.clone(),
        updated_at: updated_at.clone(),
    };

    let md = render_domain_markdown(&fm, &clean_summary)?;
    atomic_write(&md_path, md.as_bytes())?;

    // Append-only per-machine event log (zero Git conflicts)
    let event = AnnotationEvent {
        ulid: Ulid::generate().to_string().to_ascii_lowercase(),
        action: "upsert_annotation".to_string(),
        target_id: target_id.to_string(),
        content_hash: content_hash.to_string(),
        lamport,
        machine_id: machine_id.clone(),
        updated_at: updated_at.clone(),
    };
    let event_file = events_dir.join(format!("{machine_id}.jsonl"));
    let mut line = serde_json::to_string(&event)?;
    line.push('\n');
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&event_file)?;
    f.write_all(line.as_bytes())?;

    let ann = SemanticAnnotation {
        target_id: target_id.to_string(),
        source_layer: layer_label.to_string(),
        summary: clean_summary,
        tags: clean_tags,
        invariants: clean_invariants,
        content_hash: content_hash.to_string(),
        lamport,
        machine_id,
        updated_at,
        stale: false,
    };
    Ok((ann, md_path))
}

/// Switches a project between Solo Local and Team Shared (`.codeatlas/`) modes.
pub fn switch_persistence_mode(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    target_mode: PersistenceMode,
) -> Result<String> {
    match target_mode {
        PersistenceMode::Team => {
            fs::create_dir_all(&paths.team_data_dir)?;
            ensure_manifest(identity, &paths.team_data_dir)?;
            let mut cfg = load_effective_config(paths);
            cfg.mode = PersistenceMode::Team;
            let cfg_str = toml::to_string_pretty(&cfg)?;
            atomic_write(&paths.team_data_dir.join("config.toml"), cfg_str.as_bytes())?;

            // Clear any solo override so team mode is active
            if paths.solo_data_dir.join("config.toml").exists() {
                atomic_write(&paths.solo_data_dir.join("config.toml"), cfg_str.as_bytes())?;
            }

            // Copy existing solo domain annotations into `.codeatlas/domains/`
            let mut copied = 0usize;
            let solo_domains = paths.solo_data_dir.join("domains");
            let team_domains = paths.team_data_dir.join("domains");
            if solo_domains.is_dir() {
                fs::create_dir_all(&team_domains)?;
                for entry in fs::read_dir(&solo_domains)?.flatten() {
                    let src = entry.path();
                    if src.extension().and_then(|e| e.to_str()) == Some("md") {
                        let dst = team_domains.join(entry.file_name());
                        fs::copy(&src, &dst)?;
                        copied += 1;
                    }
                }
            }
            Ok(format!(
                "Switched to TEAM mode at {} (migrated {copied} annotation file(s); graph.db remains local in {}).",
                paths.team_data_dir.display(),
                paths.db_path.display()
            ))
        }
        PersistenceMode::Solo => {
            fs::create_dir_all(&paths.solo_data_dir)?;
            ensure_manifest(identity, &paths.solo_data_dir)?;
            let mut cfg = load_effective_config(paths);
            cfg.mode = PersistenceMode::Solo;
            let cfg_str = toml::to_string_pretty(&cfg)?;
            atomic_write(&paths.solo_data_dir.join("config.toml"), cfg_str.as_bytes())?;
            Ok(format!(
                "Switched to SOLO mode at {} (new annotations stay local; existing repo files untouched).",
                paths.solo_data_dir.display()
            ))
        }
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        Ulid::generate()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, bytes)
        .with_context(|| format!("failed writing temp file {}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .with_context(|| format!("failed renaming temp file into {}", path.display()))?;
    Ok(())
}

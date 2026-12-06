use crate::fs_sec::{
    atomic_write as fs_atomic_write, atomic_write_private, create_dir_all_private,
};
use crate::identity::{ProjectIdentity, ProjectPaths, get_or_create_machine_id};
use crate::model::SemanticAnnotation;
use crate::redact::redact_sensitive;
use crate::sanitize::{sanitize_inline_untrusted, sanitize_untrusted_text};
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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
pub struct ProjectConfig {
    #[serde(default = "default_mode")]
    pub mode: PersistenceMode,
    #[serde(default = "default_embeddings")]
    pub embeddings: String,
    #[serde(default)]
    pub embeddings_model: Option<String>,
}

fn default_mode() -> PersistenceMode {
    PersistenceMode::Solo
}
fn default_embeddings() -> String {
    "auto".into()
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            mode: PersistenceMode::Solo,
            embeddings: default_embeddings(),
            embeddings_model: None,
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
pub(crate) struct DomainFrontmatter {
    pub target_id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub invariants: Vec<String>,
    pub content_hash: String,
    pub lamport: u64,
    pub machine_id: String,
    pub updated_at: String,
}

pub(crate) fn parse_frontmatter_md(raw: &str) -> Option<(DomainFrontmatter, String)> {
    let norm = if raw.contains('\r') {
        std::borrow::Cow::Owned(raw.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let rest = norm.strip_prefix("---\n")?;
    let (fm_str, body) = if let Some(end) = rest.find("\n---\n") {
        (&rest[..end], rest[end + 5..].trim())
    } else {
        let fm_only = rest.strip_suffix("\n---")?;
        (fm_only, "")
    };
    let fm: DomainFrontmatter = serde_yaml_ng::from_str(fm_str).ok()?;
    Some((fm, body.to_string()))
}

pub(crate) fn render_frontmatter_md(fm: &DomainFrontmatter, body: &str) -> Result<String> {
    Ok(format!(
        "---\n{}---\n\n{}\n",
        serde_yaml_ng::to_string(fm)?,
        body.trim()
    ))
}

pub fn detect_active_mode(paths: &ProjectPaths) -> PersistenceMode {
    if let Some(cfg) = fs::read_to_string(paths.solo_data_dir.join("config.toml"))
        .ok()
        .and_then(|s| toml::from_str::<ProjectConfig>(&s).ok())
    {
        if cfg.mode == PersistenceMode::Team {
            return PersistenceMode::Team;
        }
        if cfg.mode == PersistenceMode::Solo && paths.team_data_dir.exists() {
            return PersistenceMode::Solo;
        }
    }
    if let Some(cfg) = fs::read_to_string(paths.team_data_dir.join("config.toml"))
        .ok()
        .and_then(|s| toml::from_str::<ProjectConfig>(&s).ok())
    {
        return cfg.mode;
    }
    if paths.team_data_dir.exists() {
        PersistenceMode::Team
    } else {
        PersistenceMode::Solo
    }
}

pub fn load_effective_config(paths: &ProjectPaths) -> ProjectConfig {
    let mode = detect_active_mode(paths);
    let base = match mode {
        PersistenceMode::Team => &paths.team_data_dir,
        PersistenceMode::Solo => &paths.solo_data_dir,
    };
    let mut cfg = fs::read_to_string(base.join("config.toml"))
        .ok()
        .and_then(|s| toml::from_str::<ProjectConfig>(&s).ok())
        .unwrap_or_default();
    cfg.mode = mode;
    cfg
}

pub fn ensure_manifest(identity: &ProjectIdentity, dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join("manifest.toml");
    let mut m = fs::read_to_string(&path)
        .ok()
        .and_then(|s| toml::from_str::<ProjectManifest>(&s).ok())
        .unwrap_or(ProjectManifest {
            project_id: identity.project_id.clone(),
            canonical_remote: identity.remote_url.clone(),
            root_commit: identity.root_commit.clone(),
            aliases: Vec::new(),
        });
    if m.project_id != identity.project_id {
        if !m.aliases.contains(&m.project_id) {
            m.aliases.push(m.project_id.clone());
        }
        m.project_id = identity.project_id.clone();
    }
    if m.canonical_remote.is_none() {
        m.canonical_remote = identity.remote_url.clone();
    }
    if m.root_commit.is_none() {
        m.root_commit = identity.root_commit.clone();
    }
    m.aliases.sort();
    m.aliases.dedup();
    atomic_write(&path, toml::to_string_pretty(&m)?.as_bytes())
}

pub fn slug_for_target(target_id: &str) -> String {
    let slug: String = target_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let prefix: String = slug.trim_matches('_').chars().take(48).collect();
    format!(
        "{prefix}_{}",
        &blake3::hash(target_id.as_bytes()).to_hex()[..16]
    )
}

fn read_annotations_from_dir(dir: &Path, layer: &str) -> Vec<SemanticAnnotation> {
    let Ok(entries) = fs::read_dir(dir.join("domains")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            (p.extension().and_then(|x| x.to_str()) == Some("md"))
                .then(|| fs::read_to_string(&p).ok())
                .flatten()
                .and_then(|raw| parse_frontmatter_md(&raw))
                .map(|(fm, summary)| SemanticAnnotation {
                    target_id: sanitize_inline_untrusted(&fm.target_id),
                    source_layer: layer.into(),
                    summary: sanitize_untrusted_text(&redact_sensitive(&summary)),
                    tags: fm
                        .tags
                        .into_iter()
                        .map(|t| sanitize_inline_untrusted(&redact_sensitive(&t)))
                        .filter(|t| !t.is_empty())
                        .collect(),
                    invariants: fm
                        .invariants
                        .into_iter()
                        .map(|i| sanitize_inline_untrusted(&redact_sensitive(&i)))
                        .filter(|i| !i.is_empty())
                        .collect(),
                    content_hash: fm.content_hash,
                    lamport: fm.lamport,
                    machine_id: fm.machine_id,
                    updated_at: fm.updated_at,
                    stale: false,
                })
        })
        .collect()
}

/// Fast metadata-only fingerprint of the 3 annotation directories and mode configs (0 file content reads).
pub fn annotations_fingerprint(paths: &ProjectPaths) -> String {
    let mut entries: Vec<(String, u64, u128)> = Vec::new();
    for (dir, layer) in [
        (&paths.team_data_dir, "t"),
        (&paths.vault_project_dir, "v"),
        (&paths.solo_data_dir, "s"),
    ] {
        if let Ok(m) = fs::metadata(dir.join("config.toml")) {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            entries.push((format!("{layer}:config.toml"), m.len(), mt));
        }
        let Ok(rd) = fs::read_dir(dir.join("domains")) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("md") {
                continue;
            }
            if let Ok(m) = e.metadata() {
                let mt = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                entries.push((
                    format!("{layer}:{}", e.file_name().to_string_lossy()),
                    m.len(),
                    mt,
                ));
            }
        }
    }
    if entries.is_empty() {
        return "empty".into();
    }
    entries.sort_unstable();
    let mut h = blake3::Hasher::new();
    for (k, sz, mt) in entries {
        h.update(k.as_bytes());
        h.update(&sz.to_le_bytes());
        h.update(&mt.to_le_bytes());
    }
    h.finalize().to_hex()[..16].to_string()
}

/// 3-tier overlay: Team `.skellycode/` -> Personal Vault -> Solo Local.
pub fn load_merged_annotations(paths: &ProjectPaths) -> Vec<SemanticAnnotation> {
    let mut merged = BTreeMap::new();
    for (dir, layer) in [
        (&paths.team_data_dir, "team"),
        (&paths.vault_project_dir, "vault"),
        (&paths.solo_data_dir, "solo"),
    ] {
        for ann in read_annotations_from_dir(dir, layer) {
            merged.insert(ann.target_id.clone(), ann);
        }
    }
    merged.into_values().collect()
}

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
        .and_then(Path::parent)
        .unwrap_or(&paths.vault_project_dir);
    let (base_dir, layer_label) = match mode {
        PersistenceMode::Team => (&paths.team_data_dir, "team"),
        PersistenceMode::Solo if crate::vault::is_vault_initialized(vault_root) => {
            (&paths.vault_project_dir, "vault")
        }
        PersistenceMode::Solo => (&paths.solo_data_dir, "solo"),
    };
    let is_private = layer_label != "team";
    if is_private {
        create_dir_all_private(base_dir)?;
    }
    ensure_manifest(identity, base_dir)?;
    let domains_dir = base_dir.join("domains");
    if is_private {
        create_dir_all_private(&domains_dir)?;
    } else {
        fs::create_dir_all(&domains_dir)?;
    }

    let slug = slug_for_target(target_id);
    let md_path = domains_dir.join(format!("{slug}.md"));
    let max_existing_lamport = [
        &paths.team_data_dir,
        &paths.vault_project_dir,
        &paths.solo_data_dir,
    ]
    .iter()
    .filter_map(|d| fs::read_to_string(d.join("domains").join(format!("{slug}.md"))).ok())
    .filter_map(|r| parse_frontmatter_md(&r))
    .map(|(f, _)| f.lamport)
    .max()
    .unwrap_or(0);
    let lamport = max_existing_lamport + 1;
    let machine_id = get_or_create_machine_id()?;
    let updated_at = Utc::now().to_rfc3339();
    let clean_target_id = sanitize_inline_untrusted(target_id);
    let clean_summary = sanitize_untrusted_text(&redact_sensitive(summary));
    let clean_vec = |xs: &[String]| -> Vec<String> {
        xs.iter()
            .map(|s| sanitize_inline_untrusted(&redact_sensitive(s)))
            .filter(|s| !s.is_empty())
            .collect()
    };
    let (clean_tags, clean_invariants) = (clean_vec(tags), clean_vec(invariants));

    let fm = DomainFrontmatter {
        target_id: clean_target_id.clone(),
        tags: clean_tags.clone(),
        invariants: clean_invariants.clone(),
        content_hash: content_hash.into(),
        lamport,
        machine_id: machine_id.clone(),
        updated_at: updated_at.clone(),
    };
    fs_atomic_write(
        &md_path,
        render_frontmatter_md(&fm, &clean_summary)?.as_bytes(),
        is_private,
    )?;

    Ok((
        SemanticAnnotation {
            target_id: clean_target_id,
            source_layer: layer_label.into(),
            summary: clean_summary,
            tags: clean_tags,
            invariants: clean_invariants,
            content_hash: content_hash.into(),
            lamport,
            machine_id,
            updated_at,
            stale: false,
        },
        md_path,
    ))
}

pub fn switch_persistence_mode(
    identity: &ProjectIdentity,
    paths: &ProjectPaths,
    target_mode: PersistenceMode,
) -> Result<String> {
    let mut cfg = load_effective_config(paths);
    cfg.mode = target_mode;
    let cfg_str = toml::to_string_pretty(&cfg)?;
    match target_mode {
        PersistenceMode::Team => {
            fs::create_dir_all(&paths.team_data_dir)?;
            ensure_manifest(identity, &paths.team_data_dir)?;
            atomic_write(&paths.team_data_dir.join("config.toml"), cfg_str.as_bytes())?;
            if paths.solo_data_dir.join("config.toml").exists() {
                atomic_write(&paths.solo_data_dir.join("config.toml"), cfg_str.as_bytes())?;
            }
            let mut copied = 0;
            let (src_d, dst_d) = (
                paths.solo_data_dir.join("domains"),
                paths.team_data_dir.join("domains"),
            );
            if src_d.is_dir() {
                fs::create_dir_all(&dst_d)?;
                for e in fs::read_dir(&src_d)?.flatten() {
                    if e.path().extension().and_then(|x| x.to_str()) == Some("md") {
                        fs::copy(e.path(), dst_d.join(e.file_name()))?;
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
            create_dir_all_private(&paths.solo_data_dir)?;
            ensure_manifest(identity, &paths.solo_data_dir)?;
            atomic_write_private(&paths.solo_data_dir.join("config.toml"), cfg_str.as_bytes())?;
            Ok(format!(
                "Switched to SOLO mode at {} (new annotations stay local; existing repo files untouched).",
                paths.solo_data_dir.display()
            ))
        }
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs_atomic_write(path, bytes, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_config_embeddings_model_is_optional_and_backwards_compatible() {
        assert_eq!(ProjectConfig::default().embeddings_model, None);

        let legacy: ProjectConfig =
            toml::from_str("mode = \"solo\"\nembeddings = \"auto\"\n").unwrap();
        assert_eq!(legacy.embeddings, "auto");
        assert_eq!(legacy.embeddings_model, None);

        let with_model: ProjectConfig = toml::from_str(
            "mode = \"team\"\nembeddings = \"on\"\nembeddings_model = \"org/custom-v1\"\n",
        )
        .unwrap();
        assert_eq!(with_model.mode, PersistenceMode::Team);
        assert_eq!(
            with_model.embeddings_model.as_deref(),
            Some("org/custom-v1")
        );
    }
}

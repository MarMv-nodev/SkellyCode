use crate::fs_sec::{atomic_write as fs_atomic_write, create_dir_all_private};
use crate::identity::{ProjectIdentity, ProjectPaths};
use crate::model::SemanticAnnotation;
use crate::redact::redact_sensitive;
use crate::sanitize::{sanitize_inline_untrusted, sanitize_untrusted_text};
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default = "default_embeddings")]
    pub embeddings: String,
    #[serde(default)]
    pub embeddings_model: Option<String>,
}

fn default_embeddings() -> String {
    "auto".into()
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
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

pub fn load_effective_config(paths: &ProjectPaths) -> ProjectConfig {
    fs::read_to_string(paths.data_dir.join("config.toml"))
        .ok()
        .and_then(|s| toml::from_str::<ProjectConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn ensure_manifest(identity: &ProjectIdentity, dir: &Path) -> Result<()> {
    create_dir_all_private(dir)?;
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
    fs_atomic_write(&path, toml::to_string_pretty(&m)?.as_bytes(), true)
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

fn read_annotations_from_dir(dir: &Path) -> Vec<SemanticAnnotation> {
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
                    updated_at: fm.updated_at,
                    stale: false,
                })
        })
        .collect()
}

/// Fast metadata-only fingerprint of the local annotation directory and `config.toml` (0 file content reads).
pub fn annotations_fingerprint(paths: &ProjectPaths) -> String {
    let mut entries: Vec<(String, u64, u128)> = Vec::new();
    let dir = &paths.data_dir;
    if let Ok(m) = fs::metadata(dir.join("config.toml")) {
        let mt = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        entries.push(("config.toml".into(), m.len(), mt));
    }
    if let Ok(rd) = fs::read_dir(dir.join("domains")) {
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
                entries.push((e.file_name().to_string_lossy().into_owned(), m.len(), mt));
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

/// Load local domain annotations from `~/.local/share/skellycode/projects/<id>/domains/`.
pub fn load_annotations(paths: &ProjectPaths) -> Vec<SemanticAnnotation> {
    let mut merged = BTreeMap::new();
    for ann in read_annotations_from_dir(&paths.data_dir) {
        merged.insert(ann.target_id.clone(), ann);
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
    let base_dir = &paths.data_dir;
    create_dir_all_private(base_dir)?;
    ensure_manifest(identity, base_dir)?;
    let domains_dir = base_dir.join("domains");
    create_dir_all_private(&domains_dir)?;

    let slug = slug_for_target(target_id);
    let md_path = domains_dir.join(format!("{slug}.md"));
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
        updated_at: updated_at.clone(),
    };
    fs_atomic_write(
        &md_path,
        render_frontmatter_md(&fm, &clean_summary)?.as_bytes(),
        true,
    )?;

    Ok((
        SemanticAnnotation {
            target_id: clean_target_id,
            summary: clean_summary,
            tags: clean_tags,
            invariants: clean_invariants,
            content_hash: content_hash.into(),
            updated_at,
            stale: false,
        },
        md_path,
    ))
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs_atomic_write(path, bytes, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_config_is_backwards_compatible_with_legacy_mode_keys() {
        assert_eq!(ProjectConfig::default().embeddings_model, None);

        let legacy: ProjectConfig =
            toml::from_str("mode = \"solo\"\nembeddings = \"auto\"\n").unwrap();
        assert_eq!(legacy.embeddings, "auto");
        assert_eq!(legacy.embeddings_model, None);

        let with_model: ProjectConfig = toml::from_str(
            "mode = \"team\"\nembeddings = \"on\"\nembeddings_model = \"org/custom-v1\"\n",
        )
        .unwrap();
        assert_eq!(with_model.embeddings, "on");
        assert_eq!(
            with_model.embeddings_model.as_deref(),
            Some("org/custom-v1")
        );
    }

    #[test]
    fn frontmatter_parser_ignores_legacy_lamport_and_machine_id() {
        let raw = "---\ntarget_id: dir:src\ntags:\n  - core\ninvariants:\n  - local-only\ncontent_hash: abc123\nlamport: 7\nmachine_id: m1\nupdated_at: 2026-12-01T00:00:00Z\n---\n\nCore module.\n";
        let (fm, body) = parse_frontmatter_md(raw).expect("legacy note should parse");
        assert_eq!(fm.target_id, "dir:src");
        assert_eq!(fm.content_hash, "abc123");
        assert_eq!(body, "Core module.");
    }
}

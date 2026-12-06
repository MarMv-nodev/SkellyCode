//! Tier 2 Solo-Synced persistence ("SkellyCode Vault"): private plain-text Git sync with Lamport merging.

use crate::fs_sec::{atomic_write_private, create_dir_all_private};
use crate::identity::{base_data_dir, get_or_create_machine_id, strip_url_credentials};
use crate::model::base64_encode;
use crate::notes::{DomainFrontmatter, parse_frontmatter_md, render_frontmatter_md};
use crate::redact::redact_sensitive;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use ulid::Ulid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub vault_dir: PathBuf,
    pub remote_url: Option<String>,
    pub project_count: usize,
    pub dirty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeOutcome {
    pub merged_markdown: String,
    pub conflict_note: Option<String>,
    pub winner_machine: String,
}

pub fn default_vault_dir() -> Result<PathBuf> {
    Ok(base_data_dir()?.join("vault"))
}
pub fn is_vault_initialized(vault_dir: &Path) -> bool {
    vault_dir.join(".git").exists()
}

/// Deterministically merges concurrent offline edits by `(lamport, blake3_hash)` while unioning tags/invariants
/// and preserving losing prose in a separate conflict note (never `<<<<<<<` markers).
pub fn merge_domain_markdown(local_raw: &str, remote_raw: &str) -> Result<MergeOutcome> {
    let (l_fm, l_body) =
        parse_frontmatter_md(local_raw).context("failed to parse local domain markdown")?;
    let (r_fm, r_body) =
        parse_frontmatter_md(remote_raw).context("failed to parse remote domain markdown")?;
    let l_hash = blake3::hash(local_raw.as_bytes()).to_hex().to_string();
    let r_hash = blake3::hash(remote_raw.as_bytes()).to_hex().to_string();
    let (w_fm, w_body, los_fm, los_body) =
        if (l_fm.lamport, l_hash.as_str()) >= (r_fm.lamport, r_hash.as_str()) {
            (l_fm, l_body, r_fm, r_body)
        } else {
            (r_fm, r_body, l_fm, l_body)
        };
    let union = |a: &[String], b: &[String]| -> Vec<String> {
        a.iter()
            .chain(b.iter())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let merged_fm = DomainFrontmatter {
        target_id: w_fm.target_id.clone(),
        tags: union(&w_fm.tags, &los_fm.tags),
        invariants: union(&w_fm.invariants, &los_fm.invariants),
        content_hash: w_fm.content_hash.clone(),
        lamport: w_fm.lamport.max(los_fm.lamport) + 1,
        machine_id: w_fm.machine_id.clone(),
        updated_at: Utc::now().to_rfc3339(),
    };
    let merged_markdown = render_frontmatter_md(&merged_fm, &w_body)?;
    #[derive(Serialize)]
    struct ConflictFrontmatter<'a> {
        target_id: &'a str,
        lost_from_machine: &'a str,
        lost_lamport: u64,
        recorded_at: String,
    }
    let conflict_note = (w_body.trim() != los_body.trim() && !los_body.trim().is_empty())
        .then(|| -> Result<String> {
            let cfm = ConflictFrontmatter {
                target_id: &w_fm.target_id,
                lost_from_machine: &los_fm.machine_id,
                lost_lamport: los_fm.lamport,
                recorded_at: Utc::now().to_rfc3339(),
            };
            Ok(format!(
                "---\n{}---\n\n{}\n",
                serde_yaml_ng::to_string(&cfm)?,
                los_body.trim()
            ))
        })
        .transpose()?;
    Ok(MergeOutcome {
        merged_markdown,
        conflict_note,
        winner_machine: w_fm.machine_id,
    })
}

/// Validates vault remote URL schemes and blocks Git option/protocol injection (`-`, `ext::`, cleartext `http://`/`git://`).
pub fn validate_vault_remote_url(raw: &str) -> Result<()> {
    let url = raw.trim();
    if url.is_empty() {
        bail!("remote_url cannot be empty");
    }
    if url.starts_with('-') {
        bail!("invalid remote_url: cannot start with '-' (option injection blocked)");
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("invalid remote_url: must not contain whitespace or control characters");
    }
    let low = url.to_ascii_lowercase();
    if low.starts_with("https://") || low.starts_with("ssh://") {
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or("");
        let authority = rest.split('/').next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        let host = host_port.split(':').next().unwrap_or("");
        if host.is_empty() || host.starts_with('-') {
            bail!("invalid remote_url: missing or unsafe host");
        }
        return Ok(());
    }
    if low.starts_with("file:///") {
        if url.contains("..") || low.contains("%2e") {
            bail!("invalid file:// remote_url: path traversal '..' is forbidden");
        }
        return Ok(());
    }
    // SCP-like SSH syntax: `<user>@<host>:<path>` (strictly no leading `-` or scheme prefix)
    if !url.contains("://")
        && let Some((lhs, path)) = url.split_once(':')
        && !path.is_empty()
        && let Some((user, host)) = lhs.split_once('@')
        && !user.is_empty()
        && !host.is_empty()
        && !user.starts_with('-')
        && !host.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Ok(());
    }
    bail!(
        "unsupported or unsafe vault remote_url '{url}'; allowed schemes: https://, ssh://, git@host:path, or file:///..."
    );
}

pub(crate) fn build_git_command(vault_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(vault_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "https:ssh:file")
        .env("GIT_AUTHOR_NAME", "SkellyCode")
        .env("GIT_AUTHOR_EMAIL", "skellycode@local")
        .env("GIT_COMMITTER_NAME", "SkellyCode")
        .env("GIT_COMMITTER_EMAIL", "skellycode@local");
    let mut cfg_idx = std::env::var("GIT_CONFIG_COUNT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    // Enforce deterministic LF line endings and disable untrusted hooks/fsmonitor/ext protocol.
    for (k, v) in [
        ("core.autocrlf", "false"),
        ("core.hooksPath", "/dev/null"),
        ("core.fsmonitor", "false"),
        ("core.quotePath", "false"),
        ("protocol.ext.allow", "never"),
    ] {
        cmd.env(format!("GIT_CONFIG_KEY_{cfg_idx}"), k)
            .env(format!("GIT_CONFIG_VALUE_{cfg_idx}"), v);
        cfg_idx += 1;
    }
    if let Ok(tok) = std::env::var("SKELLYCODE_VAULT_TOKEN") {
        let t = tok.trim();
        if !t.is_empty() {
            cmd.env(format!("GIT_CONFIG_KEY_{cfg_idx}"), "http.extraHeader")
                .env(
                    format!("GIT_CONFIG_VALUE_{cfg_idx}"),
                    format!(
                        "Authorization: Basic {}",
                        base64_encode(format!("x-access-token:{t}").as_bytes())
                    ),
                );
            cfg_idx += 1;
        }
    }
    cmd.env("GIT_CONFIG_COUNT", cfg_idx.to_string());
    cmd.args(args);
    cmd
}

fn git_raw(vault_dir: &Path, args: &[&str]) -> Result<Output> {
    build_git_command(vault_dir, args)
        .output()
        .with_context(|| format!("failed to run git {args:?} in {}", vault_dir.display()))
}

fn git_ok(vault_dir: &Path, args: &[&str], label: &str) -> Result<Output> {
    let out = git_raw(vault_dir, args)?;
    if !out.status.success() {
        bail!(
            "vault git `{label}` failed: {}",
            redact_sensitive(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    Ok(out)
}

fn validate_vault_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') || rel.contains('\0') {
        bail!("unsafe vault path '{rel}'");
    }
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(_) => {}
            _ => bail!("unsafe vault path component in '{rel}'"),
        }
    }
    Ok(())
}

pub fn vault_init(vault_dir: &Path, remote_url: &str) -> Result<String> {
    let clean_url = remote_url.trim();
    validate_vault_remote_url(clean_url)?;
    create_dir_all_private(vault_dir)?;
    if !vault_dir.join(".git").exists() {
        git_ok(vault_dir, &["init", "-b", "main"], "init")?;
        git_ok(
            vault_dir,
            &["remote", "add", "origin", "--", clean_url],
            "remote add origin",
        )?;
    } else if !git_raw(vault_dir, &["remote", "set-url", "origin", "--", clean_url])?
        .status
        .success()
    {
        git_ok(
            vault_dir,
            &["remote", "add", "origin", "--", clean_url],
            "remote add origin",
        )?;
    }
    let mut pulled = false;
    if git_raw(vault_dir, &["fetch", "origin", "main"])?
        .status
        .success()
        && !git_raw(vault_dir, &["rev-parse", "--verify", "HEAD"])?
            .status
            .success()
    {
        git_ok(
            vault_dir,
            &["checkout", "-B", "main", "origin/main"],
            "checkout origin/main",
        )?;
        pulled = true;
    }
    if !vault_dir.join(".gitignore").exists() {
        atomic_write_private(
            &vault_dir.join(".gitignore"),
            b"*.db\n*.db-wal\n*.db-shm\n*.sqlite\n*.sqlite-wal\n*.sqlite-shm\n*.html\n",
        )?;
    }
    Ok(format!(
        "VAULT INITIALIZED at {} -> {} (pulled_existing={pulled})",
        vault_dir.display(),
        strip_url_credentials(clean_url)
    ))
}

pub fn vault_sync(vault_dir: &Path) -> Result<String> {
    if !is_vault_initialized(vault_dir) {
        bail!(
            "SkellyCode Vault is not initialized at {}. Run `skellycode vault init <private-git-url>` first.",
            vault_dir.display()
        );
    }
    let machine_id = get_or_create_machine_id().unwrap_or_else(|_| "local".into());
    let status = git_ok(vault_dir, &["status", "--porcelain"], "status")?;
    let had_local = !String::from_utf8_lossy(&status.stdout).trim().is_empty();
    if had_local {
        git_ok(vault_dir, &["add", "-A"], "add -A")?;
        git_ok(
            vault_dir,
            &[
                "commit",
                "-m",
                &format!("skellycode: sync annotations from {machine_id}"),
            ],
            "commit",
        )?;
    }

    let mut conflicts = 0;
    if git_raw(vault_dir, &["fetch", "origin", "main"])?
        .status
        .success()
    {
        if !git_raw(vault_dir, &["rev-parse", "--verify", "HEAD"])?
            .status
            .success()
        {
            git_ok(
                vault_dir,
                &["checkout", "-B", "main", "origin/main"],
                "checkout origin/main",
            )?;
        } else {
            let merge = git_raw(
                vault_dir,
                &[
                    "merge",
                    "--no-edit",
                    "--allow-unrelated-histories",
                    "origin/main",
                ],
            )?;
            if !merge.status.success() {
                let unmerged =
                    git_raw(vault_dir, &["diff", "--name-only", "-z", "--diff-filter=U"])?;
                let files: Vec<String> = unmerged
                    .stdout
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                if files.is_empty() {
                    bail!(
                        "vault git `merge origin/main` failed: {}",
                        redact_sensitive(String::from_utf8_lossy(&merge.stderr).trim())
                    );
                }
                for rel in files {
                    validate_vault_rel_path(&rel)?;
                    let ours = String::from_utf8_lossy(
                        &git_raw(vault_dir, &["show", &format!(":2:{rel}")])?.stdout,
                    )
                    .into_owned();
                    let theirs = String::from_utf8_lossy(
                        &git_raw(vault_dir, &["show", &format!(":3:{rel}")])?.stdout,
                    )
                    .into_owned();
                    if rel.contains("/domains/") && rel.ends_with(".md") {
                        let out = merge_domain_markdown(&ours, &theirs)?;
                        atomic_write_private(
                            &vault_dir.join(&rel),
                            out.merged_markdown.as_bytes(),
                        )?;
                        git_ok(vault_dir, &["add", "--", &rel], "add merged domain")?;
                        if let Some(body) = out.conflict_note {
                            let prefix =
                                rel.split("/domains/").next().unwrap_or("projects/unknown");
                            let cname = format!(
                                "{prefix}/notes/conflict-{}.md",
                                Ulid::generate().to_string().to_ascii_lowercase()
                            );
                            validate_vault_rel_path(&cname)?;
                            atomic_write_private(&vault_dir.join(&cname), body.as_bytes())?;
                            git_ok(vault_dir, &["add", "--", &cname], "add conflict note")?;
                        }
                    } else if rel.ends_with(".jsonl") {
                        let lines: BTreeSet<String> = ours
                            .lines()
                            .chain(theirs.lines())
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .map(String::from)
                            .collect();
                        atomic_write_private(
                            &vault_dir.join(&rel),
                            (lines.into_iter().collect::<Vec<_>>().join("\n") + "\n").as_bytes(),
                        )?;
                        git_ok(vault_dir, &["add", "--", &rel], "add jsonl")?;
                    } else {
                        git_ok(
                            vault_dir,
                            &["checkout", "--theirs", "--", &rel],
                            "checkout theirs",
                        )?;
                        git_ok(vault_dir, &["add", "--", &rel], "add resolved")?;
                    }
                    conflicts += 1;
                }
                git_ok(
                    vault_dir,
                    &["commit", "-m", "skellycode: semantic Lamport merge"],
                    "commit semantic merge",
                )?;
            }
        }
    }
    if git_raw(vault_dir, &["rev-parse", "--verify", "HEAD"])?
        .status
        .success()
    {
        git_ok(
            vault_dir,
            &["push", "-u", "origin", "main"],
            "push origin main",
        )?;
    }
    Ok(format!(
        "VAULT SYNC OK (local_committed={had_local}, semantic_merges={conflicts})"
    ))
}

pub fn vault_status(vault_dir: &Path) -> Result<VaultStatus> {
    if !is_vault_initialized(vault_dir) {
        return Ok(VaultStatus {
            initialized: false,
            vault_dir: vault_dir.into(),
            remote_url: None,
            project_count: 0,
            dirty: false,
        });
    }
    let rem = git_raw(vault_dir, &["remote", "get-url", "origin"])?;
    let remote_url = rem
        .status
        .success()
        .then(|| String::from_utf8_lossy(&rem.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|u| strip_url_credentials(&u));
    let dirty = !String::from_utf8_lossy(&git_raw(vault_dir, &["status", "--porcelain"])?.stdout)
        .trim()
        .is_empty();
    let project_count = fs::read_dir(vault_dir.join("projects"))
        .ok()
        .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);
    Ok(VaultStatus {
        initialized: true,
        vault_dir: vault_dir.into(),
        remote_url,
        project_count,
        dirty,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_doc(
        tags: &str,
        inv: &str,
        hash: &str,
        lamport: u64,
        machine: &str,
        body: &str,
    ) -> String {
        let inv_yaml = if inv == "[]" {
            " []".into()
        } else {
            format!("\n{inv}")
        };
        format!(
            "---\ntarget_id: dir:foliage\ntags:\n{tags}\ninvariants:{inv_yaml}\ncontent_hash: {hash}\nlamport: {lamport}\nmachine_id: {machine}\nupdated_at: 2026-11-29T10:00:00Z\n---\n\n{body}\n"
        )
    }

    #[test]
    fn merges_concurrent_domain_edits_without_conflict_markers_and_unions_tags() {
        let local = mk_doc(
            "- pasto\n- grass",
            "- must stay 60fps",
            "h1",
            2,
            "laptop_a",
            "Laptop A summary: controls grass bending.",
        );
        let remote = mk_doc(
            "- vegetation\n- grass",
            "- reads FoliageBendVector",
            "h2",
            3,
            "vm_b",
            "Remote VM B summary: subscribes to vehicle proximity.",
        );
        let m = merge_domain_markdown(&local, &remote).unwrap();
        assert_eq!(m.winner_machine, "vm_b");
        assert!(!m.merged_markdown.contains("<<<<<<<") && !m.merged_markdown.contains(">>>>>>>"));
        for s in [
            "pasto",
            "vegetation",
            "must stay 60fps",
            "reads FoliageBendVector",
            "Remote VM B summary",
        ] {
            assert!(m.merged_markdown.contains(s));
        }
        assert!(
            m.conflict_note
                .expect("losing prose preserved")
                .contains("Laptop A summary")
        );
    }

    #[test]
    fn syncs_two_offline_machines_through_shared_bare_vault_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("vault-remote.git");
        fs::create_dir_all(&bare).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&bare)
                .args(["init", "--bare", "-b", "main"])
                .status()
                .unwrap()
                .success()
        );
        let bare_norm = crate::normalize_path_key(&bare);
        let remote_url = if bare_norm.starts_with('/') {
            format!("file://{bare_norm}")
        } else {
            format!("file:///{bare_norm}")
        };
        let (vault_a, vault_b) = (tmp.path().join("a"), tmp.path().join("b"));
        let dom = "projects/demo-proj/domains/foliage_abc123.md";

        vault_init(&vault_a, &remote_url).unwrap();
        let file_a = vault_a.join(dom);
        fs::create_dir_all(file_a.parent().unwrap()).unwrap();
        fs::write(
            &file_a,
            mk_doc("- base", "[]", "h0", 1, "a", "Initial note."),
        )
        .unwrap();
        vault_sync(&vault_a).unwrap();

        vault_init(&vault_b, &remote_url).unwrap();
        let file_b = vault_b.join(dom);
        assert!(file_b.exists());
        fs::write(
            &file_a,
            mk_doc(
                "- base\n- from_laptop",
                "[]",
                "h1",
                2,
                "a",
                "Laptop offline update.",
            ),
        )
        .unwrap();
        fs::write(
            &file_b,
            mk_doc(
                "- base\n- from_mobile_vm",
                "[]",
                "h2",
                3,
                "b",
                "Mobile VM offline update.",
            ),
        )
        .unwrap();

        vault_sync(&vault_a).unwrap();
        vault_sync(&vault_b).unwrap();
        vault_sync(&vault_a).unwrap();
        let (fa, fb) = (
            fs::read_to_string(&file_a).unwrap(),
            fs::read_to_string(&file_b).unwrap(),
        );
        assert_eq!(fa, fb);
        assert!(
            !fa.contains("<<<<<<<")
                && fa.contains("from_laptop")
                && fa.contains("from_mobile_vm")
                && fa.contains("Mobile VM offline update")
        );
        let conflicts = fs::read_dir(vault_b.join("projects/demo-proj/notes"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("conflict-"))
            .count();
        assert_eq!(conflicts, 1);
    }

    #[test]
    fn vault_rejects_option_injection_and_unsafe_protocols() {
        for bad in [
            "--upload-pack=evil",
            "-c",
            "ext::sh -c id",
            "http://example.com/vault.git",
            "git://example.com/vault.git",
            "https://example.com/repo.git\n--evil",
            "",
        ] {
            assert!(
                validate_vault_remote_url(bad).is_err(),
                "should reject '{bad}'"
            );
        }
        for ok in [
            "https://github.com/user/skellycode-vault.git",
            "ssh://git@github.com/user/skellycode-vault.git",
            "git@github.com:user/skellycode-vault.git",
            "file:///tmp/bare-vault.git",
        ] {
            assert!(
                validate_vault_remote_url(ok).is_ok(),
                "should accept '{ok}'"
            );
        }
    }

    #[test]
    fn vault_never_puts_token_in_git_argv() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let tok = "ghp_VaultSuperSecretToken1234567890";
        unsafe {
            std::env::set_var("SKELLYCODE_VAULT_TOKEN", tok);
        }
        let cmd = build_git_command(tmp.path(), &["status"]);
        unsafe {
            std::env::remove_var("SKELLYCODE_VAULT_TOKEN");
        }

        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.iter()
                .all(|a| !a.contains(tok) && !a.contains("extraHeader") && a != "-c"),
            "secret/config leaked in argv: {args:?}"
        );

        let envs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                v.map(|val| {
                    (
                        k.to_string_lossy().into_owned(),
                        val.to_string_lossy().into_owned(),
                    )
                })
            })
            .collect();
        assert!(
            envs.iter()
                .any(|(k, v)| k == "GIT_ALLOW_PROTOCOL" && v == "https:ssh:file")
        );
        assert!(
            envs.iter()
                .any(|(k, v)| k.starts_with("GIT_CONFIG_KEY_") && v == "http.extraHeader")
        );
        assert!(
            envs.iter().any(|(k, v)| k.starts_with("GIT_CONFIG_VALUE_")
                && v.starts_with("Authorization: Basic "))
        );
    }
}

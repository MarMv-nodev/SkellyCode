//! Tier 2 Solo-Synced persistence ("CodeAtlas Vault"):
//! Synchronizes plain-text semantic annotations across laptops, desktops, remote devboxes,
//! and phone-triggered cloud sandboxes using a single private companion Git repository.
//! Never stores SQLite databases or binary indexes in Git.

use crate::identity::{base_data_dir, get_or_create_machine_id};
use crate::notes::atomic_write;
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

pub fn default_vault_dir() -> Result<PathBuf> {
    Ok(base_data_dir()?.join("vault"))
}

pub fn is_vault_initialized(vault_dir: &Path) -> bool {
    vault_dir.join(".git").exists()
}

fn parse_md(raw: &str) -> Option<(DomainFrontmatter, String)> {
    let rest = raw.strip_prefix("---\n")?;
    let end = rest.find("\n---\n")?;
    let yaml = &rest[..end];
    let body = rest[end + 5..].trim().to_string();
    let fm: DomainFrontmatter = serde_yaml_ng::from_str(yaml).ok()?;
    Some((fm, body))
}

fn render_md(fm: &DomainFrontmatter, body: &str) -> Result<String> {
    let yaml = serde_yaml_ng::to_string(fm)?;
    Ok(format!("---\n{yaml}---\n\n{}\n", body.trim()))
}

/// Deterministically merges two concurrent offline versions of a `domains/<slug>.md` file:
/// - Unions `tags` and `invariants` (sorted, deduplicated) so neither machine loses keywords.
/// - Picks winner by `(lamport_clock, blake3_hash)` deterministic tie-breaking.
/// - If bodies differ, preserves the losing summary in `conflict_note` so broken `<<<<<<<`
///   markers NEVER enter agent-read Markdown.
pub fn merge_domain_markdown(local_raw: &str, remote_raw: &str) -> Result<MergeOutcome> {
    let (local_fm, local_body) =
        parse_md(local_raw).context("failed to parse local domain markdown frontmatter")?;
    let (remote_fm, remote_body) =
        parse_md(remote_raw).context("failed to parse remote domain markdown frontmatter")?;

    let local_hash = blake3::hash(local_raw.as_bytes()).to_hex().to_string();
    let remote_hash = blake3::hash(remote_raw.as_bytes()).to_hex().to_string();

    let local_wins = (local_fm.lamport, local_hash.as_str())
        >= (remote_fm.lamport, remote_hash.as_str());

    let (winner_fm, winner_body, loser_fm, loser_body) = if local_wins {
        (local_fm, local_body, remote_fm, remote_body)
    } else {
        (remote_fm, remote_body, local_fm, local_body)
    };

    let mut tags: BTreeSet<String> = BTreeSet::new();
    for t in winner_fm.tags.iter().chain(loser_fm.tags.iter()) {
        if !t.trim().is_empty() {
            tags.insert(t.trim().to_string());
        }
    }
    let mut invariants: BTreeSet<String> = BTreeSet::new();
    for i in winner_fm.invariants.iter().chain(loser_fm.invariants.iter()) {
        if !i.trim().is_empty() {
            invariants.insert(i.trim().to_string());
        }
    }

    let merged_fm = DomainFrontmatter {
        target_id: winner_fm.target_id.clone(),
        tags: tags.into_iter().collect(),
        invariants: invariants.into_iter().collect(),
        content_hash: winner_fm.content_hash.clone(),
        lamport: winner_fm.lamport.max(loser_fm.lamport) + 1,
        machine_id: winner_fm.machine_id.clone(),
        updated_at: Utc::now().to_rfc3339(),
    };

    let merged_markdown = render_md(&merged_fm, &winner_body)?;
    let conflict_note = if winner_body.trim() != loser_body.trim() && !loser_body.trim().is_empty() {
        Some(format!(
            "---\ntarget_id: {}\nlost_from_machine: {}\nlost_lamport: {}\nrecorded_at: {}\n---\n\n{}\n",
            winner_fm.target_id,
            loser_fm.machine_id,
            loser_fm.lamport,
            Utc::now().to_rfc3339(),
            loser_body.trim()
        ))
    } else {
        None
    };

    Ok(MergeOutcome {
        merged_markdown,
        conflict_note,
        winner_machine: winner_fm.machine_id,
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn run_git_vault(vault_dir: &Path, args: &[&str]) -> Result<Output> {
    let mut cmd = Command::new("git");
    cmd.current_dir(vault_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "user.name=CodeAtlas", "-c", "user.email=codeatlas@local"]);

    // Ephemeral token auth via HTTP header — NEVER persisted into `.git/config`!
    if let Ok(token) = std::env::var("CODEATLAS_VAULT_TOKEN") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            let auth = base64_encode(format!("x-access-token:{trimmed}").as_bytes());
            cmd.args(["-c", &format!("http.extraHeader=Authorization: Basic {auth}")]);
        }
    }

    cmd.args(args)
        .output()
        .with_context(|| format!("failed to run git {args:?} in {}", vault_dir.display()))
}

fn check_git_ok(out: &Output, label: &str) -> Result<()> {
    if out.status.success() {
        return Ok(());
    }
    bail!(
        "vault git `{label}` failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

/// Initializes or connects the local CodeAtlas Vault against a private Git remote.
/// Pulls existing remote notes immediately if the remote already has commits.
pub fn vault_init(vault_dir: &Path, remote_url: &str) -> Result<String> {
    if remote_url.trim().is_empty() {
        bail!("remote_url cannot be empty");
    }
    fs::create_dir_all(vault_dir)?;

    if !vault_dir.join(".git").exists() {
        let init = run_git_vault(vault_dir, &["init", "-b", "main"])?;
        check_git_ok(&init, "init")?;
        let add_rem = run_git_vault(vault_dir, &["remote", "add", "origin", remote_url])?;
        check_git_ok(&add_rem, "remote add origin")?;
    } else {
        let set_url = run_git_vault(vault_dir, &["remote", "set-url", "origin", remote_url])?;
        if !set_url.status.success() {
            let add_rem = run_git_vault(vault_dir, &["remote", "add", "origin", remote_url])?;
            check_git_ok(&add_rem, "remote add origin")?;
        }
    }

    // Attempt fast fetch if remote already has a `main` branch BEFORE creating local default files
    let fetch = run_git_vault(vault_dir, &["fetch", "origin", "main"])?;
    let mut pulled = false;
    if fetch.status.success() {
        let has_head = run_git_vault(vault_dir, &["rev-parse", "--verify", "HEAD"])?.status.success();
        if !has_head {
            let co = run_git_vault(vault_dir, &["checkout", "-B", "main", "origin/main"])?;
            check_git_ok(&co, "checkout origin/main")?;
            pulled = true;
        }
    }

    // Ensure SQLite/binary files can NEVER accidentally enter the plain-text vault
    if !vault_dir.join(".gitignore").exists() {
        atomic_write(
            &vault_dir.join(".gitignore"),
            b"*.db\n*.db-wal\n*.db-shm\n*.sqlite\n*.sqlite-wal\n*.sqlite-shm\n*.html\n",
        )?;
    }

    Ok(format!(
        "VAULT INITIALIZED at {} -> {} (pulled_existing={pulled})",
        vault_dir.display(),
        remote_url
    ))
}

/// Synchronizes `<data_dir>/vault` with `origin/main` using deterministic semantic Lamport
/// merging before pushing so concurrent offline edits never leave `<<<<<<<` markers.
pub fn vault_sync(vault_dir: &Path) -> Result<String> {
    if !is_vault_initialized(vault_dir) {
        bail!(
            "CodeAtlas Vault is not initialized at {}. Run `codeatlas vault init <private-git-url>` first.",
            vault_dir.display()
        );
    }

    let machine_id = get_or_create_machine_id().unwrap_or_else(|_| "local".to_string());

    // 1. Commit local changes if any
    let status = run_git_vault(vault_dir, &["status", "--porcelain"])?;
    check_git_ok(&status, "status")?;
    let had_local_changes = !String::from_utf8_lossy(&status.stdout).trim().is_empty();
    if had_local_changes {
        check_git_ok(&run_git_vault(vault_dir, &["add", "-A"])?, "add -A")?;
        let msg = format!("codeatlas: sync annotations from {machine_id}");
        check_git_ok(&run_git_vault(vault_dir, &["commit", "-m", &msg])?, "commit")?;
    }

    // 2. Fetch remote main (may not exist yet on brand-new bare repo)
    let fetch = run_git_vault(vault_dir, &["fetch", "origin", "main"])?;
    let mut conflicts_resolved = 0usize;

    if fetch.status.success() {
        let has_head = run_git_vault(vault_dir, &["rev-parse", "--verify", "HEAD"])?.status.success();
        if !has_head {
            check_git_ok(
                &run_git_vault(vault_dir, &["checkout", "-B", "main", "origin/main"])?,
                "checkout origin/main",
            )?;
        } else {
            let merge = run_git_vault(
                vault_dir,
                &["merge", "--no-edit", "--allow-unrelated-histories", "origin/main"],
            )?;
            if !merge.status.success() {
                // Resolve all unmerged paths semantically!
                let unmerged = run_git_vault(
                    vault_dir,
                    &["diff", "--name-only", "--diff-filter=U"],
                )?;
                let files: Vec<String> = String::from_utf8_lossy(&unmerged.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(String::from)
                    .collect();

                if files.is_empty() {
                    check_git_ok(&merge, "merge origin/main")?;
                }

                for rel in files {
                    let ours = run_git_vault(vault_dir, &["show", &format!(":2:{rel}")])?;
                    let theirs = run_git_vault(vault_dir, &["show", &format!(":3:{rel}")])?;
                    let ours_str = String::from_utf8_lossy(&ours.stdout);
                    let theirs_str = String::from_utf8_lossy(&theirs.stdout);

                    if rel.contains("/domains/") && rel.ends_with(".md") {
                        let outcome = merge_domain_markdown(&ours_str, &theirs_str)?;
                        atomic_write(&vault_dir.join(&rel), outcome.merged_markdown.as_bytes())?;
                        check_git_ok(&run_git_vault(vault_dir, &["add", &rel])?, "add merged domain")?;

                        if let Some(conflict_body) = outcome.conflict_note {
                            // Store preserved losing prose under projects/<pid>/notes/conflict-<ulid>.md
                            let proj_prefix = rel.split("/domains/").next().unwrap_or("projects/unknown");
                            let cname = format!(
                                "{proj_prefix}/notes/conflict-{}.md",
                                Ulid::generate().to_string().to_ascii_lowercase()
                            );
                            atomic_write(&vault_dir.join(&cname), conflict_body.as_bytes())?;
                            check_git_ok(
                                &run_git_vault(vault_dir, &["add", &cname])?,
                                "add conflict note",
                            )?;
                        }
                    } else if rel.ends_with(".jsonl") {
                        let mut lines: BTreeSet<String> = BTreeSet::new();
                        for l in ours_str.lines().chain(theirs_str.lines()) {
                            let t = l.trim();
                            if !t.is_empty() {
                                lines.insert(t.to_string());
                            }
                        }
                        let joined = lines.into_iter().collect::<Vec<_>>().join("\n") + "\n";
                        atomic_write(&vault_dir.join(&rel), joined.as_bytes())?;
                        check_git_ok(&run_git_vault(vault_dir, &["add", &rel])?, "add jsonl")?;
                    } else {
                        // Deterministic fallback for non-domain metadata files
                        check_git_ok(
                            &run_git_vault(vault_dir, &["checkout", "--theirs", "--", &rel])?,
                            "checkout theirs",
                        )?;
                        check_git_ok(&run_git_vault(vault_dir, &["add", &rel])?, "add resolved")?;
                    }
                    conflicts_resolved += 1;
                }

                check_git_ok(
                    &run_git_vault(
                        vault_dir,
                        &["commit", "-m", "codeatlas: semantic Lamport merge"],
                    )?,
                    "commit semantic merge",
                )?;
            }
        }
    }

    // 3. Push converged state back to origin/main if we have any commits
    let has_head = run_git_vault(vault_dir, &["rev-parse", "--verify", "HEAD"])?.status.success();
    if has_head {
        check_git_ok(
            &run_git_vault(vault_dir, &["push", "-u", "origin", "main"])?,
            "push origin main",
        )?;
    }

    Ok(format!(
        "VAULT SYNC OK (local_committed={had_local_changes}, semantic_merges={conflicts_resolved})"
    ))
}

/// Returns read-only vault status.
pub fn vault_status(vault_dir: &Path) -> Result<VaultStatus> {
    let initialized = is_vault_initialized(vault_dir);
    if !initialized {
        return Ok(VaultStatus {
            initialized: false,
            vault_dir: vault_dir.to_path_buf(),
            remote_url: None,
            project_count: 0,
            dirty: false,
        });
    }

    let remote_out = run_git_vault(vault_dir, &["remote", "get-url", "origin"])?;
    let remote_url = if remote_out.status.success() {
        let s = String::from_utf8_lossy(&remote_out.stdout).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    let status_out = run_git_vault(vault_dir, &["status", "--porcelain"])?;
    let dirty = !String::from_utf8_lossy(&status_out.stdout).trim().is_empty();

    let projects_dir = vault_dir.join("projects");
    let project_count = fs::read_dir(&projects_dir)
        .ok()
        .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);

    Ok(VaultStatus {
        initialized: true,
        vault_dir: vault_dir.to_path_buf(),
        remote_url,
        project_count,
        dirty,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git failed to spawn");
        assert!(
            out.status.success(),
            "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
            args,
            dir.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn merges_concurrent_domain_edits_without_conflict_markers_and_unions_tags() {
        let local = "---\ntarget_id: dir:engine/foliage\ntags:\n- pasto\n- grass\ninvariants:\n- must stay 60fps\ncontent_hash: h1\nlamport: 2\nmachine_id: laptop_a\nupdated_at: 2026-11-29T10:00:00Z\n---\n\nLaptop A summary: controls grass bending.\n";
        let remote = "---\ntarget_id: dir:engine/foliage\ntags:\n- vegetation\n- grass\ninvariants:\n- reads FoliageBendVector\ncontent_hash: h2\nlamport: 3\nmachine_id: vm_b\nupdated_at: 2026-11-29T10:05:00Z\n---\n\nRemote VM B summary: subscribes to vehicle proximity.\n";

        let merged = merge_domain_markdown(local, remote).unwrap();
        assert_eq!(merged.winner_machine, "vm_b");
        assert!(!merged.merged_markdown.contains("<<<<<<<"));
        assert!(!merged.merged_markdown.contains(">>>>>>>"));
        assert!(merged.merged_markdown.contains("pasto"));
        assert!(merged.merged_markdown.contains("vegetation"));
        assert!(merged.merged_markdown.contains("must stay 60fps"));
        assert!(merged.merged_markdown.contains("reads FoliageBendVector"));
        assert!(merged.merged_markdown.contains("Remote VM B summary"));
        let conflict = merged
            .conflict_note
            .expect("losing prose must be preserved as conflict note");
        assert!(conflict.contains("Laptop A summary"));
    }

    #[test]
    fn syncs_two_offline_machines_through_shared_bare_vault_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("vault-remote.git");
        fs::create_dir_all(&bare).unwrap();
        git(&bare, &["init", "--bare", "-b", "main"]);

        let remote_url = format!("file://{}", bare.display());
        let vault_a = tmp.path().join("laptop_a_vault");
        let vault_b = tmp.path().join("remote_vm_b_vault");

        vault_init(&vault_a, &remote_url).unwrap();
        let dom_rel = "projects/demo-proj/domains/foliage_abc123.md";
        let file_a = vault_a.join(dom_rel);
        fs::create_dir_all(file_a.parent().unwrap()).unwrap();
        fs::write(
            &file_a,
            "---\ntarget_id: dir:foliage\ntags:\n- base\ninvariants: []\ncontent_hash: h0\nlamport: 1\nmachine_id: a\nupdated_at: 2026-11-29T09:00:00Z\n---\n\nInitial note.\n",
        )
        .unwrap();
        vault_sync(&vault_a).unwrap();

        vault_init(&vault_b, &remote_url).unwrap();
        let file_b = vault_b.join(dom_rel);
        assert!(file_b.exists(), "Machine B should pull Machine A's note");

        fs::write(
            &file_a,
            "---\ntarget_id: dir:foliage\ntags:\n- base\n- from_laptop\ninvariants: []\ncontent_hash: h1\nlamport: 2\nmachine_id: a\nupdated_at: 2026-11-29T10:00:00Z\n---\n\nLaptop offline update.\n",
        )
        .unwrap();
        fs::write(
            &file_b,
            "---\ntarget_id: dir:foliage\ntags:\n- base\n- from_mobile_vm\ninvariants: []\ncontent_hash: h2\nlamport: 3\nmachine_id: b\nupdated_at: 2026-11-29T10:02:00Z\n---\n\nMobile VM offline update.\n",
        )
        .unwrap();

        vault_sync(&vault_a).unwrap();
        vault_sync(&vault_b).unwrap();
        vault_sync(&vault_a).unwrap();

        let final_a = fs::read_to_string(&file_a).unwrap();
        let final_b = fs::read_to_string(&file_b).unwrap();
        assert_eq!(final_a, final_b);
        assert!(!final_a.contains("<<<<<<<"));
        assert!(final_a.contains("from_laptop"));
        assert!(final_a.contains("from_mobile_vm"));
        assert!(final_a.contains("Mobile VM offline update"));

        let notes_dir = vault_b.join("projects/demo-proj/notes");
        let conflict_files: Vec<_> = fs::read_dir(&notes_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("conflict-"))
            .collect();
        assert_eq!(conflict_files.len(), 1);
    }
}

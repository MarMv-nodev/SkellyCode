use crate::ops::open_and_refresh;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use skellycode_core::{
    SkellyStore, extract_note_references, normalize_path_key, redact_sensitive, reference_exists,
    sanitize_inline_untrusted, slug_for_target, target_ids_for_touched_paths,
};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    pub ci: bool,
    pub diff: Option<String>,
    pub strict: bool,
    pub json: bool,
    pub core_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaleNoteFinding {
    pub target_id: String,
    pub source_layer: String,
    pub summary: String,
    pub updated_at: String,
    pub in_core_scope: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenReferenceFinding {
    pub target_id: String,
    pub source_layer: String,
    pub reference: String,
    pub in_core_scope: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    pub project_root: String,
    pub diff_source: String,
    pub touched_files: Vec<String>,
    pub audited_annotations: usize,
    pub stale_notes: Vec<StaleNoteFinding>,
    pub broken_references: Vec<BrokenReferenceFinding>,
    pub strict: bool,
    pub core_paths: Vec<String>,
    pub passed: bool,
}

/// Validates `--diff <range>` to block git option injection (must not start with '-' or contain whitespace/control chars).
pub fn validate_git_diff_range(range: &str) -> Result<()> {
    let trimmed = range.trim();
    if trimmed.is_empty() {
        bail!("invalid --diff range: must not be empty");
    }
    if trimmed.starts_with('-') {
        bail!(
            "invalid --diff range '{trimmed}': must not start with '-' (git option injection blocked)"
        );
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!(
            "invalid --diff range '{trimmed}': must not contain whitespace or control characters"
        );
    }
    Ok(())
}

fn normalize_rel_path(raw: &str) -> String {
    let mut s = normalize_path_key(Path::new(raw.trim()));
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() && !s.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_nul_path_list(bytes: &[u8]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for chunk in bytes.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(chunk);
        let norm = normalize_rel_path(&s);
        if !norm.is_empty() && norm != "." {
            set.insert(norm);
        }
    }
    set.into_iter().collect()
}

fn parse_porcelain_z_paths(bytes: &[u8]) -> Vec<String> {
    let mut set = BTreeSet::new();
    let mut it = bytes.split(|&b| b == 0);
    while let Some(entry) = it.next() {
        if entry.len() < 4 {
            continue;
        }
        let x = entry[0] as char;
        let y = entry[1] as char;
        let path_str = String::from_utf8_lossy(&entry[3..]);
        let norm = normalize_rel_path(&path_str);
        if !norm.is_empty() && norm != "." {
            set.insert(norm);
        }
        if (matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C'))
            && let Some(orig) = it.next()
        {
            let orig_s = String::from_utf8_lossy(orig);
            let orig_norm = normalize_rel_path(&orig_s);
            if !orig_norm.is_empty() && orig_norm != "." {
                set.insert(orig_norm);
            }
        }
    }
    set.into_iter().collect()
}

fn safe_git_cmd(repo_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ]);
    cmd
}

fn git_has_parent_commit(repo_root: &Path) -> bool {
    safe_git_cmd(repo_root)
        .args(["rev-parse", "--verify", "--quiet", "HEAD~1"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn collect_diff_touched_paths(
    repo_root: &Path,
    opts: &CheckOptions,
) -> Result<(String, Vec<String>)> {
    if let Some(range) = opts.diff.as_deref() {
        validate_git_diff_range(range)?;
        let out = safe_git_cmd(repo_root)
            .args(["diff", "--name-only", "-z", range.trim(), "--"])
            .output()
            .with_context(|| format!("failed to execute git diff for range '{range}'"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!(
                "git diff --name-only {} failed: {}",
                range.trim(),
                err.trim()
            );
        }
        return Ok((
            format!("git diff {}", range.trim()),
            parse_nul_path_list(&out.stdout),
        ));
    }

    if opts.ci {
        if git_has_parent_commit(repo_root) {
            let out = safe_git_cmd(repo_root)
                .args(["diff", "--name-only", "-z", "HEAD~1..HEAD", "--"])
                .output()
                .context("failed to execute git diff HEAD~1..HEAD")?;
            if out.status.success() {
                return Ok((
                    "git diff HEAD~1..HEAD".into(),
                    parse_nul_path_list(&out.stdout),
                ));
            }
        }
        if let Ok(o) = safe_git_cmd(repo_root)
            .args(["status", "--porcelain=v1", "-z", "-uall"])
            .output()
            && o.status.success()
        {
            let wt = parse_porcelain_z_paths(&o.stdout);
            if !wt.is_empty() {
                return Ok(("working-tree".into(), wt));
            }
        }
        if let Ok(o) = safe_git_cmd(repo_root)
            .args([
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "-z",
                "--root",
                "HEAD",
            ])
            .output()
            && o.status.success()
        {
            return Ok(("git diff-tree HEAD".into(), parse_nul_path_list(&o.stdout)));
        }
        return Ok(("working-tree".into(), Vec::new()));
    }

    if let Ok(o) = safe_git_cmd(repo_root)
        .args(["status", "--porcelain=v1", "-z", "-uall"])
        .output()
        && o.status.success()
    {
        let wt = parse_porcelain_z_paths(&o.stdout);
        if !wt.is_empty() {
            return Ok(("working-tree".into(), wt));
        }
    }
    if git_has_parent_commit(repo_root)
        && let Ok(o) = safe_git_cmd(repo_root)
            .args(["diff", "--name-only", "-z", "HEAD~1..HEAD", "--"])
            .output()
        && o.status.success()
    {
        return Ok((
            "git diff HEAD~1..HEAD".into(),
            parse_nul_path_list(&o.stdout),
        ));
    }
    Ok(("working-tree".into(), Vec::new()))
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p = normalize_rel_path(path);
    let pre = normalize_rel_path(prefix);
    if pre.is_empty() || pre == "." {
        return true;
    }
    p == pre || p.starts_with(&format!("{pre}/"))
}

fn target_in_core_scope(target_id: &str, core_paths: &[String], touched_paths: &[String]) -> bool {
    if core_paths.is_empty() {
        return true;
    }
    if target_id == "repo:root" || target_id == "dir:." {
        return touched_paths
            .iter()
            .any(|tp| core_paths.iter().any(|cp| path_matches_prefix(tp, cp)));
    }
    if let Some(file_path) = target_id.strip_prefix("file:") {
        return core_paths
            .iter()
            .any(|cp| path_matches_prefix(file_path, cp));
    }
    if let Some(sym_rest) = target_id.strip_prefix("sym:") {
        let file_path = sym_rest.split("::").next().unwrap_or(sym_rest);
        return core_paths
            .iter()
            .any(|cp| path_matches_prefix(file_path, cp));
    }
    if let Some(dir_path) = target_id.strip_prefix("dir:") {
        if core_paths
            .iter()
            .any(|cp| path_matches_prefix(dir_path, cp))
        {
            return true;
        }
        return touched_paths.iter().any(|tp| {
            path_matches_prefix(tp, dir_path)
                && core_paths.iter().any(|cp| path_matches_prefix(tp, cp))
        });
    }
    core_paths
        .iter()
        .any(|cp| path_matches_prefix(target_id, cp))
}

fn format_check_compact(r: &CheckReport) -> String {
    let mode_label = if r.strict { "strict" } else { "advisory" };
    let status = if r.passed { "PASS" } else { "FAIL" };
    let mut out = format!(
        "SKELLYCODE CHECK [{status}] ({mode_label}) | diff={} | touched={} | audited_notes={} | stale={} | broken_refs={}\n",
        r.diff_source,
        r.touched_files.len(),
        r.audited_annotations,
        r.stale_notes.len(),
        r.broken_references.len(),
    );
    if !r.core_paths.is_empty() {
        out.push_str(&format!("  core_paths: {}\n", r.core_paths.join(", ")));
    }
    for s in &r.stale_notes {
        let scope_tag = if s.in_core_scope {
            ""
        } else {
            " [outside-core-path]"
        };
        out.push_str(&format!(
            "  [STALE]{scope_tag} {} ({}) — {}\n",
            s.target_id, s.source_layer, s.summary
        ));
    }
    for b in &r.broken_references {
        let scope_tag = if b.in_core_scope {
            ""
        } else {
            " [outside-core-path]"
        };
        out.push_str(&format!(
            "  [BROKEN_REF]{scope_tag} {} ({}) cites missing `{}`\n",
            b.target_id, b.source_layer, b.reference
        ));
    }
    if r.stale_notes.is_empty() && r.broken_references.is_empty() {
        out.push_str("  No domain drift or broken references found in touched modules.\n");
    }
    out
}

/// Core drift check engine operating on an already-refreshed `SkellyStore`.
/// Returns `(rendered_output, strict_failed)`.
pub fn run_check_on(
    repo_root: &Path,
    store: &SkellyStore,
    opts: &CheckOptions,
) -> Result<(String, bool)> {
    if let Some(range) = opts.diff.as_deref() {
        validate_git_diff_range(range)?;
    }
    let (diff_source, touched_files) = collect_diff_touched_paths(repo_root, opts)?;

    let target_ids: HashSet<String> = target_ids_for_touched_paths(&touched_files)
        .into_iter()
        .collect();
    let touched_file_set: HashSet<&str> = touched_files.iter().map(String::as_str).collect();
    let touched_domain_slugs: HashSet<String> = touched_files
        .iter()
        .filter_map(|p| {
            let fname = p.strip_prefix(".skellycode/domains/")?;
            fname.strip_suffix(".md").map(ToString::to_string)
        })
        .collect();

    let norm_core_paths: Vec<String> = opts
        .core_paths
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();

    let annotations = store.load_indexed_annotations()?;
    let mut relevant: Vec<_> = annotations
        .into_values()
        .filter(|ann| {
            if target_ids.contains(&ann.target_id) {
                return true;
            }
            if ann.target_id == "repo:root" && !touched_files.is_empty() {
                return true;
            }
            if let Some(sym_rest) = ann.target_id.strip_prefix("sym:") {
                let file_part = sym_rest.split("::").next().unwrap_or("");
                if touched_file_set.contains(file_part) {
                    return true;
                }
            }
            touched_domain_slugs.contains(&slug_for_target(&ann.target_id))
        })
        .collect();
    relevant.sort_by(|a, b| a.target_id.cmp(&b.target_id));

    let mut stale_notes = Vec::new();
    let mut broken_references = Vec::new();

    for ann in &relevant {
        let in_core = target_in_core_scope(&ann.target_id, &norm_core_paths, &touched_files);
        let safe_tid = sanitize_inline_untrusted(&redact_sensitive(&ann.target_id));
        let safe_summary = sanitize_inline_untrusted(&redact_sensitive(&ann.summary));
        if ann.stale {
            stale_notes.push(StaleNoteFinding {
                target_id: safe_tid.clone(),
                source_layer: ann.source_layer.clone(),
                summary: safe_summary,
                updated_at: ann.updated_at.clone(),
                in_core_scope: in_core,
            });
        }
        let mut combined_text = ann.summary.clone();
        for inv in &ann.invariants {
            combined_text.push('\n');
            combined_text.push_str(inv);
        }
        for r in extract_note_references(&combined_text) {
            if !reference_exists(store, &r)? {
                broken_references.push(BrokenReferenceFinding {
                    target_id: safe_tid.clone(),
                    source_layer: ann.source_layer.clone(),
                    reference: sanitize_inline_untrusted(&redact_sensitive(&r)),
                    in_core_scope: in_core,
                });
            }
        }
    }

    let has_blocking = stale_notes.iter().any(|f| f.in_core_scope)
        || broken_references.iter().any(|f| f.in_core_scope);
    let passed = !opts.strict || !has_blocking;

    let report = CheckReport {
        project_root: repo_root.to_string_lossy().to_string(),
        diff_source,
        touched_files,
        audited_annotations: relevant.len(),
        stale_notes,
        broken_references,
        strict: opts.strict,
        core_paths: norm_core_paths,
        passed,
    };

    let raw = if opts.json {
        serde_json::to_string_pretty(&report)?
    } else {
        format_check_compact(&report)
    };
    Ok((redact_sensitive(&raw), !passed))
}

/// Runs `skellycode check`, refreshing the graph and auditing `[STALE]` domain notes
/// and broken references scoped to the git diff. Returns `(rendered_output, strict_failed)`.
pub fn run_check(root: Option<&Path>, opts: &CheckOptions) -> Result<(String, bool)> {
    if let Some(range) = opts.diff.as_deref() {
        validate_git_diff_range(range)?;
    }
    let (identity, _paths, store, _stats) = open_and_refresh(root)?;
    run_check_on(&identity.worktree_root, &store, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skellycode_core::{
        PersistenceMode, ProjectIdentity, ProjectPaths, load_merged_annotations,
        resolve_project_identity, switch_persistence_mode, write_annotation,
    };
    use skellycode_parse::index_repository;
    use std::fs;

    fn git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git must be installed for check tests");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_temp_git_repo(repo: &Path) {
        fs::create_dir_all(repo).unwrap();
        git_ok(repo, &["init", "-q"]);
        git_ok(repo, &["config", "user.email", "test@skellycode.dev"]);
        git_ok(repo, &["config", "user.name", "Skelly Test"]);
    }

    fn isolated_fixture(base: &Path, repo: &Path) -> (ProjectIdentity, ProjectPaths, SkellyStore) {
        let identity = resolve_project_identity(repo).unwrap();
        let cache_root = base.join("cache");
        let worktree_cache_dir = cache_root.join("wt");
        let paths = ProjectPaths {
            cache_root: cache_root.clone(),
            project_cache_dir: cache_root.join("proj"),
            blobs_dir: cache_root.join("blobs"),
            worktree_cache_dir: worktree_cache_dir.clone(),
            db_path: worktree_cache_dir.join("graph.db"),
            solo_data_dir: base.join("solo"),
            vault_project_dir: base.join("vault").join("proj"),
            team_data_dir: identity.worktree_root.join(".skellycode"),
            backups_dir: base.join("backups"),
            fs_relocated_warning: None,
        };
        let mut store = SkellyStore::open(&paths.db_path).unwrap();
        index_repository(&identity, &paths, &mut store).unwrap();
        (identity, paths, store)
    }

    fn annotate_in(
        identity: &ProjectIdentity,
        paths: &ProjectPaths,
        store: &mut SkellyStore,
        target_id: &str,
        summary: &str,
        tags: &[String],
        invariants: &[String],
    ) {
        let hash = store.current_content_hash(target_id).unwrap();
        write_annotation(identity, paths, target_id, summary, tags, invariants, &hash).unwrap();
        let merged = load_merged_annotations(paths);
        store.sync_annotations(&merged).unwrap();
    }

    #[test]
    fn check_detects_stale_note_only_in_touched_module_and_ignores_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("proj_chk_stale");
        init_temp_git_repo(&repo);
        fs::create_dir_all(repo.join("src/core")).unwrap();
        fs::create_dir_all(repo.join("src/ui")).unwrap();
        fs::write(repo.join("src/core/engine.rs"), "pub fn run_engine() {}\n").unwrap();
        fs::write(repo.join("src/ui/panel.rs"), "pub fn draw_panel() {}\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "initial"]);

        let (id, paths, mut store) = isolated_fixture(tmp.path(), &repo);
        annotate_in(
            &id,
            &paths,
            &mut store,
            "dir:src/core",
            "Core engine logic",
            &["core".into()],
            &[],
        );
        annotate_in(
            &id,
            &paths,
            &mut store,
            "dir:src/ui",
            "UI panel rendering",
            &["ui".into()],
            &[],
        );

        // Commit 1 edits src/ui -> dir:src/ui becomes stale
        fs::write(repo.join("src/ui/panel.rs"), "pub fn draw_panel_v2() {}\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "edit ui"]);

        // Commit 2 edits ONLY src/core -> HEAD~1..HEAD only touches src/core
        fs::write(
            repo.join("src/core/engine.rs"),
            "pub fn run_engine_v2() {}\n",
        )
        .unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "edit core"]);

        index_repository(&id, &paths, &mut store).unwrap();

        let opts = CheckOptions {
            ci: true,
            diff: Some("HEAD~1..HEAD".into()),
            strict: false,
            json: true,
            core_paths: vec![],
        };
        let (out, strict_failed) = run_check_on(&id.worktree_root, &store, &opts).unwrap();
        assert!(!strict_failed, "advisory mode must never fail");
        let rep: CheckReport = serde_json::from_str(&out).unwrap();
        assert!(rep.passed);
        assert_eq!(
            rep.stale_notes.len(),
            1,
            "expected only touched module stale note, got: {:?}",
            rep.stale_notes
        );
        assert_eq!(rep.stale_notes[0].target_id, "dir:src/core");
    }

    #[test]
    fn check_detects_broken_references_in_team_domain_notes() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("proj_chk_broken");
        init_temp_git_repo(&repo);
        fs::create_dir_all(repo.join("src/auth")).unwrap();
        fs::write(repo.join("src/auth/mod.rs"), "pub fn verify_token() {}\n").unwrap();
        fs::write(
            repo.join("src/auth/legacy.rs"),
            "pub fn legacy_login() {}\n",
        )
        .unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "initial"]);

        let (id, paths, mut store) = isolated_fixture(tmp.path(), &repo);
        switch_persistence_mode(&id, &paths, PersistenceMode::Team).unwrap();
        annotate_in(
            &id,
            &paths,
            &mut store,
            "dir:src/auth",
            "Auth uses `src/auth/mod.rs` (`auth::verify_token`) and `src/auth/legacy.rs` (`auth::legacy_login`).",
            &["security".into()],
            &["Never remove sym:src/auth/legacy.rs::legacy_login without migration".into()],
        );
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "add team note"]);

        fs::remove_file(repo.join("src/auth/legacy.rs")).unwrap();
        git_ok(&repo, &["add", "-A"]);
        git_ok(&repo, &["commit", "-q", "-m", "remove legacy auth"]);

        index_repository(&id, &paths, &mut store).unwrap();

        let opts = CheckOptions {
            ci: true,
            diff: Some("HEAD~1..HEAD".into()),
            strict: false,
            json: true,
            core_paths: vec![],
        };
        let (out, strict_failed) = run_check_on(&id.worktree_root, &store, &opts).unwrap();
        assert!(!strict_failed);
        let rep: CheckReport = serde_json::from_str(&out).unwrap();
        let broken: Vec<&str> = rep
            .broken_references
            .iter()
            .map(|b| b.reference.as_str())
            .collect();
        assert!(
            broken.contains(&"src/auth/legacy.rs"),
            "expected broken file ref, got: {broken:?}"
        );
        assert!(
            broken.contains(&"auth::legacy_login"),
            "expected broken symbol ref, got: {broken:?}"
        );
        assert!(
            broken.contains(&"sym:src/auth/legacy.rs::legacy_login"),
            "expected broken sym: ref, got: {broken:?}"
        );
        assert!(
            !broken.contains(&"src/auth/mod.rs"),
            "existing file must not be flagged: {broken:?}"
        );
    }

    #[test]
    fn check_advisory_vs_strict_and_core_path_filtering() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("proj_chk_strict");
        init_temp_git_repo(&repo);
        fs::create_dir_all(repo.join("src/core")).unwrap();
        fs::create_dir_all(repo.join("src/ui")).unwrap();
        fs::write(repo.join("src/core/lib.rs"), "pub fn core_v1() {}\n").unwrap();
        fs::write(repo.join("src/ui/lib.rs"), "pub fn ui_v1() {}\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "initial"]);

        let (id, paths, mut store) = isolated_fixture(tmp.path(), &repo);
        annotate_in(&id, &paths, &mut store, "dir:src/ui", "UI module", &[], &[]);

        fs::write(repo.join("src/ui/lib.rs"), "pub fn ui_v2() {}\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "edit ui"]);
        index_repository(&id, &paths, &mut store).unwrap();

        // 1. Advisory -> passes
        let (out_adv, fail_adv) = run_check_on(
            &id.worktree_root,
            &store,
            &CheckOptions {
                ci: true,
                diff: Some("HEAD~1..HEAD".into()),
                strict: false,
                json: false,
                core_paths: vec![],
            },
        )
        .unwrap();
        assert!(!fail_adv);
        assert!(out_adv.contains("PASS") && out_adv.contains("[STALE]"));

        // 2. Strict without core_paths -> fails
        let (out_strict, fail_strict) = run_check_on(
            &id.worktree_root,
            &store,
            &CheckOptions {
                ci: true,
                diff: Some("HEAD~1..HEAD".into()),
                strict: true,
                json: false,
                core_paths: vec![],
            },
        )
        .unwrap();
        assert!(fail_strict, "expected strict mode to fail on stale note");
        assert!(out_strict.contains("FAIL"));

        // 3. Strict with --core-path src/core -> ignores drift in src/ui and passes
        let (out_core, fail_core) = run_check_on(
            &id.worktree_root,
            &store,
            &CheckOptions {
                ci: true,
                diff: Some("HEAD~1..HEAD".into()),
                strict: true,
                json: true,
                core_paths: vec!["src/core".into()],
            },
        )
        .unwrap();
        assert!(
            !fail_core,
            "drift outside --core-path must not fail --strict"
        );
        let rep: CheckReport = serde_json::from_str(&out_core).unwrap();
        assert!(rep.passed);
        assert_eq!(rep.stale_notes.len(), 1);
        assert!(!rep.stale_notes[0].in_core_scope);
    }

    #[test]
    fn check_rejects_malicious_diff_range_starting_with_dash() {
        let err = validate_git_diff_range("--exec=id").unwrap_err();
        assert!(err.to_string().contains("option injection"));
        let err2 = validate_git_diff_range("-c core.pager=sh").unwrap_err();
        assert!(err2.to_string().contains("option injection"));
        assert!(validate_git_diff_range("origin/main..HEAD").is_ok());
        let e2e = run_check(
            None,
            &CheckOptions {
                diff: Some("--exec=id".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(e2e.to_string().contains("option injection"));
    }

    #[test]
    fn check_json_output_is_valid_and_stable() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("proj_chk_json");
        init_temp_git_repo(&repo);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn stable_api() {}\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-q", "-m", "initial"]);

        let (id, _paths, store) = isolated_fixture(tmp.path(), &repo);
        let opts = CheckOptions {
            ci: true,
            diff: None,
            strict: false,
            json: true,
            core_paths: vec![],
        };
        let (out1, fail1) = run_check_on(&id.worktree_root, &store, &opts).unwrap();
        let (out2, fail2) = run_check_on(&id.worktree_root, &store, &opts).unwrap();
        assert!(!fail1 && !fail2);
        assert_eq!(out1, out2);
        let v: serde_json::Value = serde_json::from_str(&out1).unwrap();
        assert_eq!(v["passed"], serde_json::json!(true));
        assert!(v["stale_notes"].is_array());
        assert!(v["broken_references"].is_array());
    }
}

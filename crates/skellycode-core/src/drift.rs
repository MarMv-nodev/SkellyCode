use crate::store::SkellyStore;
use anyhow::Result;
use std::collections::BTreeSet;
use std::path::Path;

const KNOWN_REF_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "sh", "bash", "c", "h", "cc", "cpp", "cxx",
    "hpp", "hh", "cs", "go", "java", "rb", "php", "kt", "kts", "swift", "scala", "sc", "sql",
    "toml", "json", "yaml", "yml", "md", "proto", "thrift", "graphql", "gql", "hlsl", "glsl",
    "wgsl", "tf", "tfvars", "hcl", "bzl", "cmake", "gradle", "xml",
];

fn normalize_rel_ref_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_end_matches('/').to_string()
}

fn looks_like_repo_file_path(token: &str) -> bool {
    if token.is_empty()
        || token.starts_with('-')
        || token.starts_with('/')
        || token.contains("://")
        || token.contains('*')
        || token.contains('?')
        || token.contains(' ')
        || token.contains("..")
    {
        return false;
    }
    let norm = normalize_rel_ref_path(token);
    if !norm.contains('/') {
        return false;
    }
    let Some(ext) = Path::new(&norm).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    KNOWN_REF_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

fn looks_like_qualified_symbol(token: &str) -> bool {
    if !token.contains("::") || token.starts_with("::") || token.ends_with("::") {
        return false;
    }
    if token.contains('/') || token.contains(' ') || token.contains("://") {
        return false;
    }
    let parts: Vec<&str> = token.split("::").collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && p.chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        })
}

/// Pure helper extracting explicit entity IDs (`file:...`, `dir:...`, `sym:...`),
/// backtick-quoted repo paths (`` `crates/foo/bar.rs` ``), and qualified symbols
/// (`` `auth::verify_token` ``) from domain annotation text.
pub fn extract_note_references(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();

    // 1. Explicit entity IDs anywhere in text: file:..., dir:..., sym:..., chan:...
    for prefix in ["file:", "dir:", "sym:", "chan:"] {
        let mut rest = text;
        while let Some(idx) = rest.find(prefix) {
            let before_ok = idx == 0
                || rest[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_' && c != ':');
            let candidate_slice = &rest[idx..];
            let end = candidate_slice
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '`' | '"'
                                | '\''
                                | '('
                                | ')'
                                | '['
                                | ']'
                                | '{'
                                | '}'
                                | ','
                                | ';'
                                | '<'
                                | '>'
                        )
                })
                .unwrap_or(candidate_slice.len());
            let raw = candidate_slice[..end].trim_end_matches('.');
            if before_ok
                && let Some(body) = raw.strip_prefix(prefix)
                && !body.is_empty()
                && !body.contains('*')
                && !body.contains("..")
            {
                if prefix == "sym:" || prefix == "chan:" {
                    out.insert(raw.to_string());
                } else {
                    let norm = normalize_rel_ref_path(body);
                    if !norm.is_empty() {
                        out.insert(format!("{prefix}{norm}"));
                    }
                }
            }
            rest = &candidate_slice[end.max(prefix.len())..];
        }
    }

    // 2. Backtick-quoted repo paths and qualified symbols
    let mut chars = text.char_indices().peekable();
    while let Some((i, ch)) = chars.next() {
        if ch != '`' {
            continue;
        }
        if text[i..].starts_with("```") {
            let after = &text[i + 3..];
            if let Some(close) = after.find("```") {
                let jump_to = i + 3 + close + 3;
                while chars.peek().is_some_and(|&(idx, _)| idx < jump_to) {
                    chars.next();
                }
            }
            continue;
        }
        let start = i + 1;
        let mut end = None;
        for (j, c2) in chars.by_ref() {
            if c2 == '`' {
                end = Some(j);
                break;
            }
            if c2 == '\n' {
                break;
            }
        }
        if let Some(e) = end {
            let inner = text[start..e].trim();
            if inner.starts_with("file:")
                || inner.starts_with("dir:")
                || inner.starts_with("sym:")
                || inner.starts_with("chan:")
            {
                continue;
            }
            if looks_like_repo_file_path(inner) {
                out.insert(normalize_rel_ref_path(inner));
            } else if looks_like_qualified_symbol(inner) {
                out.insert(inner.to_string());
            }
        }
    }

    out.into_iter().collect()
}

/// Maps normalized repo-relative touched file paths to their `file:*` and ancestor `dir:*` target IDs.
pub fn target_ids_for_touched_paths(touched_paths: &[String]) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for raw in touched_paths {
        let p = normalize_rel_ref_path(raw);
        if p.is_empty() {
            continue;
        }
        ids.insert(format!("file:{p}"));
        let mut cur = match p.rfind('/') {
            Some(i) => p[..i].to_string(),
            None => ".".to_string(),
        };
        loop {
            ids.insert(format!("dir:{cur}"));
            if cur == "." {
                break;
            }
            cur = match cur.rfind('/') {
                Some(i) => cur[..i].to_string(),
                None => ".".to_string(),
            };
        }
    }
    ids.into_iter().collect()
}

/// Verifies whether an explicit entity ID (`file:...`, `dir:...`, `sym:...`, `chan:...`),
/// repo-relative file path, or qualified symbol (`mod::fn`) still exists in `store`
/// (including an attached `base_snap`, respecting local `tombstones`).
pub fn reference_exists(store: &SkellyStore, reference: &str) -> Result<bool> {
    let r = reference.trim();
    if r.is_empty() {
        return Ok(false);
    }
    if r == "repo:root" {
        return Ok(true);
    }

    // 1. Explicit entity ID
    if r.starts_with("file:")
        || r.starts_with("dir:")
        || r.starts_with("sym:")
        || r.starts_with("chan:")
    {
        if store.lookup_node_as_hit(r)?.is_some() {
            return Ok(true);
        }
        if r.starts_with("file:") || r.starts_with("dir:") {
            if store.current_content_hash(r)? != "untracked" {
                return Ok(true);
            }
            if store.has_base_snapshot() {
                if let Some(fp) = r.strip_prefix("file:") {
                    if store.base_snapshot_has_file(&normalize_rel_ref_path(fp))? {
                        return Ok(true);
                    }
                } else if let Some(dp) = r.strip_prefix("dir:")
                    && store.base_snapshot_has_dir(&normalize_rel_ref_path(dp))?
                {
                    return Ok(true);
                }
            }
        }
        if let Some((resolved_id, _, _)) = store.resolve_entity_id(r)?
            && resolved_id == r
        {
            return Ok(true);
        }
        return Ok(false);
    }

    // 2. Qualified symbol reference (e.g. `auth::verify_token`)
    if r.contains("::") && !r.contains('/') {
        let (module_hint, short) = r.rsplit_once("::").unwrap_or(("", r));
        let cands = store.load_symbol_candidates_for(&[short])?;
        if let Some(list) = cands.get(short) {
            let suffix = format!("::{r}");
            let seg_match = |hay: &str, hint: &str| -> bool {
                !hint.is_empty()
                    && (hay == hint
                        || hay.starts_with(&format!("{hint}/"))
                        || hay.starts_with(&format!("{hint}."))
                        || hay.contains(&format!("/{hint}/"))
                        || hay.contains(&format!("/{hint}.")))
            };
            if list.iter().any(|c| {
                c.id.ends_with(&suffix)
                    || seg_match(&c.file_path, module_hint)
                    || seg_match(&c.subsystem, module_hint)
            }) {
                return Ok(true);
            }
        }
        if let Some((_, name, _)) = store.resolve_entity_id(r)?
            && name == r
        {
            return Ok(true);
        }
        return Ok(false);
    }

    // 3. Repo-relative file path
    let norm = normalize_rel_ref_path(r);
    let file_id = format!("file:{norm}");
    if store.lookup_node_as_hit(&file_id)?.is_some()
        || store.current_content_hash(&file_id)? != "untracked"
    {
        return Ok(true);
    }
    if store.has_base_snapshot() && store.base_snapshot_has_file(&norm)? {
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::resolve_project_identity;
    use crate::model::{FileRecord, NodeKind, NodeRecord};

    #[test]
    fn extract_note_references_captures_ids_paths_and_qualified_symbols() {
        let text = "Handles auth in file:crates/core/src/auth.rs, dir:crates/core, \
            sym:crates/core/src/auth.rs::verify_token, `crates/cli/src/ops.rs`, \
            and `auth::verify_token`. Ignores `https://example.com/a.rs`, `--strict`, \
            `src/*.rs`, and plain `helper`.";
        let refs = extract_note_references(text);
        assert!(
            refs.contains(&"file:crates/core/src/auth.rs".to_string()),
            "got: {refs:?}"
        );
        assert!(
            refs.contains(&"dir:crates/core".to_string()),
            "got: {refs:?}"
        );
        assert!(
            refs.contains(&"sym:crates/core/src/auth.rs::verify_token".to_string()),
            "got: {refs:?}"
        );
        assert!(
            refs.contains(&"crates/cli/src/ops.rs".to_string()),
            "got: {refs:?}"
        );
        assert!(
            refs.contains(&"auth::verify_token".to_string()),
            "got: {refs:?}"
        );
        assert!(!refs.iter().any(|r| r.contains("example.com")
            || r.contains("--strict")
            || r.contains('*')
            || r == "helper"));
    }

    #[test]
    fn target_ids_for_touched_paths_includes_file_and_all_ancestor_dirs() {
        let ids = target_ids_for_touched_paths(&["./src\\core\\auth.rs".to_string()]);
        assert_eq!(
            ids,
            vec![
                "dir:.".to_string(),
                "dir:src".to_string(),
                "dir:src/core".to_string(),
                "file:src/core/auth.rs".to_string(),
            ]
        );
    }

    #[test]
    fn reference_exists_verifies_files_dirs_symbols_and_detects_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let id = resolve_project_identity(tmp.path()).unwrap();
        let mut store = SkellyStore::open(&tmp.path().join("refs.db")).unwrap();
        let files = vec![FileRecord {
            path: "src/auth.rs".into(),
            language: "rust".into(),
            content_hash: "h1".into(),
            size_bytes: 50,
            line_count: 5,
            mtime_secs: 0,
        }];
        let nodes = vec![
            NodeRecord::simple(
                "file:src/auth.rs",
                NodeKind::File,
                "auth.rs",
                "src/auth.rs",
                "rust",
                "h1",
                0.9,
                "src",
            ),
            NodeRecord::simple(
                "sym:src/auth.rs::verify_token",
                NodeKind::Callable,
                "verify_token",
                "src/auth.rs",
                "rust",
                "h1",
                0.9,
                "src",
            ),
        ];
        store
            .apply_incremental_update(&id, &[], &files, &nodes, &[])
            .unwrap();

        assert!(reference_exists(&store, "file:src/auth.rs").unwrap());
        assert!(reference_exists(&store, "dir:src").unwrap());
        assert!(reference_exists(&store, "sym:src/auth.rs::verify_token").unwrap());
        assert!(reference_exists(&store, "src/auth.rs").unwrap());
        assert!(reference_exists(&store, "auth::verify_token").unwrap());

        assert!(!reference_exists(&store, "file:src/deleted.rs").unwrap());
        assert!(!reference_exists(&store, "src/deleted.rs").unwrap());
        assert!(!reference_exists(&store, "sym:src/auth.rs::old_fn").unwrap());
        assert!(!reference_exists(&store, "auth::old_fn").unwrap());
    }
}

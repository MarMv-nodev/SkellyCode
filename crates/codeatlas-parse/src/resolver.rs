use codeatlas_core::{Confidence, SymbolCandidate};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Structured Cargo dependency extracted from `Cargo.toml` for workspace-aware resolution.
#[derive(Debug, Clone)]
pub struct CargoDepRaw {
    pub dep_name: String,
    pub path: Option<String>,
    pub workspace: bool,
    pub section: String,
}

/// Generic symbol names that must never trigger unscoped cross-file/cross-subsystem `Calls` edges.
fn is_generic_call_name(name: &str) -> bool {
    matches!(
        name,
        "new"
            | "default"
            | "from"
            | "into"
            | "try_from"
            | "try_into"
            | "clone"
            | "fmt"
            | "eq"
            | "ne"
            | "cmp"
            | "partial_cmp"
            | "hash"
            | "drop"
            | "deref"
            | "open"
            | "close"
            | "read"
            | "write"
            | "flush"
            | "run"
            | "exec"
            | "execute"
            | "init"
            | "start"
            | "stop"
            | "parse"
            | "render"
            | "build"
            | "create"
            | "update"
            | "delete"
            | "remove"
            | "get"
            | "set"
            | "push"
            | "pop"
            | "len"
            | "is_empty"
            | "iter"
            | "into_iter"
            | "next"
            | "map"
            | "filter"
            | "collect"
            | "find"
            | "sort"
            | "clear"
            | "reset"
            | "load"
            | "save"
            | "check"
            | "test"
            | "main"
            | "log"
            | "info"
            | "warn"
            | "error"
            | "debug"
            | "trace"
            | "ok"
            | "err"
            | "unwrap"
            | "expect"
            | "to_string"
            | "as_str"
            | "as_ref"
            | "on"
            | "off"
            | "emit"
            | "add"
            | "contains"
            | "insert"
            | "keys"
            | "values"
            | "entries"
            | "split"
            | "join"
            | "trim"
            | "replace"
            | "format"
            | "print"
            | "println"
            | "status"
            | "apply"
            | "handle"
            | "process"
            | "fetch"
            | "send"
            | "recv"
            | "call"
            | "bind"
    )
}

fn lang_family(lang: &str) -> &str {
    match lang {
        "javascript" | "typescript" | "tsx" => "js",
        "c" | "cpp" => "c_cpp",
        other => other,
    }
}

/// Normalizes a relative POSIX path by resolving `.` and `..` without touching the filesystem.
pub fn normalize_rel_path(path: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().to_string());
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn join_rel(base_dir: &str, rel: &str) -> Option<String> {
    let joined = if base_dir.is_empty() || base_dir == "." {
        rel.to_string()
    } else {
        format!("{base_dir}/{rel}")
    };
    normalize_rel_path(&joined)
}

fn parent_dir_str(rel_path: &str) -> &str {
    match rel_path.rfind('/') {
        Some(idx) => &rel_path[..idx],
        None => "",
    }
}

/// O(F) repository-wide import and call resolution context built once per indexing run.
pub struct RepoResolutionContext {
    pub file_set: HashSet<String>,
    pub file_subsystem: HashMap<String, String>,
    pub file_lang: HashMap<String, String>,
    /// Rust crate name (both `foo-bar` and `foo_bar`) -> crate directory ("" for root).
    rust_crates: HashMap<String, String>,
    /// Crate directory -> entry file rel_path (`src/lib.rs` or `src/main.rs`).
    rust_crate_entries: HashMap<String, String>,
    /// Workspace `[workspace.dependencies]` path dep name -> target crate dir.
    rust_workspace_path_deps: HashMap<String, String>,
    /// JS/TS tsconfig `paths` prefix aliases `(from_prefix, to_prefix)`.
    js_aliases: Vec<(String, String)>,
    /// JS/TS `package.json` package name -> entry file rel_path.
    js_packages: HashMap<String, String>,
    /// Go module prefix from `go.mod`.
    go_module: Option<String>,
    /// Go directory -> representative `.go` file in that package directory.
    go_dir_files: HashMap<String, String>,
    /// Exact 1- or 2-segment path suffixes -> matching rel_paths.
    suffix_index: HashMap<String, Vec<String>>,
    /// File stem -> matching rel_paths (used for C/C++ header/source pairing).
    stem_index: HashMap<String, Vec<String>>,
}

impl RepoResolutionContext {
    pub fn build(root: &Path, files: &[(String, String, String)]) -> Self {
        let mut file_set = HashSet::with_capacity(files.len());
        let mut file_subsystem = HashMap::with_capacity(files.len());
        let mut file_lang = HashMap::with_capacity(files.len());
        let mut suffix_index: HashMap<String, Vec<String>> = HashMap::new();
        let mut stem_index: HashMap<String, Vec<String>> = HashMap::new();
        let mut go_dir_files: HashMap<String, String> = HashMap::new();

        for (rel, lang, sub) in files {
            file_set.insert(rel.clone());
            file_subsystem.insert(rel.clone(), sub.clone());
            file_lang.insert(rel.clone(), lang.clone());

            // 1-segment and 2-segment suffix index
            let segs: Vec<&str> = rel.split('/').collect();
            if let Some(&last) = segs.last() {
                suffix_index
                    .entry(last.to_string())
                    .or_default()
                    .push(rel.clone());
                if segs.len() >= 2 {
                    let two = format!("{}/{}", segs[segs.len() - 2], last);
                    suffix_index.entry(two).or_default().push(rel.clone());
                }
            }
            if let Some(stem) = Path::new(rel).file_stem().and_then(|s| s.to_str()) {
                stem_index
                    .entry(stem.to_string())
                    .or_default()
                    .push(rel.clone());
            }
            if lang == "go" && !rel.ends_with("_test.go") {
                let dir = parent_dir_str(rel).to_string();
                go_dir_files.entry(dir).or_insert_with(|| rel.clone());
            }
        }

        let mut rust_crates = HashMap::new();
        let mut rust_crate_entries = HashMap::new();
        let mut rust_workspace_path_deps = HashMap::new();
        let mut js_aliases = Vec::new();
        let mut js_packages = HashMap::new();

        // Parse lightweight manifest files (Cargo.toml, package.json, tsconfig.json)
        for (rel, _, _) in files {
            let fname = Path::new(rel)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if fname == "Cargo.toml" {
                if let Ok(content) = fs::read_to_string(root.join(rel)) {
                    if let Ok(tbl) = toml::from_str::<toml::Table>(&content) {
                        let crate_dir = parent_dir_str(rel).to_string();
                        // Register entry file for this crate directory
                        let lib_cand = if crate_dir.is_empty() {
                            "src/lib.rs".to_string()
                        } else {
                            format!("{crate_dir}/src/lib.rs")
                        };
                        let main_cand = if crate_dir.is_empty() {
                            "src/main.rs".to_string()
                        } else {
                            format!("{crate_dir}/src/main.rs")
                        };
                        let entry = if file_set.contains(&lib_cand) {
                            Some(lib_cand)
                        } else if file_set.contains(&main_cand) {
                            Some(main_cand)
                        } else {
                            None
                        };
                        if let Some(entry_path) = entry {
                            rust_crate_entries.insert(crate_dir.clone(), entry_path);
                        }
                        if let Some(name) = tbl
                            .get("package")
                            .and_then(|p| p.get("name"))
                            .and_then(|n| n.as_str())
                        {
                            rust_crates.insert(name.to_string(), crate_dir.clone());
                            rust_crates.insert(name.replace('-', "_"), crate_dir.clone());
                        }
                        if let Some(lib_name) = tbl
                            .get("lib")
                            .and_then(|l| l.get("name"))
                            .and_then(|n| n.as_str())
                        {
                            rust_crates.insert(lib_name.to_string(), crate_dir.clone());
                            rust_crates.insert(lib_name.replace('-', "_"), crate_dir.clone());
                        }
                        // Root [workspace.dependencies] path entries
                        if let Some(ws_deps) = tbl
                            .get("workspace")
                            .and_then(|w| w.get("dependencies"))
                            .and_then(|d| d.as_table())
                        {
                            for (dep_name, spec) in ws_deps {
                                if let Some(p) = spec.get("path").and_then(|v| v.as_str()) {
                                    if let Some(norm) = join_rel(&crate_dir, p) {
                                        rust_workspace_path_deps
                                            .insert(dep_name.clone(), norm.clone());
                                        rust_workspace_path_deps
                                            .insert(dep_name.replace('-', "_"), norm);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if fname == "package.json" {
                if let Ok(content) = fs::read_to_string(root.join(rel)) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                        let pkg_dir = parent_dir_str(rel);
                        if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                            let candidates = [
                                val.get("main").and_then(|v| v.as_str()).unwrap_or(""),
                                "src/index.ts",
                                "src/index.tsx",
                                "src/index.js",
                                "index.ts",
                                "index.js",
                            ];
                            for c in candidates {
                                if c.is_empty() {
                                    continue;
                                }
                                if let Some(norm) = join_rel(pkg_dir, c) {
                                    if file_set.contains(&norm) {
                                        js_packages.insert(name.to_string(), norm);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            } else if fname == "tsconfig.json" || fname == "jsconfig.json" {
                if let Ok(content) = fs::read_to_string(root.join(rel)) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                        let base_dir = parent_dir_str(rel);
                        let base_url = val
                            .get("compilerOptions")
                            .and_then(|c| c.get("baseUrl"))
                            .and_then(|b| b.as_str())
                            .unwrap_or(".");
                        if let Some(paths) = val
                            .get("compilerOptions")
                            .and_then(|c| c.get("paths"))
                            .and_then(|p| p.as_object())
                        {
                            for (alias, targets) in paths {
                                let Some(first_target) = targets
                                    .as_array()
                                    .and_then(|a| a.first())
                                    .and_then(|v| v.as_str())
                                else {
                                    continue;
                                };
                                let from_prefix = alias.trim_end_matches('*').to_string();
                                let raw_to = first_target.trim_end_matches('*');
                                let joined_base = join_rel(base_dir, base_url).unwrap_or_default();
                                let to_prefix = join_rel(&joined_base, raw_to)
                                    .map(|p| format!("{p}/"))
                                    .unwrap_or_default();
                                if !from_prefix.is_empty() {
                                    js_aliases.push((from_prefix, to_prefix));
                                }
                            }
                        }
                    }
                }
            }
        }

        // Optional go.mod at repo root
        let go_module = fs::read_to_string(root.join("go.mod"))
            .ok()
            .and_then(|txt| {
                txt.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix("module ")
                        .map(|m| m.trim().to_string())
                })
            });

        Self {
            file_set,
            file_subsystem,
            file_lang,
            rust_crates,
            rust_crate_entries,
            rust_workspace_path_deps,
            js_aliases,
            js_packages,
            go_module,
            go_dir_files,
            suffix_index,
            stem_index,
        }
    }

    /// Resolves a local `Cargo.toml` dependency (`path = ...` or `{ workspace = true }`)
    /// into the target crate's actual entry file (`src/lib.rs` or `src/main.rs`).
    pub fn resolve_cargo_dep(&self, cargo_toml_rel: &str, dep: &CargoDepRaw) -> Option<String> {
        let base_dir = parent_dir_str(cargo_toml_rel);
        if let Some(ref rel_p) = dep.path {
            if let Some(target_dir) = join_rel(base_dir, rel_p) {
                if let Some(entry) = self.rust_crate_entries.get(&target_dir) {
                    return Some(entry.clone());
                }
            }
        }
        if dep.workspace {
            if let Some(target_dir) = self
                .rust_workspace_path_deps
                .get(&dep.dep_name)
                .or_else(|| self.rust_crates.get(&dep.dep_name))
            {
                if let Some(entry) = self.rust_crate_entries.get(target_dir) {
                    return Some(entry.clone());
                }
            }
        }
        None
    }

    /// Resolves a raw import/include/use/mod statement into concrete repository `rel_path` targets.
    pub fn resolve_import(
        &self,
        src_rel_path: &str,
        src_lang: &str,
        raw_import: &str,
    ) -> Vec<(String, Confidence)> {
        let mut results: Vec<(String, Confidence)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push = |target: String, conf: Confidence| {
            if target != src_rel_path && seen.insert(target.clone()) {
                results.push((target, conf));
            }
        };

        match src_lang {
            "rust" => {
                for (t, c) in self.resolve_rust_import(src_rel_path, raw_import) {
                    push(t, c);
                }
            }
            "javascript" | "typescript" | "tsx" => {
                for (t, c) in self.resolve_js_import(src_rel_path, raw_import) {
                    push(t, c);
                }
            }
            "python" => {
                for (t, c) in self.resolve_python_import(src_rel_path, raw_import) {
                    push(t, c);
                }
            }
            "go" => {
                for (t, c) in self.resolve_go_import(raw_import) {
                    push(t, c);
                }
            }
            "c" | "cpp" => {
                for (t, c) in self.resolve_c_include(src_rel_path, raw_import) {
                    push(t, c);
                }
            }
            _ => {
                for (t, c) in self.resolve_generic_import(src_rel_path, src_lang, raw_import) {
                    push(t, c);
                }
            }
        }
        results
    }

    fn enclosing_rust_crate_dir(&self, rel_path: &str) -> String {
        let mut cur = PathBuf::from(parent_dir_str(rel_path));
        loop {
            let s = cur.to_string_lossy().replace('\\', "/");
            if self.rust_crate_entries.contains_key(&s) {
                return s;
            }
            if !cur.pop() {
                break;
            }
        }
        String::new()
    }

    fn probe_rust_mod(&self, base_dir: &str, segs: &[&str]) -> Option<String> {
        if segs.is_empty() {
            return None;
        }
        let joined = segs.join("/");
        for cand in [format!("{joined}.rs"), format!("{joined}/mod.rs")] {
            if let Some(norm) = join_rel(base_dir, &cand) {
                if self.file_set.contains(&norm) {
                    return Some(norm);
                }
            }
        }
        None
    }

    fn resolve_rust_import(&self, src_rel_path: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let trimmed = raw.trim().trim_end_matches(';').trim();
        // Strip visibility prefixes (`pub`, `pub(crate)`, `pub(super)`)
        let body = strip_rust_vis(trimmed);

        // Case 1: `mod foo;` (external module file declaration; skip inline `mod foo { ... }`)
        if let Some(rest) = body.strip_prefix("mod ") {
            if rest.contains('{') {
                return out;
            }
            let mod_name = rest.trim().trim_end_matches(';').trim();
            if mod_name.is_empty() {
                return out;
            }
            let src_dir = parent_dir_str(src_rel_path);
            let stem = Path::new(src_rel_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            // For `lib.rs` / `main.rs` / `mod.rs`, submodules live directly in `src_dir`;
            // for `foo.rs`, submodules live in `src_dir/foo/` or sibling `src_dir/`.
            if matches!(stem, "lib" | "main" | "mod") {
                if let Some(hit) = self.probe_rust_mod(src_dir, &[mod_name]) {
                    out.push((hit, Confidence::ResolvedAst));
                }
            } else {
                let nested = join_rel(src_dir, stem).unwrap_or_default();
                if let Some(hit) = self
                    .probe_rust_mod(&nested, &[mod_name])
                    .or_else(|| self.probe_rust_mod(src_dir, &[mod_name]))
                {
                    out.push((hit, Confidence::ResolvedAst));
                }
            }
            return out;
        }

        // Case 2: `use ...` (supports grouped braces `{a, b::c}` and `as ...`)
        let Some(use_expr) = body.strip_prefix("use ") else {
            return out;
        };
        let expanded_paths = expand_rust_use_tree(use_expr);
        let crate_dir = self.enclosing_rust_crate_dir(src_rel_path);
        let crate_src = if crate_dir.is_empty() {
            "src".to_string()
        } else {
            format!("{crate_dir}/src")
        };

        for path_str in expanded_paths {
            let clean = path_str
                .split(" as ")
                .next()
                .unwrap_or(&path_str)
                .trim()
                .trim_start_matches("::");
            let segs: Vec<&str> = clean
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*" && *s != "self")
                .collect();
            if segs.is_empty() {
                continue;
            }
            match segs[0] {
                "crate" => {
                    let rest = &segs[1..];
                    // Try longest matching module prefix first (e.g. `crate::a::b::Type` -> `a/b.rs` or `a.rs`)
                    for len in (1..=rest.len()).rev() {
                        if let Some(hit) = self.probe_rust_mod(&crate_src, &rest[..len]) {
                            out.push((hit, Confidence::ResolvedAst));
                            break;
                        }
                    }
                }
                "super" => {
                    let mut base = PathBuf::from(parent_dir_str(src_rel_path));
                    let mut idx = 0;
                    while idx < segs.len() && segs[idx] == "super" {
                        base.pop();
                        idx += 1;
                    }
                    let base_s = base.to_string_lossy().replace('\\', "/");
                    let rest = &segs[idx..];
                    for len in (1..=rest.len()).rev() {
                        if let Some(hit) = self.probe_rust_mod(&base_s, &rest[..len]) {
                            out.push((hit, Confidence::ResolvedAst));
                            break;
                        }
                    }
                }
                first => {
                    if let Some(target_crate_dir) = self.rust_crates.get(first) {
                        let target_src = if target_crate_dir.is_empty() {
                            "src".to_string()
                        } else {
                            format!("{target_crate_dir}/src")
                        };
                        let rest = &segs[1..];
                        let mut matched_sub = false;
                        for len in (1..=rest.len()).rev() {
                            if let Some(hit) = self.probe_rust_mod(&target_src, &rest[..len]) {
                                out.push((hit, Confidence::ResolvedAst));
                                matched_sub = true;
                                break;
                            }
                        }
                        if !matched_sub {
                            if let Some(entry) = self.rust_crate_entries.get(target_crate_dir) {
                                out.push((entry.clone(), Confidence::ResolvedAst));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    fn probe_js_file(&self, base_rel: &str) -> Option<String> {
        if self.file_set.contains(base_rel) {
            return Some(base_rel.to_string());
        }
        for ext in [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"] {
            let cand = format!("{base_rel}{ext}");
            if self.file_set.contains(&cand) {
                return Some(cand);
            }
        }
        for idx in [
            "/index.ts",
            "/index.tsx",
            "/index.js",
            "/index.jsx",
            "/index.mjs",
        ] {
            let cand = format!("{base_rel}{idx}");
            if self.file_set.contains(&cand) {
                return Some(cand);
            }
        }
        None
    }

    fn resolve_js_import(&self, src_rel_path: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let src_dir = parent_dir_str(src_rel_path);
        for spec in extract_quoted_strings(raw) {
            if spec.starts_with("./") || spec.starts_with("../") {
                if let Some(norm) = join_rel(src_dir, &spec) {
                    if let Some(hit) = self.probe_js_file(&norm) {
                        out.push((hit, Confidence::ResolvedAst));
                    }
                }
            } else {
                // Check tsconfig path aliases
                let mut matched = false;
                for (from_p, to_p) in &self.js_aliases {
                    if let Some(rest) = spec.strip_prefix(from_p.as_str()) {
                        let cand_base = format!("{to_p}{rest}");
                        if let Some(norm) = normalize_rel_path(&cand_base) {
                            if let Some(hit) = self.probe_js_file(&norm) {
                                out.push((hit, Confidence::ResolvedAst));
                                matched = true;
                                break;
                            }
                        }
                    }
                }
                if !matched {
                    if let Some(entry) = self.js_packages.get(&spec) {
                        out.push((entry.clone(), Confidence::ResolvedAst));
                    }
                }
            }
        }
        out
    }

    fn probe_python_mod(&self, base_dir: &str, segs: &[&str]) -> Option<String> {
        if segs.is_empty() {
            return None;
        }
        let joined = segs.join("/");
        for cand in [format!("{joined}.py"), format!("{joined}/__init__.py")] {
            if let Some(norm) = join_rel(base_dir, &cand) {
                if self.file_set.contains(&norm) {
                    return Some(norm);
                }
            }
        }
        None
    }

    fn resolve_python_import(&self, src_rel_path: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let norm_ws = raw.replace(['\n', '\r', '(', ')'], " ");
        let trimmed = norm_ws.trim();

        if let Some(rest) = trimmed.strip_prefix("from ") {
            let mut parts = rest.split(" import ");
            let mod_part = parts.next().unwrap_or("").trim();
            let items_part = parts.next().unwrap_or("").trim();
            let dots = mod_part.chars().take_while(|&c| c == '.').count();
            let mod_tail = &mod_part[dots..];
            let mod_segs: Vec<&str> = mod_tail
                .split('.')
                .filter(|s| !s.is_empty())
                .collect();

            let base_dir = if dots > 0 {
                let mut p = PathBuf::from(parent_dir_str(src_rel_path));
                for _ in 1..dots {
                    p.pop();
                }
                p.to_string_lossy().replace('\\', "/")
            } else {
                String::new()
            };

            let mut matched_mod = false;
            if !mod_segs.is_empty() {
                if let Some(hit) = self
                    .probe_python_mod(&base_dir, &mod_segs)
                    .or_else(|| self.probe_python_mod("src", &mod_segs))
                {
                    out.push((hit, Confidence::ResolvedAst));
                    matched_mod = true;
                }
            }
            // Also check `from . import foo, bar` where `foo` is a submodule
            if !matched_mod || mod_segs.is_empty() {
                for item in items_part.split(',') {
                    let name = item.split(" as ").next().unwrap_or("").trim();
                    if name.is_empty() || name == "*" {
                        continue;
                    }
                    let mut full = mod_segs.clone();
                    full.push(name);
                    if let Some(hit) = self
                        .probe_python_mod(&base_dir, &full)
                        .or_else(|| self.probe_python_mod("src", &full))
                    {
                        out.push((hit, Confidence::ResolvedAst));
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            for item in rest.split(',') {
                let target = item.split(" as ").next().unwrap_or("").trim();
                let segs: Vec<&str> = target.split('.').filter(|s| !s.is_empty()).collect();
                for len in (1..=segs.len()).rev() {
                    if let Some(hit) = self
                        .probe_python_mod("", &segs[..len])
                        .or_else(|| self.probe_python_mod("src", &segs[..len]))
                    {
                        out.push((hit, Confidence::ResolvedAst));
                        break;
                    }
                }
            }
        }
        out
    }

    fn resolve_go_import(&self, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let Some(ref prefix) = self.go_module else {
            return out;
        };
        let prefix_slash = format!("{prefix}/");
        for spec in extract_quoted_strings(raw) {
            if let Some(sub_pkg) = spec.strip_prefix(&prefix_slash) {
                if let Some(go_file) = self.go_dir_files.get(sub_pkg) {
                    out.push((go_file.clone(), Confidence::ResolvedAst));
                }
            }
        }
        out
    }

    fn resolve_c_include(&self, src_rel_path: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let src_dir = parent_dir_str(src_rel_path);
        let src_sub = self
            .file_subsystem
            .get(src_rel_path)
            .map(String::as_str)
            .unwrap_or("");

        // Extract path inside "..." or <...>
        let inc_path = extract_quoted_strings(raw)
            .into_iter()
            .next()
            .or_else(|| {
                let start = raw.find('<')?;
                let end = raw[start + 1..].find('>')?;
                Some(raw[start + 1..start + 1 + end].to_string())
            });
        let Some(inc) = inc_path else {
            return out;
        };

        // 1. Direct relative match
        if let Some(norm) = join_rel(src_dir, &inc) {
            if self.file_set.contains(&norm) {
                out.push((norm, Confidence::ResolvedAst));
                return out;
            }
        }
        // 2. Suffix match on exact header path
        let segs: Vec<&str> = inc.split('/').collect();
        let key2 = if segs.len() >= 2 {
            Some(format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]))
        } else {
            None
        };
        if let Some(k) = key2.as_deref().or(segs.last().copied()) {
            if let Some(cands) = self.suffix_index.get(k) {
                if let Some(best) = pick_best_candidate(cands, src_sub, &self.file_subsystem) {
                    out.push((best, Confidence::ResolvedAst));
                    return out;
                }
            }
        }
        // 3. C/C++ header-to-source stem pairing (e.g. `#include "SpatialHashGrid.h"` -> `SpatialHashGrid.cpp`)
        if let Some(stem) = Path::new(&inc).file_stem().and_then(|s| s.to_str()) {
            if let Some(cands) = self.stem_index.get(stem) {
                let cpp_cands: Vec<String> = cands
                    .iter()
                    .filter(|p| {
                        self.file_lang
                            .get(*p)
                            .map(|l| lang_family(l) == "c_cpp")
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect();
                if let Some(best) = pick_best_candidate(&cpp_cands, src_sub, &self.file_subsystem) {
                    out.push((best, Confidence::HeuristicName));
                }
            }
        }
        out
    }

    fn resolve_generic_import(
        &self,
        src_rel_path: &str,
        src_lang: &str,
        raw: &str,
    ) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let src_dir = parent_dir_str(src_rel_path);
        let src_sub = self
            .file_subsystem
            .get(src_rel_path)
            .map(String::as_str)
            .unwrap_or("");
        let family = lang_family(src_lang);

        // Quoted relative paths (Ruby require, Bash source, PHP require)
        for q in extract_quoted_strings(raw) {
            if let Some(norm) = join_rel(src_dir, &q) {
                if self.file_set.contains(&norm) {
                    out.push((norm, Confidence::ResolvedAst));
                    continue;
                }
            }
            if let Some(stem) = Path::new(&q).file_stem().and_then(|s| s.to_str()) {
                if let Some(cands) = self.stem_index.get(stem) {
                    let same_lang: Vec<String> = cands
                        .iter()
                        .filter(|p| {
                            self.file_lang
                                .get(*p)
                                .map(|l| lang_family(l) == family)
                                .unwrap_or(false)
                        })
                        .cloned()
                        .collect();
                    if same_lang.len() == 1 {
                        out.push((same_lang[0].clone(), Confidence::HeuristicName));
                    }
                }
            }
        }

        // Java/C#/PHP namespace import: `import com.acme.Foo;` -> match last 2 segments or unique stem
        if out.is_empty() && matches!(src_lang, "java" | "csharp" | "php") {
            let cleaned = raw
                .trim()
                .trim_end_matches(';')
                .replace('\\', ".")
                .replace('/', ".");
            if let Some(last_tok) = cleaned.split_whitespace().last() {
                let parts: Vec<&str> = last_tok.split('.').filter(|s| !s.is_empty()).collect();
                if let Some(&class_name) = parts.last() {
                    if let Some(cands) = self.stem_index.get(class_name) {
                        let same_lang: Vec<String> = cands
                            .iter()
                            .filter(|p| {
                                self.file_lang
                                    .get(*p)
                                    .map(|l| lang_family(l) == family)
                                    .unwrap_or(false)
                            })
                            .cloned()
                            .collect();
                        if same_lang.len() == 1 {
                            out.push((same_lang[0].clone(), Confidence::HeuristicName));
                        } else if parts.len() >= 2 {
                            let pkg_hint = format!("/{}/", parts[parts.len() - 2]);
                            let filtered: Vec<String> = same_lang
                                .into_iter()
                                .filter(|p| p.contains(&pkg_hint))
                                .collect();
                            if let Some(best) =
                                pick_best_candidate(&filtered, src_sub, &self.file_subsystem)
                            {
                                out.push((best, Confidence::ResolvedAst));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Resolves a function/method call strictly scoped to language family, imports, and subsystem
    /// to eliminate bogus global-name false positives (e.g. JS `render()` linking to Rust `render()`).
    pub fn resolve_call(
        &self,
        caller_id: &str,
        caller_rel_path: &str,
        caller_lang: &str,
        caller_subsystem: &str,
        imported_files: &HashSet<String>,
        imported_subsystems: &HashSet<String>,
        callee_name: &str,
        candidates: &[SymbolCandidate],
    ) -> Option<String> {
        let family = lang_family(caller_lang);
        let compat: Vec<&SymbolCandidate> = candidates
            .iter()
            .filter(|c| c.id != caller_id && lang_family(&c.language) == family)
            .collect();
        if compat.is_empty() {
            return None;
        }

        // Priority 1: same file
        if let Some(hit) = compat.iter().find(|c| c.file_path == caller_rel_path) {
            return Some(hit.id.clone());
        }

        let generic = is_generic_call_name(callee_name);

        // Priority 2: explicitly imported file
        let in_imported: Vec<&&SymbolCandidate> = compat
            .iter()
            .filter(|c| imported_files.contains(&c.file_path))
            .collect();
        if in_imported.len() == 1 {
            return Some(in_imported[0].id.clone());
        } else if !generic && in_imported.len() > 1 {
            return Some(in_imported[0].id.clone());
        }

        // Generic names (new, open, parse, render, run...) stop here — never link outside direct file/import!
        if generic {
            return None;
        }

        // Priority 3: file inside an explicitly imported subsystem/crate (handles Rust `pub use` & JS barrels)
        let in_imp_sub: Vec<&&SymbolCandidate> = compat
            .iter()
            .filter(|c| imported_subsystems.contains(&c.subsystem))
            .collect();
        if in_imp_sub.len() == 1 {
            return Some(in_imp_sub[0].id.clone());
        }

        // Priority 4: unambiguous symbol in the same subsystem
        let in_same_sub: Vec<&&SymbolCandidate> = compat
            .iter()
            .filter(|c| c.subsystem == caller_subsystem)
            .collect();
        if in_same_sub.len() == 1 {
            return Some(in_same_sub[0].id.clone());
        }

        // Priority 5: C/C++ global symbol fallback ONLY if globally unique across the entire repo
        if family == "c_cpp" && compat.len() == 1 {
            return Some(compat[0].id.clone());
        }

        None
    }
}

fn pick_best_candidate(
    cands: &[String],
    preferred_sub: &str,
    file_subsystem: &HashMap<String, String>,
) -> Option<String> {
    if cands.is_empty() {
        return None;
    }
    if cands.len() == 1 {
        return Some(cands[0].clone());
    }
    let same_sub: Vec<&String> = cands
        .iter()
        .filter(|p| {
            file_subsystem
                .get(*p)
                .map(|s| s == preferred_sub)
                .unwrap_or(false)
        })
        .collect();
    if same_sub.len() == 1 {
        return Some(same_sub[0].clone());
    }
    None
}

fn strip_rust_vis(s: &str) -> &str {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix("pub") {
        let rest = rest.trim_start();
        if let Some(after_paren) = rest.strip_prefix('(') {
            if let Some(close) = after_paren.find(')') {
                return after_paren[close + 1..].trim_start();
            }
        }
        if rest.starts_with("use ") || rest.starts_with("mod ") {
            return rest;
        }
    }
    s
}

/// Expands nested Rust `use` trees like `foo::{a, b::{C, D}}` into flat path strings.
fn expand_rust_use_tree(expr: &str) -> Vec<String> {
    let cleaned: String = expr
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches(';').trim();
    let mut out = Vec::new();
    expand_rust_use_rec("", trimmed, &mut out);
    out
}

fn expand_rust_use_rec(prefix: &str, expr: &str, out: &mut Vec<String>) {
    let expr = expr.trim();
    if expr.is_empty() {
        return;
    }
    if let Some(open) = expr.find('{') {
        if let Some(close) = expr.rfind('}') {
            let head = expr[..open].trim().trim_end_matches("::").trim();
            let next_prefix = if prefix.is_empty() {
                head.to_string()
            } else if head.is_empty() {
                prefix.to_string()
            } else {
                format!("{prefix}::{head}")
            };
            let inner = &expr[open + 1..close];
            for item in split_top_level_commas(inner) {
                expand_rust_use_rec(&next_prefix, item, out);
            }
            return;
        }
    }
    let full = if prefix.is_empty() {
        expr.to_string()
    } else if expr == "self" {
        prefix.to_string()
    } else {
        format!("{prefix}::{expr}")
    };
    out.push(full);
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(s[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= s.len() {
        let tail = s[start..].trim();
        if !tail.is_empty() {
            out.push(tail);
        }
    }
    out
}

fn extract_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let q = chars[i];
        if q == '"' || q == '\'' {
            let mut buf = String::new();
            i += 1;
            while i < chars.len() && chars[i] != q {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                buf.push(chars[i]);
                i += 1;
            }
            if !buf.is_empty() {
                out.push(buf);
            }
        }
        i += 1;
    }
    out
}

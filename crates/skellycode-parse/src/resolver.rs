use skellycode_core::{
    Confidence, SymbolCandidate, normalize_path_separators, read_to_string_bounded_no_follow,
};
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CargoDepRaw {
    pub dep_name: String,
    pub path: Option<String>,
    pub workspace: bool,
    pub section: String,
}

/// Strictly ASCII-sorted for O(log N) binary_search in hot `resolve_call`.
const GENERIC_CALLS: &[&str] = &[
    "Err",
    "Errorf",
    "Fatalf",
    "None",
    "Ok",
    "Printf",
    "Println",
    "Some",
    "Sprintf",
    "add",
    "all",
    "and_then",
    "any",
    "append",
    "apply",
    "as_deref",
    "as_ref",
    "as_str",
    "assert",
    "assign",
    "back",
    "begin",
    "bind",
    "build",
    "call",
    "calloc",
    "cap",
    "catch",
    "chain",
    "check",
    "clear",
    "clone",
    "cloned",
    "close",
    "cmp",
    "collect",
    "concat",
    "contains",
    "contains_key",
    "copied",
    "copy",
    "count",
    "create",
    "debug",
    "default",
    "delete",
    "deref",
    "drain",
    "drop",
    "emit",
    "emplace_back",
    "empty",
    "end",
    "entries",
    "entry",
    "enumerate",
    "eq",
    "err",
    "error",
    "errorf",
    "every",
    "exec",
    "execute",
    "expect",
    "extend",
    "fatalf",
    "fetch",
    "filter",
    "finally",
    "find",
    "flush",
    "fmt",
    "fold",
    "forEach",
    "format",
    "forward",
    "free",
    "freeze",
    "from",
    "front",
    "get",
    "handle",
    "hasOwnProperty",
    "hash",
    "includes",
    "indexOf",
    "info",
    "init",
    "insert",
    "into",
    "into_iter",
    "is_empty",
    "is_err",
    "is_none",
    "is_ok",
    "is_some",
    "iter",
    "join",
    "keys",
    "len",
    "likely",
    "load",
    "log",
    "main",
    "make",
    "malloc",
    "map",
    "map_err",
    "max",
    "memcmp",
    "memcpy",
    "memmove",
    "memset",
    "min",
    "move",
    "ne",
    "new",
    "next",
    "none",
    "off",
    "ok",
    "ok_or",
    "ok_or_else",
    "on",
    "open",
    "or_default",
    "or_else",
    "or_insert",
    "panic",
    "parse",
    "partial_cmp",
    "pop",
    "print",
    "printf",
    "println",
    "process",
    "push",
    "push_back",
    "read",
    "realloc",
    "recover",
    "recv",
    "reduce",
    "reject",
    "remove",
    "render",
    "replace",
    "reserve",
    "reset",
    "resize",
    "resolve",
    "retain",
    "run",
    "save",
    "send",
    "set",
    "shift",
    "size",
    "sizeof",
    "skip",
    "slice",
    "snprintf",
    "some",
    "sort",
    "splice",
    "split",
    "sprintf",
    "start",
    "status",
    "stop",
    "strcmp",
    "strcpy",
    "strlen",
    "strncmp",
    "strncpy",
    "sum",
    "swap",
    "take",
    "test",
    "then",
    "toString",
    "to_owned",
    "to_string",
    "to_vec",
    "trace",
    "trim",
    "try_from",
    "try_into",
    "unlikely",
    "unshift",
    "unwrap",
    "unwrap_or",
    "unwrap_or_default",
    "unwrap_or_else",
    "update",
    "valueOf",
    "values",
    "warn",
    "with_capacity",
    "write",
    "zip",
];

#[inline]
fn is_generic_call(name: &str) -> bool {
    GENERIC_CALLS.binary_search(&name).is_ok()
}

#[inline]
fn lang_family(lang: &str) -> &str {
    match lang {
        "javascript" | "typescript" | "tsx" => "js",
        "c" | "cpp" => "c_cpp",
        other => other,
    }
}

pub fn normalize_rel_path(path: &str) -> Option<String> {
    if !path.contains("..")
        && !path.starts_with('/')
        && !path.contains("./")
        && !path.contains("//")
        && !path.contains('\\')
    {
        let trimmed = path.trim_start_matches("./");
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    let mut parts = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn join_rel(base: &str, rel: &str) -> Option<String> {
    if base.is_empty() || base == "." {
        normalize_rel_path(rel)
    } else if !rel.contains("..")
        && !rel.starts_with('/')
        && !rel.starts_with("./")
        && !rel.contains('\\')
    {
        Some(format!("{base}/{rel}"))
    } else {
        normalize_rel_path(&format!("{base}/{rel}"))
    }
}

#[inline]
fn parent_dir(p: &str) -> &str {
    p.rfind('/').map(|i| &p[..i]).unwrap_or("")
}

/// O(F) repository-wide workspace, module, and scoped call resolver.
/// Cheaply cloneable handle backed by a process-wide structural cache.
#[derive(Clone)]
pub struct RepoResolutionContext {
    inner: Arc<RepoResolutionContextInner>,
}

impl Deref for RepoResolutionContext {
    type Target = RepoResolutionContextInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl RepoResolutionContext {
    pub fn build(root: &Path, files: &[(String, String, String)], go_mods: &[String]) -> Self {
        Self {
            inner: crate::resolution_cache::get_or_build(root, files, go_mods),
        }
    }
}

pub struct RepoResolutionContextInner {
    pub file_set: HashSet<String>,
    pub file_subsystem: HashMap<String, String>,
    pub file_lang: HashMap<String, String>,
    rust_crates: HashMap<String, String>,
    rust_crate_entries: HashMap<String, String>,
    rust_ws_deps: HashMap<String, String>,
    rust_declared_ext_crates: HashSet<String>,
    js_aliases: Vec<(String, String)>,
    js_packages: HashMap<String, String>,
    js_package_manifests: HashMap<String, String>,
    go_modules: Vec<(String, String)>,
    go_dir_files: HashMap<String, String>,
    suffix_index: HashMap<String, Vec<String>>,
    stem_index: HashMap<String, Vec<String>>,
}

impl RepoResolutionContextInner {
    pub(crate) fn build_uncached(
        root: &Path,
        files: &[(String, String, String)],
        go_mods: &[String],
    ) -> Self {
        let mut file_set = HashSet::with_capacity(files.len());
        let mut file_subsystem = HashMap::with_capacity(files.len());
        let mut file_lang = HashMap::with_capacity(files.len());
        let need_fuzzy = files.iter().any(|(_, l, _)| {
            !matches!(
                l.as_str(),
                "rust"
                    | "javascript"
                    | "typescript"
                    | "tsx"
                    | "python"
                    | "go"
                    | "cargo_toml"
                    | "package_json"
                    | "json"
                    | "yaml"
                    | "toml"
                    | "markdown"
                    | "dockerfile"
            )
        });
        let (mut suffix_index, mut stem_index): (
            HashMap<String, Vec<String>>,
            HashMap<String, Vec<String>>,
        ) = if need_fuzzy {
            (
                HashMap::with_capacity(files.len()),
                HashMap::with_capacity(files.len()),
            )
        } else {
            (HashMap::new(), HashMap::new())
        };
        let mut go_dir_files = HashMap::new();

        for (rel, lang, sub) in files {
            file_set.insert(rel.clone());
            file_subsystem.insert(rel.clone(), sub.clone());
            file_lang.insert(rel.clone(), lang.clone());
            let (parent, fname) = match rel.rfind('/') {
                Some(i) => (&rel[..i], &rel[i + 1..]),
                None => ("", rel.as_str()),
            };
            if need_fuzzy {
                suffix_index
                    .entry(fname.into())
                    .or_default()
                    .push(rel.clone());
                if !parent.is_empty() {
                    let p_last = parent.rsplit('/').next().unwrap_or(parent);
                    suffix_index
                        .entry(format!("{p_last}/{fname}"))
                        .or_default()
                        .push(rel.clone());
                }
                if let Some(stem) = fname
                    .rsplit_once('.')
                    .map(|(s, _)| s)
                    .filter(|s| !s.is_empty())
                {
                    stem_index.entry(stem.into()).or_default().push(rel.clone());
                }
            }
            if lang == "go" && !rel.ends_with("_test.go") {
                go_dir_files
                    .entry(parent.into())
                    .or_insert_with(|| rel.clone());
            }
        }

        let (
            mut rust_crates,
            mut rust_crate_entries,
            mut rust_ws_deps,
            mut rust_declared_ext_crates,
        ) = (
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashSet::new(),
        );
        let (mut js_aliases, mut js_packages, mut js_package_manifests) =
            (Vec::new(), HashMap::new(), HashMap::new());

        for (rel, lang, _) in files {
            // Never open symlink metadata stubs as resolution manifests.
            if lang == "symlink_ref" {
                continue;
            }
            let fname = rel.rsplit('/').next().unwrap_or(rel.as_str());
            let dir = parent_dir(rel);
            match fname {
                "Cargo.toml" => {
                    if let Some(tbl) =
                        read_to_string_bounded_no_follow(&root.join(rel), MAX_MANIFEST_BYTES)
                            .ok()
                            .and_then(|c| toml::from_str::<toml::Table>(&c).ok())
                    {
                        for cand in ["src/lib.rs", "src/main.rs"] {
                            let p = if dir.is_empty() {
                                cand.into()
                            } else {
                                format!("{dir}/{cand}")
                            };
                            if file_set.contains(&p) {
                                rust_crate_entries.insert(dir.into(), p);
                                break;
                            }
                        }
                        for key in ["package", "lib"] {
                            if let Some(name) = tbl
                                .get(key)
                                .and_then(|t| t.get("name"))
                                .and_then(|n| n.as_str())
                            {
                                rust_crates.insert(name.into(), dir.into());
                                rust_crates.insert(name.replace('-', "_"), dir.into());
                            }
                        }
                        let mut collect_ext = |t: &toml::Table| {
                            for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
                                if let Some(deps) = t.get(sec).and_then(|v| v.as_table()) {
                                    for dep in deps.keys() {
                                        rust_declared_ext_crates.insert(dep.clone());
                                        rust_declared_ext_crates.insert(dep.replace('-', "_"));
                                    }
                                }
                            }
                        };
                        collect_ext(&tbl);
                        if let Some(targets) = tbl.get("target").and_then(|v| v.as_table()) {
                            for tv in targets.values() {
                                if let Some(tt) = tv.as_table() {
                                    collect_ext(tt);
                                }
                            }
                        }
                        if let Some(ws) = tbl
                            .get("workspace")
                            .and_then(|w| w.get("dependencies"))
                            .and_then(|d| d.as_table())
                        {
                            for (name, spec) in ws {
                                if let Some(norm) = spec
                                    .get("path")
                                    .and_then(|v| v.as_str())
                                    .and_then(|p| join_rel(dir, p))
                                {
                                    rust_ws_deps.insert(name.clone(), norm.clone());
                                    rust_ws_deps.insert(name.replace('-', "_"), norm);
                                }
                            }
                        }
                    }
                }
                "package.json" => {
                    if let Some(val) =
                        read_to_string_bounded_no_follow(&root.join(rel), MAX_MANIFEST_BYTES)
                            .ok()
                            .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok())
                        && let Some(name) = val.get("name").and_then(|v| v.as_str())
                    {
                        js_package_manifests.insert(name.into(), rel.clone());
                        let main = val.get("main").and_then(|v| v.as_str()).unwrap_or("");
                        for c in [
                            main,
                            "src/index.ts",
                            "src/index.tsx",
                            "src/index.js",
                            "index.ts",
                            "index.js",
                        ] {
                            if !c.is_empty()
                                && let Some(n) = join_rel(dir, c).filter(|n| file_set.contains(n))
                            {
                                js_packages.insert(name.into(), n);
                                break;
                            }
                        }
                    }
                }
                "tsconfig.json" | "jsconfig.json" => {
                    if let Some(val) =
                        read_to_string_bounded_no_follow(&root.join(rel), MAX_MANIFEST_BYTES)
                            .ok()
                            .and_then(|c| {
                                serde_json::from_str::<serde_json::Value>(&strip_jsonc(&c)).ok()
                            })
                    {
                        let base = val
                            .get("compilerOptions")
                            .and_then(|c| c.get("baseUrl"))
                            .and_then(|b| b.as_str())
                            .unwrap_or(".");
                        let jbase = join_rel(dir, base).unwrap_or_default();
                        if let Some(paths) = val
                            .get("compilerOptions")
                            .and_then(|c| c.get("paths"))
                            .and_then(|p| p.as_object())
                        {
                            for (alias, targets) in paths {
                                if let Some(first) = targets
                                    .as_array()
                                    .and_then(|a| a.first())
                                    .and_then(|v| v.as_str())
                                {
                                    let from = alias.trim_end_matches('*').to_string();
                                    let to = join_rel(&jbase, first.trim_end_matches('*'))
                                        .map(|p| format!("{p}/"))
                                        .unwrap_or_default();
                                    if !from.is_empty() {
                                        js_aliases.push((from, to));
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut go_modules: Vec<(String, String)> = Vec::new();
        for rel in go_mods {
            if let Ok(t) = read_to_string_bounded_no_follow(&root.join(rel), MAX_MANIFEST_BYTES)
                && let Some(m) = t.lines().find_map(|l| {
                    l.trim()
                        .strip_prefix("module ")
                        .map(|m| m.trim().trim_matches('"').to_string())
                })
                && !m.is_empty()
            {
                go_modules.push((m, parent_dir(rel).to_string()));
            }
        }
        if go_modules.is_empty()
            && root != Path::new("/")
            && file_lang.get("go.mod").map(String::as_str) != Some("symlink_ref")
            && let Ok(t) =
                read_to_string_bounded_no_follow(&root.join("go.mod"), MAX_MANIFEST_BYTES)
            && let Some(m) = t.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("module ")
                    .map(|m| m.trim().trim_matches('"').to_string())
            })
            && !m.is_empty()
        {
            go_modules.push((m, String::new()));
        }
        go_modules.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

        Self {
            file_set,
            file_subsystem,
            file_lang,
            rust_crates,
            rust_crate_entries,
            rust_ws_deps,
            rust_declared_ext_crates,
            js_aliases,
            js_packages,
            js_package_manifests,
            go_modules,
            go_dir_files,
            suffix_index,
            stem_index,
        }
    }

    pub fn is_internal_rust_crate(&self, name: &str) -> bool {
        self.rust_crates.contains_key(name)
    }

    pub fn resolve_rust_qualified_path(
        &self,
        src: &str,
        path: &str,
    ) -> (Vec<(String, Confidence)>, Option<String>) {
        let res = self.resolve_rust(src, &format!("use {path};"));
        if !res.is_empty() {
            return (res, None);
        }
        let first = path
            .trim()
            .trim_start_matches("::")
            .split("::")
            .next()
            .unwrap_or("");
        if !first.is_empty()
            && !self.rust_crates.contains_key(first)
            && self.rust_declared_ext_crates.contains(first)
        {
            (Vec::new(), Some(first.to_string()))
        } else {
            (Vec::new(), None)
        }
    }

    pub fn resolve_npm_dep(&self, pkg_name: &str) -> Option<&str> {
        self.js_packages
            .get(pkg_name)
            .or_else(|| self.js_package_manifests.get(pkg_name))
            .map(String::as_str)
    }

    pub fn resolve_config_file_ref(&self, config_rel: &str, target_rel: &str) -> Option<String> {
        let norm = join_rel(parent_dir(config_rel), target_rel)?;
        if self.file_set.contains(&norm) {
            return Some(norm);
        }
        self.probe_js(&norm)
    }

    pub fn resolve_cargo_dep(&self, cargo_toml_rel: &str, dep: &CargoDepRaw) -> Option<String> {
        if let Some(entry) = dep
            .path
            .as_deref()
            .and_then(|p| join_rel(parent_dir(cargo_toml_rel), p))
            .and_then(|d| self.rust_crate_entries.get(&d))
        {
            return Some(entry.clone());
        }
        dep.workspace
            .then(|| {
                self.rust_ws_deps
                    .get(&dep.dep_name)
                    .or_else(|| self.rust_crates.get(&dep.dep_name))
                    .and_then(|d| self.rust_crate_entries.get(d))
                    .cloned()
            })
            .flatten()
    }

    pub fn resolve_import(&self, src: &str, lang: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut found = match lang {
            "rust" => self.resolve_rust(src, raw),
            "javascript" | "typescript" | "tsx" => self.resolve_js(src, raw),
            "python" => self.resolve_python(src, raw),
            "go" => self.resolve_go(raw),
            "c" | "cpp" => self.resolve_c(src, raw),
            _ => self.resolve_generic(src, lang, raw),
        };
        if found.len() <= 1 {
            found.retain(|(t, _)| t != src);
            return found;
        }
        let mut seen = HashSet::with_capacity(found.len());
        found
            .into_iter()
            .filter(|(t, _)| t != src && seen.insert(t.clone()))
            .collect()
    }

    fn probe_mod(&self, base: &str, segs: &[&str], exts: &[&str]) -> Option<String> {
        if segs.is_empty() {
            return None;
        }
        let joined = segs.join("/");
        exts.iter().find_map(|e| {
            join_rel(base, &format!("{joined}{e}")).filter(|p| self.file_set.contains(p))
        })
    }

    fn enclosing_rust_crate<'a>(&self, rel: &'a str) -> &'a str {
        let mut cur = parent_dir(rel);
        loop {
            if self.rust_crate_entries.contains_key(cur) {
                return cur;
            }
            if cur.is_empty() {
                return "";
            }
            cur = parent_dir(cur);
        }
    }

    fn resolve_rust(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let body = strip_rust_vis(raw.trim().trim_end_matches(';').trim());
        let (dir, stem) = (
            parent_dir(src),
            Path::new(src)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(""),
        );
        if let Some(rest) = body.strip_prefix("mod ") {
            if rest.contains('{') {
                return out;
            }
            let name = rest.trim().trim_end_matches(';').trim();
            let hit = if matches!(stem, "lib" | "main" | "mod") {
                self.probe_mod(dir, &[name], &[".rs", "/mod.rs"])
            } else {
                join_rel(dir, stem)
                    .and_then(|n| self.probe_mod(&n, &[name], &[".rs", "/mod.rs"]))
                    .or_else(|| self.probe_mod(dir, &[name], &[".rs", "/mod.rs"]))
            };
            if let Some(h) = hit {
                out.push((h, Confidence::ResolvedAst));
            }
            return out;
        }
        let Some(use_expr) = body.strip_prefix("use ") else {
            return out;
        };
        let cdir = self.enclosing_rust_crate(src);
        let csrc = if cdir.is_empty() {
            "src".into()
        } else {
            format!("{cdir}/src")
        };

        for path_str in expand_rust_use_tree(use_expr) {
            let clean = path_str
                .split(" as ")
                .next()
                .unwrap_or(&path_str)
                .trim()
                .trim_start_matches("::");
            let raw_segs: Vec<&str> = clean
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let starts_self = raw_segs.first().copied() == Some("self");
            let segs: Vec<&str> = raw_segs
                .into_iter()
                .filter(|s| !matches!(*s, "*" | "self"))
                .collect();
            if segs.is_empty() {
                continue;
            }
            let match_longest = |base: &str, rest: &[&str]| {
                (1..=rest.len())
                    .rev()
                    .find_map(|l| self.probe_mod(base, &rest[..l], &[".rs", "/mod.rs"]))
            };
            let probe_local = |rest: &[&str]| {
                if matches!(stem, "lib" | "main" | "mod") {
                    match_longest(dir, rest)
                } else {
                    join_rel(dir, stem)
                        .and_then(|n| match_longest(&n, rest))
                        .or_else(|| match_longest(dir, rest))
                }
            };
            if starts_self {
                if let Some(h) = probe_local(&segs) {
                    out.push((h, Confidence::ResolvedAst));
                }
                continue;
            }
            match segs[0] {
                "crate" => {
                    let hit = match_longest(&csrc, &segs[1..])
                        .or_else(|| self.rust_crate_entries.get(cdir).cloned());
                    if let Some(h) = hit {
                        out.push((h, Confidence::ResolvedAst));
                    }
                }
                "super" => {
                    let ups = segs.iter().take_while(|&&s| s == "super").count();
                    let pops = if stem == "mod" {
                        ups
                    } else {
                        ups.saturating_sub(1)
                    };
                    let mut base = PathBuf::from(dir);
                    for _ in 0..pops {
                        base.pop();
                    }
                    let base_s = base.to_string_lossy().replace('\\', "/");
                    let rest = &segs[ups..];
                    let hit = if !rest.is_empty() {
                        match_longest(&base_s, rest)
                    } else if stem == "mod" {
                        ["mod.rs", "lib.rs", "main.rs"].iter().find_map(|f| {
                            join_rel(&base_s, f).filter(|p| self.file_set.contains(p))
                        })
                    } else {
                        None
                    };
                    if let Some(h) = hit {
                        out.push((h, Confidence::ResolvedAst));
                    }
                }
                first => {
                    if let Some(tdir) = self.rust_crates.get(first) {
                        let tsrc = if tdir.is_empty() {
                            "src".into()
                        } else {
                            format!("{tdir}/src")
                        };
                        let hit = match_longest(&tsrc, &segs[1..])
                            .or_else(|| self.rust_crate_entries.get(tdir).cloned());
                        if let Some(h) = hit {
                            out.push((h, Confidence::ResolvedAst));
                        }
                    } else if let Some(h) = probe_local(&segs) {
                        out.push((h, Confidence::ResolvedAst));
                    }
                }
            }
        }
        out
    }

    /// Normalizes unresolved imports into clean external target names, skipping crate-internal/relative paths.
    pub fn external_import_targets(&self, lang: &str, raw: &str) -> Vec<String> {
        match lang {
            "rust" => {
                let body = strip_rust_vis(raw.trim().trim_end_matches(';').trim());
                if body.starts_with("mod ") {
                    return Vec::new();
                }
                let Some(use_expr) = body.strip_prefix("use ") else {
                    return Vec::new();
                };
                let mut out = Vec::new();
                for path_str in expand_rust_use_tree(use_expr) {
                    let clean = path_str
                        .split(" as ")
                        .next()
                        .unwrap_or(&path_str)
                        .trim()
                        .trim_start_matches("::");
                    let first = clean.split("::").next().unwrap_or("").trim();
                    if first.is_empty()
                        || matches!(first, "crate" | "super" | "self" | "*")
                        || self.rust_crates.contains_key(first)
                    {
                        continue;
                    }
                    if !out.iter().any(|s| s == first) {
                        out.push(first.to_string());
                    }
                }
                out
            }
            "javascript" | "typescript" | "tsx" => {
                let mut out = Vec::new();
                for spec in extract_quoted(raw) {
                    if spec.starts_with('.') || spec.starts_with('/') {
                        continue;
                    }
                    let pkg = if spec.starts_with('@') {
                        let mut parts = spec.splitn(3, '/');
                        match (parts.next(), parts.next()) {
                            (Some(a), Some(b)) => format!("{a}/{b}"),
                            _ => spec.clone(),
                        }
                    } else {
                        spec.split('/').next().unwrap_or(&spec).to_string()
                    };
                    if !pkg.is_empty() && !out.contains(&pkg) {
                        out.push(pkg);
                    }
                }
                out
            }
            "go" => extract_quoted(raw)
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect(),
            "c" | "cpp" => {
                if let Some(q) = extract_quoted(raw).into_iter().next() {
                    return vec![q];
                }
                if let Some(s) = raw.find('<')
                    && let Some(e) = raw[s + 1..].find('>')
                {
                    let h = raw[s + 1..s + 1 + e].trim();
                    if !h.is_empty() {
                        return vec![h.to_string()];
                    }
                }
                Vec::new()
            }
            "python" => {
                let norm = raw.replace(['\n', '\r', '(', ')'], " ");
                let t = norm.trim();
                let mut out = Vec::new();
                if let Some(rest) = t.strip_prefix("from ") {
                    let mod_p = rest.split_once(" import ").map_or(rest, |(m, _)| m).trim();
                    if !mod_p.starts_with('.') && mod_p != "__future__" {
                        let top = mod_p.split('.').next().unwrap_or("").trim();
                        if !top.is_empty() {
                            out.push(top.to_string());
                        }
                    }
                } else if let Some(rest) = t.strip_prefix("import ") {
                    for target in rest
                        .split(',')
                        .filter_map(|i| i.split(" as ").next())
                        .map(str::trim)
                    {
                        let top = target.split('.').next().unwrap_or("").trim();
                        if !top.is_empty() && !out.iter().any(|s| s == top) {
                            out.push(top.to_string());
                        }
                    }
                }
                out
            }
            _ => {
                let t: String = raw.chars().take(60).collect();
                if t.is_empty() { Vec::new() } else { vec![t] }
            }
        }
    }

    fn probe_js(&self, base: &str) -> Option<String> {
        if let Some(hit) = [
            "",
            ".ts",
            ".tsx",
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            "/index.ts",
            "/index.tsx",
            "/index.js",
            "/index.jsx",
            "/index.mjs",
        ]
        .iter()
        .map(|e| format!("{base}{e}"))
        .find(|p| self.file_set.contains(p))
        {
            return Some(hit);
        }
        // TypeScript NodeNext/ESM writes `.js`/`.mjs`/`.cjs`/`.jsx` extensions pointing to `.ts`/`.tsx` sources.
        for js_ext in [".js", ".mjs", ".cjs", ".jsx"] {
            if let Some(stem) = base.strip_suffix(js_ext)
                && let Some(hit) = [".ts", ".tsx", ".mts", ".cts", ".d.ts"]
                    .iter()
                    .map(|e| format!("{stem}{e}"))
                    .find(|p| self.file_set.contains(p))
            {
                return Some(hit);
            }
        }
        None
    }

    fn resolve_js(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        for spec in extract_quoted(raw) {
            let hit = if spec.starts_with("./") || spec.starts_with("../") {
                join_rel(parent_dir(src), &spec).and_then(|n| self.probe_js(&n))
            } else {
                self.js_aliases
                    .iter()
                    .find_map(|(f, t)| {
                        spec.strip_prefix(f.as_str())
                            .and_then(|r| normalize_rel_path(&format!("{t}{r}")))
                            .and_then(|n| self.probe_js(&n))
                    })
                    .or_else(|| self.js_packages.get(&spec).cloned())
            };
            if let Some(h) = hit {
                out.push((h, Confidence::ResolvedAst));
            }
        }
        out
    }

    fn resolve_python(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let norm = raw.replace(['\n', '\r', '(', ')'], " ");
        let t = norm.trim();
        let probe_py = |base: &str, segs: &[&str]| {
            self.probe_mod(base, segs, &[".py", "/__init__.py"])
                .or_else(|| self.probe_mod("src", segs, &[".py", "/__init__.py"]))
        };
        let probe_py_ancestors = |segs: &[&str]| -> Option<String> {
            if let Some(h) = probe_py("", segs) {
                return Some(h);
            }
            let mut dir = parent_dir(src);
            while !dir.is_empty() {
                if let Some(h) = self.probe_mod(dir, segs, &[".py", "/__init__.py"]) {
                    return Some(h);
                }
                dir = parent_dir(dir);
            }
            None
        };
        if let Some(rest) = t.strip_prefix("from ") {
            let (mod_p, items_p) = rest.split_once(" import ").unwrap_or((rest, ""));
            if mod_p.trim() == "__future__" {
                return out;
            }
            let dots = mod_p.trim().chars().take_while(|&c| c == '.').count();
            let segs: Vec<&str> = mod_p.trim()[dots..]
                .split('.')
                .filter(|s| !s.is_empty())
                .collect();
            let base = if dots > 0 {
                let mut p = PathBuf::from(parent_dir(src));
                for _ in 1..dots {
                    p.pop();
                }
                p.to_string_lossy().replace('\\', "/")
            } else {
                String::new()
            };
            let mut matched = false;
            let hit = if dots > 0 {
                probe_py(&base, &segs)
            } else {
                probe_py_ancestors(&segs)
            };
            if let Some(h) = hit {
                out.push((h, Confidence::ResolvedAst));
                matched = true;
            }
            if !matched || segs.is_empty() {
                for item in items_p
                    .split(',')
                    .filter_map(|i| i.split(" as ").next())
                    .map(str::trim)
                    .filter(|n| !n.is_empty() && *n != "*")
                {
                    let mut full = segs.clone();
                    full.push(item);
                    let item_hit = if dots > 0 {
                        probe_py(&base, &full)
                    } else {
                        probe_py_ancestors(&full)
                    };
                    if let Some(h) = item_hit {
                        out.push((h, Confidence::ResolvedAst));
                    }
                }
            }
        } else if let Some(rest) = t.strip_prefix("import ") {
            for target in rest
                .split(',')
                .filter_map(|i| i.split(" as ").next())
                .map(str::trim)
            {
                let segs: Vec<&str> = target.split('.').filter(|s| !s.is_empty()).collect();
                if let Some(h) = (1..=segs.len())
                    .rev()
                    .find_map(|l| probe_py_ancestors(&segs[..l]))
                {
                    out.push((h, Confidence::ResolvedAst));
                }
            }
        }
        out
    }

    fn resolve_go(&self, raw: &str) -> Vec<(String, Confidence)> {
        if self.go_modules.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for spec in extract_quoted(raw) {
            for (mod_path, mod_dir) in &self.go_modules {
                let target_dir = if spec == *mod_path {
                    Some(mod_dir.clone())
                } else {
                    spec.strip_prefix(mod_path.as_str())
                        .and_then(|r| r.strip_prefix('/'))
                        .map(|rest| {
                            if mod_dir.is_empty() {
                                rest.to_string()
                            } else {
                                format!("{mod_dir}/{rest}")
                            }
                        })
                };
                if let Some(dir) = target_dir
                    && let Some(f) = self.go_dir_files.get(&dir)
                {
                    out.push((f.clone(), Confidence::ResolvedAst));
                    break;
                }
            }
        }
        out
    }

    fn pick_best(&self, cands: &[String], pref_sub: &str, family: Option<&str>) -> Option<String> {
        let (mut first_match, mut match_cnt) = (None, 0usize);
        let (mut first_same, mut same_cnt) = (None, 0usize);
        for p in cands {
            if family.is_some_and(|f| self.file_lang.get(p).is_none_or(|l| lang_family(l) != f)) {
                continue;
            }
            if match_cnt == 0 {
                first_match = Some(p);
            }
            match_cnt += 1;
            if self.file_subsystem.get(p).map(String::as_str) == Some(pref_sub) {
                if same_cnt == 0 {
                    first_same = Some(p);
                }
                same_cnt += 1;
            }
        }
        if match_cnt == 1 {
            return first_match.cloned();
        }
        (same_cnt == 1).then(|| first_same.unwrap().clone())
    }

    fn resolve_c(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let inc = extract_quoted(raw).into_iter().next().or_else(|| {
            let s = raw.find('<')?;
            Some(raw[s + 1..s + 1 + raw[s + 1..].find('>')?].to_string())
        });
        let Some(inc) = inc else {
            return Vec::new();
        };
        let sub = self
            .file_subsystem
            .get(src)
            .map(String::as_str)
            .unwrap_or("");
        if let Some(h) = join_rel(parent_dir(src), &inc).filter(|p| self.file_set.contains(p)) {
            return vec![(h, Confidence::ResolvedAst)];
        }
        let key = match inc.rfind('/') {
            Some(i) => {
                let before = &inc[..i];
                let p_last = before.rsplit('/').next().unwrap_or(before);
                format!("{p_last}/{}", &inc[i + 1..])
            }
            None => inc.clone(),
        };
        if let Some(h) = self
            .suffix_index
            .get(&key)
            .and_then(|c| self.pick_best(c, sub, None))
        {
            return vec![(h, Confidence::ResolvedAst)];
        }
        if let Some(h) = Path::new(&inc)
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|st| self.stem_index.get(st))
            .and_then(|c| self.pick_best(c, sub, Some("c_cpp")))
        {
            return vec![(h, Confidence::HeuristicName)];
        }
        Vec::new()
    }

    fn resolve_generic(&self, src: &str, lang: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let (sub, fam) = (
            self.file_subsystem
                .get(src)
                .map(String::as_str)
                .unwrap_or(""),
            lang_family(lang),
        );
        for q in extract_quoted(raw) {
            if let Some(h) = join_rel(parent_dir(src), &q).filter(|p| self.file_set.contains(p)) {
                out.push((h, Confidence::ResolvedAst));
            } else if let Some(h) = Path::new(&q)
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|st| self.stem_index.get(st))
                .and_then(|c| self.pick_best(c, sub, Some(fam)))
            {
                out.push((h, Confidence::HeuristicName));
            }
        }
        if out.is_empty() && matches!(lang, "java" | "csharp" | "php") {
            let cleaned = raw.trim().trim_end_matches(';').replace(['\\', '/'], ".");
            let parts: Vec<&str> = cleaned
                .split_whitespace()
                .last()
                .unwrap_or("")
                .split('.')
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(cands) = parts.last().and_then(|cls| self.stem_index.get(*cls)) {
                let narrowed: Vec<String> = if parts.len() >= 2 {
                    let hint = format!("/{}/", parts[parts.len() - 2]);
                    let m: Vec<String> = cands
                        .iter()
                        .filter(|p| p.contains(&hint))
                        .cloned()
                        .collect();
                    if m.is_empty() { cands.clone() } else { m }
                } else {
                    cands.clone()
                };
                if let Some(h) = self.pick_best(&narrowed, sub, Some(fam)) {
                    out.push((h, Confidence::HeuristicName));
                }
            }
        }
        out
    }

    /// Zero-allocation single-pass import-scoped call resolver.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_call<'a>(
        &self,
        caller_id: &str,
        caller_rel: &str,
        caller_lang: &str,
        caller_sub: &str,
        caller_is_test: bool,
        imported_files: &HashSet<&str>,
        imported_subs: &HashSet<&str>,
        callee: &str,
        candidates: &'a [SymbolCandidate],
    ) -> Option<&'a str> {
        let fam = lang_family(caller_lang);
        let generic = is_generic_call(callee);

        let (mut compat_cnt, mut first_compat) = (0usize, None);
        let (mut imp_cnt, mut first_imp) = (0usize, None);
        let (mut imp_sub_cnt, mut first_imp_sub) = (0usize, None);
        let (mut same_sub_cnt, mut first_same_sub) = (0usize, None);

        for c in candidates {
            if c.id == caller_id || lang_family(&c.language) != fam {
                continue;
            }
            if !caller_is_test && c.is_test {
                continue;
            }
            if c.file_path == caller_rel {
                return Some(c.id.as_str());
            }
            if compat_cnt == 0 {
                first_compat = Some(c.id.as_str());
            }
            compat_cnt += 1;
            if imported_files.contains(c.file_path.as_str()) {
                if imp_cnt == 0 {
                    first_imp = Some(c.id.as_str());
                }
                imp_cnt += 1;
            }
            if !generic {
                if imported_subs.contains(c.subsystem.as_str()) {
                    if imp_sub_cnt == 0 {
                        first_imp_sub = Some(c.id.as_str());
                    }
                    imp_sub_cnt += 1;
                }
                if c.subsystem == caller_sub {
                    if same_sub_cnt == 0 {
                        first_same_sub = Some(c.id.as_str());
                    }
                    same_sub_cnt += 1;
                }
            }
        }
        if compat_cnt == 0 {
            return None;
        }
        if imp_cnt == 1 || (!generic && imp_cnt > 0) {
            return first_imp;
        }
        if generic {
            return None;
        }
        if imp_sub_cnt == 1 {
            return first_imp_sub;
        }
        if same_sub_cnt == 1 {
            return first_same_sub;
        }
        (fam == "c_cpp" && compat_cnt == 1).then(|| first_compat.unwrap())
    }

    /// Zero-allocation interned call resolver for streaming cold bulk loads (avoids cloning path/lang/subsystem per symbol).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_call_compact<'a>(
        &self,
        caller_id: &str,
        caller_file_idx: u32,
        caller_lang: &str,
        caller_sub: &str,
        caller_is_test: bool,
        imported_files: &HashSet<&str>,
        imported_subs: &HashSet<&str>,
        callee: &str,
        candidates: &'a [(String, u32, bool)],
        meta: &[(String, String, String)],
    ) -> Option<&'a str> {
        let fam = lang_family(caller_lang);
        let generic = is_generic_call(callee);

        let (mut compat_cnt, mut first_compat) = (0usize, None);
        let (mut imp_cnt, mut first_imp) = (0usize, None);
        let (mut imp_sub_cnt, mut first_imp_sub) = (0usize, None);
        let (mut same_sub_cnt, mut first_same_sub) = (0usize, None);

        for (cid, fidx, c_is_test) in candidates {
            let (c_path, c_lang, c_sub) = &meta[*fidx as usize];
            if cid == caller_id || lang_family(c_lang) != fam {
                continue;
            }
            if !caller_is_test && *c_is_test {
                continue;
            }
            if *fidx == caller_file_idx {
                return Some(cid.as_str());
            }
            if compat_cnt == 0 {
                first_compat = Some(cid.as_str());
            }
            compat_cnt += 1;
            if imported_files.contains(c_path.as_str()) {
                if imp_cnt == 0 {
                    first_imp = Some(cid.as_str());
                }
                imp_cnt += 1;
            }
            if !generic {
                if imported_subs.contains(c_sub.as_str()) {
                    if imp_sub_cnt == 0 {
                        first_imp_sub = Some(cid.as_str());
                    }
                    imp_sub_cnt += 1;
                }
                if c_sub == caller_sub {
                    if same_sub_cnt == 0 {
                        first_same_sub = Some(cid.as_str());
                    }
                    same_sub_cnt += 1;
                }
            }
        }
        if compat_cnt == 0 {
            return None;
        }
        if imp_cnt == 1 || (!generic && imp_cnt > 0) {
            return first_imp;
        }
        if generic {
            return None;
        }
        if imp_sub_cnt == 1 {
            return first_imp_sub;
        }
        if same_sub_cnt == 1 {
            return first_same_sub;
        }
        (fam == "c_cpp" && compat_cnt == 1).then(|| first_compat.unwrap())
    }

    /// Normalizes an absolute POSIX path (`abs`) by stripping leading `/`, collapsing `//` and `/./`,
    /// rejecting `..` traversal above root, and checking membership in `self.file_set`.
    pub fn resolve_abs_ref(&self, abs: &str) -> Option<String> {
        let replaced = normalize_path_separators(abs);
        if !replaced.starts_with('/') {
            return None;
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in replaced.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                s => parts.push(s),
            }
        }
        if parts.is_empty() {
            return None;
        }
        let norm = parts.join("/");
        self.file_set.contains(&norm).then_some(norm)
    }
}

fn strip_rust_vis(s: &str) -> &str {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix("pub").map(str::trim_start) {
        if let Some(after) = rest
            .strip_prefix('(')
            .and_then(|r| r.find(')').map(|i| r[i + 1..].trim_start()))
        {
            return after;
        }
        if rest.starts_with("use ") || rest.starts_with("mod ") {
            return rest;
        }
    }
    s
}

pub fn collect_rust_use_aliases(raw_imports: &[String]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    for raw in raw_imports {
        let body = strip_rust_vis(raw.trim().trim_end_matches(';').trim());
        let Some(use_expr) = body.strip_prefix("use ") else {
            continue;
        };
        for path_str in expand_rust_use_tree(use_expr) {
            if let Some((orig, alias)) = path_str.split_once(" as ") {
                let alias = alias.trim();
                let first = orig
                    .trim()
                    .trim_start_matches("::")
                    .split("::")
                    .next()
                    .unwrap_or("")
                    .trim();
                if !alias.is_empty() && alias != "_" && !first.is_empty() {
                    aliases.insert(alias.to_string(), first.to_string());
                }
            }
        }
    }
    aliases
}

fn expand_rust_use_tree(expr: &str) -> Vec<String> {
    let clean: String = expr
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut out = Vec::new();
    fn rec(pfx: &str, e: &str, out: &mut Vec<String>) {
        let e = e.trim();
        if e.is_empty() {
            return;
        }
        if let (Some(o), Some(c)) = (e.find('{'), e.rfind('}')) {
            let head = e[..o].trim().trim_end_matches("::").trim();
            let next = match (pfx.is_empty(), head.is_empty()) {
                (true, _) => head.into(),
                (_, true) => pfx.into(),
                _ => format!("{pfx}::{head}"),
            };
            let (mut depth, mut start) = (0usize, 0);
            let inner = &e[o + 1..c];
            for (i, ch) in inner.char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        rec(&next, &inner[start..i], out);
                        start = i + 1;
                    }
                    _ => {}
                }
            }
            rec(&next, &inner[start..], out);
            return;
        }
        out.push(if pfx.is_empty() {
            e.into()
        } else if e == "self" {
            pfx.into()
        } else {
            format!("{pfx}::{e}")
        });
    }
    rec("", clean.trim().trim_end_matches(';'), &mut out);
    out
}

fn extract_quoted(s: &str) -> Vec<String> {
    let (mut out, b, mut i) = (Vec::new(), s.as_bytes(), 0);
    while i < b.len() {
        let q = b[i];
        if q == b'"' || q == b'\'' {
            i += 1;
            let start = i;
            let mut has_escape = false;
            while i < b.len() && b[i] != q {
                if b[i] == b'\\' && i + 1 < b.len() {
                    has_escape = true;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if !has_escape {
                if i > start {
                    out.push(s[start..i].to_string());
                }
            } else {
                let mut raw_bytes = Vec::with_capacity(i - start);
                let mut j = start;
                while j < i {
                    if b[j] == b'\\' && j + 1 < i {
                        j += 1;
                    }
                    raw_bytes.push(b[j]);
                    j += 1;
                }
                if !raw_bytes.is_empty() {
                    out.push(String::from_utf8_lossy(&raw_bytes).into_owned());
                }
            }
        }
        i += 1;
    }
    out
}

/// Strips JSONC `//` and `/* */` comments and trailing commas before `}` or `]`, preserving UTF-8 string literals.
fn strip_jsonc(input: &str) -> String {
    skellycode_core::strip_jsonc(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_calls_table_is_strictly_sorted_for_binary_search() {
        for w in GENERIC_CALLS.windows(2) {
            assert!(
                w[0] < w[1],
                "GENERIC_CALLS out of order: {:?} >= {:?}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn resolve_abs_ref_normalizes_and_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let files = vec![
            (
                "etc/systemd/system/app.service".to_string(),
                "systemd_unit".to_string(),
                "etc".to_string(),
            ),
            (
                "usr/bin/mytool".to_string(),
                "bash".to_string(),
                "usr".to_string(),
            ),
        ];
        let ctx = RepoResolutionContext::build(tmp.path(), &files, &[]);
        assert_eq!(
            ctx.resolve_abs_ref("/etc/systemd/system/app.service")
                .as_deref(),
            Some("etc/systemd/system/app.service")
        );
        assert_eq!(
            ctx.resolve_abs_ref("//etc/./systemd//system/app.service")
                .as_deref(),
            Some("etc/systemd/system/app.service")
        );
        assert_eq!(
            ctx.resolve_abs_ref("/etc/../usr/bin/mytool").as_deref(),
            Some("usr/bin/mytool")
        );
        assert_eq!(
            ctx.resolve_abs_ref("/../etc/systemd/system/app.service"),
            None
        );
        assert_eq!(ctx.resolve_abs_ref("/etc/../../usr/bin/mytool"), None);
        assert_eq!(ctx.resolve_abs_ref("/usr/bin/missing"), None);
        assert_eq!(ctx.resolve_abs_ref("/"), None);
    }

    #[cfg(unix)]
    #[test]
    fn build_skips_symlink_ref_manifests_and_missing_root_go_mod() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside_pkg.json");
        std::fs::write(&outside, r#"{"name":"leaked_pkg","main":"index.js"}"#).unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("package.json")).unwrap();
        let files = vec![(
            "package.json".to_string(),
            "symlink_ref".to_string(),
            "root".to_string(),
        )];
        let ctx = RepoResolutionContext::build(&root, &files, &[]);
        assert!(ctx.resolve_npm_dep("leaked_pkg").is_none());
    }
}

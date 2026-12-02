use codeatlas_core::{Confidence, SymbolCandidate};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CargoDepRaw { pub dep_name: String, pub path: Option<String>, pub workspace: bool, pub section: String }

const GENERIC_CALLS: &[&str] = &[
    "new", "default", "from", "into", "try_from", "try_into", "clone", "fmt", "eq", "ne", "cmp",
    "partial_cmp", "hash", "drop", "deref", "open", "close", "read", "write", "flush", "run",
    "exec", "execute", "init", "start", "stop", "parse", "render", "build", "create", "update",
    "delete", "remove", "get", "set", "push", "pop", "len", "is_empty", "iter", "into_iter",
    "next", "map", "filter", "collect", "find", "sort", "clear", "reset", "load", "save", "check",
    "test", "main", "log", "info", "warn", "error", "debug", "trace", "ok", "err", "unwrap",
    "expect", "to_string", "as_str", "as_ref", "on", "off", "emit", "add", "contains", "insert",
    "keys", "values", "entries", "split", "join", "trim", "replace", "format", "print", "println",
    "status", "apply", "handle", "process", "fetch", "send", "recv", "call", "bind",
];

fn lang_family(lang: &str) -> &str {
    match lang { "javascript" | "typescript" | "tsx" => "js", "c" | "cpp" => "c_cpp", other => other }
}

pub fn normalize_rel_path(path: &str) -> Option<String> {
    let mut parts = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => { parts.pop()?; }
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn join_rel(base: &str, rel: &str) -> Option<String> {
    normalize_rel_path(&if base.is_empty() || base == "." { rel.into() } else { format!("{base}/{rel}") })
}

fn parent_dir(p: &str) -> &str { p.rfind('/').map(|i| &p[..i]).unwrap_or("") }

/// O(F) repository-wide workspace, module, and scoped call resolver.
pub struct RepoResolutionContext {
    pub file_set: HashSet<String>,
    pub file_subsystem: HashMap<String, String>,
    pub file_lang: HashMap<String, String>,
    rust_crates: HashMap<String, String>,
    rust_crate_entries: HashMap<String, String>,
    rust_ws_deps: HashMap<String, String>,
    js_aliases: Vec<(String, String)>,
    js_packages: HashMap<String, String>,
    go_module: Option<String>,
    go_dir_files: HashMap<String, String>,
    suffix_index: HashMap<String, Vec<String>>,
    stem_index: HashMap<String, Vec<String>>,
}

impl RepoResolutionContext {
    pub fn build(root: &Path, files: &[(String, String, String)]) -> Self {
        let mut file_set = HashSet::with_capacity(files.len());
        let mut file_subsystem = HashMap::with_capacity(files.len());
        let mut file_lang = HashMap::with_capacity(files.len());
        let (mut suffix_index, mut stem_index): (HashMap<String, Vec<String>>, HashMap<String, Vec<String>>) = (HashMap::new(), HashMap::new());
        let mut go_dir_files = HashMap::new();

        for (rel, lang, sub) in files {
            file_set.insert(rel.clone());
            file_subsystem.insert(rel.clone(), sub.clone());
            file_lang.insert(rel.clone(), lang.clone());
            let segs: Vec<&str> = rel.split('/').collect();
            if let Some(&last) = segs.last() {
                suffix_index.entry(last.into()).or_default().push(rel.clone());
                if segs.len() >= 2 { suffix_index.entry(format!("{}/{}", segs[segs.len() - 2], last)).or_default().push(rel.clone()); }
            }
            if let Some(stem) = Path::new(rel).file_stem().and_then(|s| s.to_str()) {
                stem_index.entry(stem.into()).or_default().push(rel.clone());
            }
            if lang == "go" && !rel.ends_with("_test.go") { go_dir_files.entry(parent_dir(rel).into()).or_insert_with(|| rel.clone()); }
        }

        let (mut rust_crates, mut rust_crate_entries, mut rust_ws_deps) = (HashMap::new(), HashMap::new(), HashMap::new());
        let (mut js_aliases, mut js_packages) = (Vec::new(), HashMap::new());

        for (rel, _, _) in files {
            let fname = Path::new(rel).file_name().and_then(|n| n.to_str()).unwrap_or("");
            let dir = parent_dir(rel);
            match fname {
                "Cargo.toml" => if let Some(tbl) = fs::read_to_string(root.join(rel)).ok().and_then(|c| toml::from_str::<toml::Table>(&c).ok()) {
                    for cand in ["src/lib.rs", "src/main.rs"] {
                        let p = if dir.is_empty() { cand.into() } else { format!("{dir}/{cand}") };
                        if file_set.contains(&p) { rust_crate_entries.insert(dir.into(), p); break; }
                    }
                    for key in ["package", "lib"] {
                        if let Some(name) = tbl.get(key).and_then(|t| t.get("name")).and_then(|n| n.as_str()) {
                            rust_crates.insert(name.into(), dir.into());
                            rust_crates.insert(name.replace('-', "_"), dir.into());
                        }
                    }
                    if let Some(ws) = tbl.get("workspace").and_then(|w| w.get("dependencies")).and_then(|d| d.as_table()) {
                        for (name, spec) in ws {
                            if let Some(norm) = spec.get("path").and_then(|v| v.as_str()).and_then(|p| join_rel(dir, p)) {
                                rust_ws_deps.insert(name.clone(), norm.clone());
                                rust_ws_deps.insert(name.replace('-', "_"), norm);
                            }
                        }
                    }
                },
                "package.json" => if let Some(val) = fs::read_to_string(root.join(rel)).ok().and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()) {
                    if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                        let main = val.get("main").and_then(|v| v.as_str()).unwrap_or("");
                        for c in [main, "src/index.ts", "src/index.tsx", "src/index.js", "index.ts", "index.js"] {
                            if !c.is_empty() {
                                if let Some(n) = join_rel(dir, c).filter(|n| file_set.contains(n)) {
                                    js_packages.insert(name.into(), n); break;
                                }
                            }
                        }
                    }
                },
                "tsconfig.json" | "jsconfig.json" => if let Some(val) = fs::read_to_string(root.join(rel)).ok().and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()) {
                    let base = val.get("compilerOptions").and_then(|c| c.get("baseUrl")).and_then(|b| b.as_str()).unwrap_or(".");
                    let jbase = join_rel(dir, base).unwrap_or_default();
                    if let Some(paths) = val.get("compilerOptions").and_then(|c| c.get("paths")).and_then(|p| p.as_object()) {
                        for (alias, targets) in paths {
                            if let Some(first) = targets.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()) {
                                let from = alias.trim_end_matches('*').to_string();
                                let to = join_rel(&jbase, first.trim_end_matches('*')).map(|p| format!("{p}/")).unwrap_or_default();
                                if !from.is_empty() { js_aliases.push((from, to)); }
                            }
                        }
                    }
                },
                _ => {}
            }
        }
        let go_module = fs::read_to_string(root.join("go.mod")).ok()
            .and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("module ").map(|m| m.trim().to_string())));

        Self { file_set, file_subsystem, file_lang, rust_crates, rust_crate_entries, rust_ws_deps, js_aliases, js_packages, go_module, go_dir_files, suffix_index, stem_index }
    }

    pub fn resolve_cargo_dep(&self, cargo_toml_rel: &str, dep: &CargoDepRaw) -> Option<String> {
        if let Some(entry) = dep.path.as_deref().and_then(|p| join_rel(parent_dir(cargo_toml_rel), p)).and_then(|d| self.rust_crate_entries.get(&d)) {
            return Some(entry.clone());
        }
        dep.workspace.then(|| self.rust_ws_deps.get(&dep.dep_name).or_else(|| self.rust_crates.get(&dep.dep_name)).and_then(|d| self.rust_crate_entries.get(d)).cloned()).flatten()
    }

    pub fn resolve_import(&self, src: &str, lang: &str, raw: &str) -> Vec<(String, Confidence)> {
        let found = match lang {
            "rust" => self.resolve_rust(src, raw),
            "javascript" | "typescript" | "tsx" => self.resolve_js(src, raw),
            "python" => self.resolve_python(src, raw),
            "go" => self.resolve_go(raw),
            "c" | "cpp" => self.resolve_c(src, raw),
            _ => self.resolve_generic(src, lang, raw),
        };
        let mut seen = HashSet::new();
        found.into_iter().filter(|(t, _)| t != src && seen.insert(t.clone())).collect()
    }

    fn probe_mod(&self, base: &str, segs: &[&str], exts: &[&str]) -> Option<String> {
        if segs.is_empty() { return None; }
        let joined = segs.join("/");
        exts.iter().find_map(|e| join_rel(base, &format!("{joined}{e}")).filter(|p| self.file_set.contains(p)))
    }

    fn enclosing_rust_crate(&self, rel: &str) -> String {
        let mut cur = PathBuf::from(parent_dir(rel));
        loop {
            let s = cur.to_string_lossy().replace('\\', "/");
            if self.rust_crate_entries.contains_key(&s) { return s; }
            if !cur.pop() { return String::new(); }
        }
    }

    fn resolve_rust(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let body = strip_rust_vis(raw.trim().trim_end_matches(';').trim());
        if let Some(rest) = body.strip_prefix("mod ") {
            if rest.contains('{') { return out; }
            let name = rest.trim().trim_end_matches(';').trim();
            let (dir, stem) = (parent_dir(src), Path::new(src).file_stem().and_then(|s| s.to_str()).unwrap_or(""));
            let hit = if matches!(stem, "lib" | "main" | "mod") {
                self.probe_mod(dir, &[name], &[".rs", "/mod.rs"])
            } else {
                join_rel(dir, stem).and_then(|n| self.probe_mod(&n, &[name], &[".rs", "/mod.rs"])).or_else(|| self.probe_mod(dir, &[name], &[".rs", "/mod.rs"]))
            };
            if let Some(h) = hit { out.push((h, Confidence::ResolvedAst)); }
            return out;
        }
        let Some(use_expr) = body.strip_prefix("use ") else { return out; };
        let cdir = self.enclosing_rust_crate(src);
        let csrc = if cdir.is_empty() { "src".into() } else { format!("{cdir}/src") };

        for path_str in expand_rust_use_tree(use_expr) {
            let clean = path_str.split(" as ").next().unwrap_or(&path_str).trim().trim_start_matches("::");
            let segs: Vec<&str> = clean.split("::").map(str::trim).filter(|s| !s.is_empty() && !matches!(*s, "*" | "self")).collect();
            if segs.is_empty() { continue; }
            let match_longest = |base: &str, rest: &[&str]| (1..=rest.len()).rev().find_map(|l| self.probe_mod(base, &rest[..l], &[".rs", "/mod.rs"]));
            match segs[0] {
                "crate" => if let Some(h) = match_longest(&csrc, &segs[1..]) { out.push((h, Confidence::ResolvedAst)); },
                "super" => {
                    let mut base = PathBuf::from(parent_dir(src));
                    let ups = segs.iter().take_while(|&&s| s == "super").count();
                    for _ in 0..ups { base.pop(); }
                    if let Some(h) = match_longest(&base.to_string_lossy().replace('\\', "/"), &segs[ups..]) { out.push((h, Confidence::ResolvedAst)); }
                }
                first => if let Some(tdir) = self.rust_crates.get(first) {
                    let tsrc = if tdir.is_empty() { "src".into() } else { format!("{tdir}/src") };
                    let hit = match_longest(&tsrc, &segs[1..]).or_else(|| self.rust_crate_entries.get(tdir).cloned());
                    if let Some(h) = hit { out.push((h, Confidence::ResolvedAst)); }
                },
            }
        }
        out
    }

    fn probe_js(&self, base: &str) -> Option<String> {
        ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs"]
            .iter().map(|e| format!("{base}{e}")).find(|p| self.file_set.contains(p))
    }

    fn resolve_js(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        for spec in extract_quoted(raw) {
            let hit = if spec.starts_with("./") || spec.starts_with("../") {
                join_rel(parent_dir(src), &spec).and_then(|n| self.probe_js(&n))
            } else {
                self.js_aliases.iter()
                    .find_map(|(f, t)| spec.strip_prefix(f.as_str()).and_then(|r| normalize_rel_path(&format!("{t}{r}"))).and_then(|n| self.probe_js(&n)))
                    .or_else(|| self.js_packages.get(&spec).cloned())
            };
            if let Some(h) = hit { out.push((h, Confidence::ResolvedAst)); }
        }
        out
    }

    fn resolve_python(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let norm = raw.replace(['\n', '\r', '(', ')'], " ");
        let t = norm.trim();
        let probe_py = |base: &str, segs: &[&str]| self.probe_mod(base, segs, &[".py", "/__init__.py"]).or_else(|| self.probe_mod("src", segs, &[".py", "/__init__.py"]));
        if let Some(rest) = t.strip_prefix("from ") {
            let (mod_p, items_p) = rest.split_once(" import ").unwrap_or((rest, ""));
            let dots = mod_p.trim().chars().take_while(|&c| c == '.').count();
            let segs: Vec<&str> = mod_p.trim()[dots..].split('.').filter(|s| !s.is_empty()).collect();
            let base = if dots > 0 {
                let mut p = PathBuf::from(parent_dir(src));
                for _ in 1..dots { p.pop(); }
                p.to_string_lossy().replace('\\', "/")
            } else { String::new() };
            let mut matched = false;
            if let Some(h) = probe_py(&base, &segs) { out.push((h, Confidence::ResolvedAst)); matched = true; }
            if !matched || segs.is_empty() {
                for item in items_p.split(',').filter_map(|i| i.split(" as ").next()).map(str::trim).filter(|n| !n.is_empty() && *n != "*") {
                    let mut full = segs.clone(); full.push(item);
                    if let Some(h) = probe_py(&base, &full) { out.push((h, Confidence::ResolvedAst)); }
                }
            }
        } else if let Some(rest) = t.strip_prefix("import ") {
            for target in rest.split(',').filter_map(|i| i.split(" as ").next()).map(str::trim) {
                let segs: Vec<&str> = target.split('.').filter(|s| !s.is_empty()).collect();
                if let Some(h) = (1..=segs.len()).rev().find_map(|l| probe_py("", &segs[..l])) { out.push((h, Confidence::ResolvedAst)); }
            }
        }
        out
    }

    fn resolve_go(&self, raw: &str) -> Vec<(String, Confidence)> {
        let Some(ref pfx) = self.go_module else { return Vec::new(); };
        let slash = format!("{pfx}/");
        extract_quoted(raw).into_iter()
            .filter_map(|s| s.strip_prefix(&slash).and_then(|sub| self.go_dir_files.get(sub)).cloned())
            .map(|f| (f, Confidence::ResolvedAst)).collect()
    }

    fn pick_best(&self, cands: &[String], pref_sub: &str, family: Option<&str>) -> Option<String> {
        let filtered: Vec<&String> = cands.iter().filter(|p| {
            family.is_none_or(|f| self.file_lang.get(*p).is_some_and(|l| lang_family(l) == f))
        }).collect();
        if filtered.len() == 1 { return Some(filtered[0].clone()); }
        let same: Vec<&&String> = filtered.iter().filter(|p| self.file_subsystem.get(**p).map(String::as_str) == Some(pref_sub)).collect();
        (same.len() == 1).then(|| (*same[0]).clone())
    }

    fn resolve_c(&self, src: &str, raw: &str) -> Vec<(String, Confidence)> {
        let inc = extract_quoted(raw).into_iter().next().or_else(|| {
            let s = raw.find('<')?;
            Some(raw[s + 1..s + 1 + raw[s + 1..].find('>')?].to_string())
        });
        let Some(inc) = inc else { return Vec::new(); };
        let sub = self.file_subsystem.get(src).map(String::as_str).unwrap_or("");
        if let Some(h) = join_rel(parent_dir(src), &inc).filter(|p| self.file_set.contains(p)) {
            return vec![(h, Confidence::ResolvedAst)];
        }
        let segs: Vec<&str> = inc.split('/').collect();
        let key = if segs.len() >= 2 { format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]) } else { inc.clone() };
        if let Some(h) = self.suffix_index.get(&key).and_then(|c| self.pick_best(c, sub, None)) {
            return vec![(h, Confidence::ResolvedAst)];
        }
        if let Some(h) = Path::new(&inc).file_stem().and_then(|s| s.to_str()).and_then(|st| self.stem_index.get(st)).and_then(|c| self.pick_best(c, sub, Some("c_cpp"))) {
            return vec![(h, Confidence::HeuristicName)];
        }
        Vec::new()
    }

    fn resolve_generic(&self, src: &str, lang: &str, raw: &str) -> Vec<(String, Confidence)> {
        let mut out = Vec::new();
        let (sub, fam) = (self.file_subsystem.get(src).map(String::as_str).unwrap_or(""), lang_family(lang));
        for q in extract_quoted(raw) {
            if let Some(h) = join_rel(parent_dir(src), &q).filter(|p| self.file_set.contains(p)) {
                out.push((h, Confidence::ResolvedAst));
            } else if let Some(h) = Path::new(&q).file_stem().and_then(|s| s.to_str()).and_then(|st| self.stem_index.get(st)).and_then(|c| self.pick_best(c, sub, Some(fam))) {
                out.push((h, Confidence::HeuristicName));
            }
        }
        if out.is_empty() && matches!(lang, "java" | "csharp" | "php") {
            let cleaned = raw.trim().trim_end_matches(';').replace(['\\', '/'], ".");
            let parts: Vec<&str> = cleaned.split_whitespace().last().unwrap_or("").split('.').filter(|s| !s.is_empty()).collect();
            if let Some(cands) = parts.last().and_then(|cls| self.stem_index.get(*cls)) {
                let narrowed: Vec<String> = if parts.len() >= 2 {
                    let hint = format!("/{}/", parts[parts.len() - 2]);
                    let m: Vec<String> = cands.iter().filter(|p| p.contains(&hint)).cloned().collect();
                    if m.is_empty() { cands.clone() } else { m }
                } else { cands.clone() };
                if let Some(h) = self.pick_best(&narrowed, sub, Some(fam)) { out.push((h, Confidence::HeuristicName)); }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_call(
        &self, caller_id: &str, caller_rel: &str, caller_lang: &str, caller_sub: &str,
        imported_files: &HashSet<String>, imported_subs: &HashSet<String>,
        callee: &str, candidates: &[SymbolCandidate],
    ) -> Option<String> {
        let fam = lang_family(caller_lang);
        let compat: Vec<&SymbolCandidate> = candidates.iter().filter(|c| c.id != caller_id && lang_family(&c.language) == fam).collect();
        if compat.is_empty() { return None; }
        if let Some(h) = compat.iter().find(|c| c.file_path == caller_rel) { return Some(h.id.clone()); }
        let generic = GENERIC_CALLS.contains(&callee);
        let in_imp: Vec<_> = compat.iter().filter(|c| imported_files.contains(&c.file_path)).collect();
        if in_imp.len() == 1 || (!generic && !in_imp.is_empty()) { return Some(in_imp[0].id.clone()); }
        if generic { return None; }
        let unique = |pred: &dyn Fn(&SymbolCandidate) -> bool| -> Option<String> {
            let m: Vec<_> = compat.iter().filter(|c| pred(c)).collect();
            (m.len() == 1).then(|| m[0].id.clone())
        };
        unique(&|c| imported_subs.contains(&c.subsystem))
            .or_else(|| unique(&|c| c.subsystem == caller_sub))
            .or_else(|| (fam == "c_cpp" && compat.len() == 1).then(|| compat[0].id.clone()))
    }
}

fn strip_rust_vis(s: &str) -> &str {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix("pub").map(str::trim_start) {
        if let Some(after) = rest.strip_prefix('(').and_then(|r| r.find(')').map(|i| r[i + 1..].trim_start())) {
            return after;
        }
        if rest.starts_with("use ") || rest.starts_with("mod ") { return rest; }
    }
    s
}

fn expand_rust_use_tree(expr: &str) -> Vec<String> {
    let clean: String = expr.chars().map(|c| if matches!(c, '\n' | '\r' | '\t') { ' ' } else { c }).collect();
    let mut out = Vec::new();
    fn rec(pfx: &str, e: &str, out: &mut Vec<String>) {
        let e = e.trim();
        if e.is_empty() { return; }
        if let (Some(o), Some(c)) = (e.find('{'), e.rfind('}')) {
            let head = e[..o].trim().trim_end_matches("::").trim();
            let next = match (pfx.is_empty(), head.is_empty()) {
                (true, _) => head.into(), (_, true) => pfx.into(), _ => format!("{pfx}::{head}"),
            };
            let (mut depth, mut start) = (0usize, 0);
            let inner = &e[o + 1..c];
            for (i, ch) in inner.char_indices() {
                match ch { '{' => depth += 1, '}' => depth = depth.saturating_sub(1), ',' if depth == 0 => { rec(&next, &inner[start..i], out); start = i + 1; } _ => {} }
            }
            rec(&next, &inner[start..], out);
            return;
        }
        out.push(if pfx.is_empty() { e.into() } else if e == "self" { pfx.into() } else { format!("{pfx}::{e}") });
    }
    rec("", clean.trim().trim_end_matches(';'), &mut out);
    out
}

fn extract_quoted(s: &str) -> Vec<String> {
    let (mut out, chars, mut i) = (Vec::new(), s.chars().collect::<Vec<_>>(), 0);
    while i < chars.len() {
        let q = chars[i];
        if q == '"' || q == '\'' {
            let mut buf = String::new();
            i += 1;
            while i < chars.len() && chars[i] != q {
                if chars[i] == '\\' && i + 1 < chars.len() { i += 1; }
                buf.push(chars[i]); i += 1;
            }
            if !buf.is_empty() { out.push(buf); }
        }
        i += 1;
    }
    out
}

use crate::languages::ConfigLang;
use crate::resolver::CargoDepRaw;
use pulldown_cmark::{Event, HeadingLevel, Parser, Tag, TagEnd};
use regex::Regex;
use skellycode_core::{
    Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord, normalize_path_separators,
    redact_sensitive, sanitize_untrusted_text,
};
use std::collections::HashMap;
use std::sync::OnceLock;

pub use crate::os_parse::parse_symlink_ref;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsRef {
    pub path: String,
    pub label: String,
    pub kind: EdgeKind,
}

#[derive(Default)]
pub struct ParsedConfig {
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub cargo_deps: Vec<CargoDepRaw>,
    pub npm_deps: Vec<(String, String)>,
    pub file_refs: Vec<(String, String)>,
    pub abs_refs: Vec<AbsRef>,
}

struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(source: &str) -> Self {
        let mut starts = vec![0usize];
        for (i, b) in source.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        Self { starts }
    }

    fn line_of_byte(&self, off: usize) -> u32 {
        let idx = self.starts.partition_point(|&s| s <= off);
        idx.max(1) as u32
    }
}

fn find_toml_section_line(source: &str, key: &str) -> u32 {
    let header_single = format!("[{key}]");
    let header_array = format!("[[{key}]]");
    let header_prefix = format!("[{key}.");
    for (idx, raw_line) in source.lines().enumerate() {
        let t = raw_line.trim();
        if t == header_single
            || t == header_array
            || t.starts_with(&header_prefix)
            || t.strip_prefix(key)
                .is_some_and(|rest| rest.trim_start().starts_with('='))
        {
            return (idx + 1) as u32;
        }
    }
    1
}

fn find_json_key_lines(source: &str) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    let bytes = source.as_bytes();
    let (mut i, n) = (0usize, bytes.len());
    let mut depth: i32 = 0;
    let mut line: u32 = 1;
    let mut in_scripts = false;
    while i < n {
        match bytes[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                if depth == 2 {
                    in_scripts = false;
                }
                depth -= 1;
                i += 1;
            }
            b'"' => {
                let key_line = line;
                i += 1;
                let start = i;
                while i < n {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(n);
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                let key_str = &source[start..i.min(n)];
                if i < n && bytes[i] == b'"' {
                    i += 1;
                }
                let mut j = i;
                while j < n && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                if j < n && bytes[j] == b':' {
                    if depth == 1 {
                        map.entry(key_str.to_string()).or_insert(key_line);
                        in_scripts = key_str == "scripts";
                    } else if depth == 2 && in_scripts {
                        map.entry(format!("script:{key_str}")).or_insert(key_line);
                    }
                }
            }
            _ => i += 1,
        }
    }
    map
}

fn find_yaml_key_lines(source: &str) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    let mut cur_parent: Option<&str> = None;
    let mut parent_sub_indent: Option<usize> = None;
    for (idx, raw_line) in source.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if indent == 0 {
            cur_parent = None;
            parent_sub_indent = None;
            if let Some((k, _)) = trimmed.split_once(':') {
                let key = k.trim().trim_matches(|c| c == '"' || c == '\'');
                if !key.is_empty() {
                    map.entry(key.to_string()).or_insert((idx + 1) as u32);
                    if matches!(key, "jobs" | "services") {
                        cur_parent = Some(if key == "jobs" { "jobs" } else { "services" });
                    }
                }
            }
        } else if let Some(parent) = cur_parent {
            let target_indent = *parent_sub_indent.get_or_insert(indent);
            if indent == target_indent
                && let Some((k, _)) = trimmed.split_once(':')
            {
                let sk = k.trim().trim_matches(|c| c == '"' || c == '\'');
                if !sk.is_empty() {
                    map.entry(format!("{parent}:{sk}"))
                        .or_insert((idx + 1) as u32);
                }
            }
        }
    }
    map
}

fn collect_cargo_deps_table(tbl: &toml::Table, file_id: &str, out: &mut ParsedConfig) {
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = tbl.get(section).and_then(|v| v.as_table()) {
            for (dep, spec) in deps {
                let path = spec.get("path").and_then(|p| p.as_str()).map(String::from);
                let workspace = spec
                    .get("workspace")
                    .and_then(|w| w.as_bool())
                    .unwrap_or(false);
                if path.is_some() || workspace {
                    out.cargo_deps.push(CargoDepRaw {
                        dep_name: dep.clone(),
                        path,
                        workspace,
                        section: section.into(),
                    });
                } else {
                    out.edges.push(EdgeRecord::new(
                        file_id,
                        format!("ext:crate:{dep}"),
                        EdgeKind::Imports,
                        Confidence::ResolvedAst,
                        format!("cargo {section} {dep}"),
                    ));
                }
            }
        }
    }
}

/// Guards against YAML alias-expansion ("Billion Laughs") DoS before invoking `serde_yaml_ng`.
fn yaml_alias_count_safe(source: &str) -> bool {
    let mut anchors = 0usize;
    let mut aliases = 0usize;
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        for tok in t.split_whitespace() {
            if tok.starts_with('&') && tok.len() > 1 {
                anchors += 1;
            } else if tok.starts_with('*') && tok.len() > 1 {
                aliases += 1;
            }
            if anchors > 64 || aliases > 64 {
                return false;
            }
        }
    }
    true
}

pub fn parse_config_file(
    lang: ConfigLang,
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    parse_config_file_with_home(lang, rel_path, source, file_hash, subsystem, None)
}

pub fn parse_config_file_with_home(
    lang: ConfigLang,
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    home: Option<&str>,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let file_id = format!("file:{rel_path}");
    let lines = LineIndex::new(source);
    let push_chan_at =
        |out: &mut ParsedConfig, lang_s: &str, name: &str, sig: &str, kind: EdgeKind, line: u32| {
            let clean_name = sanitize_untrusted_text(&redact_sensitive(name));
            let id = format!("chan:{rel_path}#{clean_name}");
            let mut n = NodeRecord::simple(
                &id,
                NodeKind::DataChannel,
                &clean_name,
                rel_path,
                lang_s,
                file_hash,
                0.7,
                subsystem,
            );
            n.start_line = line.max(1);
            n.end_line = line.max(1);
            let bounded: String = sig.chars().take(4096).collect();
            n.signature = sanitize_untrusted_text(&redact_sensitive(&bounded))
                .chars()
                .take(120)
                .collect();
            out.nodes.push(n);
            out.edges.push(EdgeRecord::new(
                &file_id,
                id,
                kind,
                Confidence::ResolvedAst,
                "",
            ));
        };
    let push_chan =
        |out: &mut ParsedConfig, lang_s: &str, name: &str, sig: &str, kind: EdgeKind| {
            push_chan_at(out, lang_s, name, sig, kind, 1);
        };

    let push_idl = |out: &mut ParsedConfig,
                    idl_kind: &str,
                    canonical_key: &str,
                    display_name: &str,
                    sig: &str| {
        let clean_key = sanitize_untrusted_text(&redact_sensitive(canonical_key));
        let clean_name = sanitize_untrusted_text(&redact_sensitive(display_name));
        let id = format!("chan:idl:{idl_kind}:{clean_key}");
        let mut n = NodeRecord::simple(
            &id,
            NodeKind::DataChannel,
            &clean_name,
            format!("channel/idl/{idl_kind}/{clean_key}"),
            "channel",
            "",
            0.85,
            "channel/idl",
        );
        let bounded: String = sig.chars().take(4096).collect();
        n.signature = sanitize_untrusted_text(&redact_sensitive(&bounded))
            .chars()
            .take(140)
            .collect();
        out.nodes.push(n);
        out.edges.push(EdgeRecord::new(
            &file_id,
            id,
            EdgeKind::Configures,
            Confidence::ResolvedAst,
            format!("{idl_kind} contract"),
        ));
    };

    match lang {
        ConfigLang::CargoToml => {
            if let Ok(val) = toml::from_str::<toml::Table>(source) {
                if let Some(name) = val
                    .get("package")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                {
                    let pkg_line = find_toml_section_line(source, "package");
                    push_chan_at(
                        &mut out,
                        "cargo_toml",
                        &format!("crate:{name}"),
                        &format!("cargo package {name}"),
                        EdgeKind::Configures,
                        pkg_line,
                    );
                    let lib_path = val
                        .get("lib")
                        .and_then(|v| v.get("path"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("src/lib.rs");
                    out.file_refs
                        .push((lib_path.to_string(), "cargo target".into()));
                    out.file_refs
                        .push(("src/main.rs".into(), "cargo target".into()));
                    if let Some(bins) = val.get("bin").and_then(|v| v.as_array()) {
                        for b in bins {
                            if let Some(p) = b.get("path").and_then(|v| v.as_str()) {
                                out.file_refs.push((p.to_string(), "cargo target".into()));
                            } else if let Some(bn) = b.get("name").and_then(|v| v.as_str()) {
                                out.file_refs
                                    .push((format!("src/bin/{bn}.rs"), "cargo target".into()));
                            }
                        }
                    }
                }
                if let Some(members) = val
                    .get("workspace")
                    .and_then(|w| w.get("members"))
                    .and_then(|m| m.as_array())
                {
                    for p in members.iter().filter_map(|m| m.as_str()) {
                        out.edges.push(EdgeRecord::new(
                            &file_id,
                            format!("dir:{p}"),
                            EdgeKind::Configures,
                            Confidence::ResolvedAst,
                            "workspace member",
                        ));
                    }
                }
                collect_cargo_deps_table(&val, &file_id, &mut out);
                if let Some(targets) = val.get("target").and_then(|v| v.as_table()) {
                    for t_val in targets.values() {
                        if let Some(t_tbl) = t_val.as_table() {
                            collect_cargo_deps_table(t_tbl, &file_id, &mut out);
                        }
                    }
                }
            }
        }
        ConfigLang::PackageJson => {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(source) {
                let key_lines = find_json_key_lines(source);
                if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                    push_chan_at(
                        &mut out,
                        "package_json",
                        &format!("npm:{name}"),
                        &format!("npm package {name}"),
                        EdgeKind::Configures,
                        key_lines.get("name").copied().unwrap_or(1),
                    );
                }
                if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
                    for (k, v) in scripts.iter().take(16) {
                        push_chan_at(
                            &mut out,
                            "package_json",
                            &format!("script:{k}"),
                            v.as_str().unwrap_or(""),
                            EdgeKind::Configures,
                            key_lines.get(&format!("script:{k}")).copied().unwrap_or(1),
                        );
                    }
                }
                for key in ["main", "module"] {
                    if let Some(entry) = val.get(key).and_then(|v| v.as_str()) {
                        out.file_refs
                            .push((entry.to_string(), "npm entrypoint".into()));
                    }
                }
                if let Some(bin) = val.get("bin") {
                    if let Some(s) = bin.as_str() {
                        out.file_refs.push((s.to_string(), "npm bin".into()));
                    } else if let Some(obj) = bin.as_object() {
                        for v in obj.values().filter_map(|v| v.as_str()) {
                            out.file_refs.push((v.to_string(), "npm bin".into()));
                        }
                    }
                }
                for key in [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ] {
                    if let Some(deps) = val.get(key).and_then(|v| v.as_object()) {
                        for dep in deps.keys().take(40) {
                            out.npm_deps.push((key.to_string(), dep.clone()));
                        }
                    }
                }
            }
        }
        ConfigLang::Toml => {
            if let Ok(tbl) = toml::from_str::<toml::Table>(source) {
                for k in tbl.keys().take(16) {
                    let ln = find_toml_section_line(source, k);
                    push_chan_at(
                        &mut out,
                        "toml",
                        k,
                        &format!("[{k}]"),
                        EdgeKind::Configures,
                        ln,
                    );
                }
            }
        }
        ConfigLang::Json => {
            let norm = normalize_path_separators(rel_path);
            if norm.contains("gnome-shell/extensions/") && norm.ends_with("/metadata.json") {
                return crate::os_parse::parse_gnome_ext_metadata(
                    rel_path, source, file_hash, subsystem,
                );
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(source)
                && let Some(obj) = val.as_object()
            {
                let key_lines = find_json_key_lines(source);
                if (obj.contains_key("openapi") || obj.contains_key("swagger"))
                    && obj.contains_key("paths")
                {
                    extract_openapi_json(obj, &mut out, &push_idl);
                }
                for k in obj.keys().take(16) {
                    push_chan_at(
                        &mut out,
                        "json",
                        k,
                        &format!("json key \"{k}\""),
                        EdgeKind::Configures,
                        key_lines.get(k).copied().unwrap_or(1),
                    );
                }
            }
        }
        ConfigLang::Yaml => {
            if yaml_alias_count_safe(source)
                && let Ok(val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(source)
                && let Some(map) = val.as_mapping()
            {
                let key_lines = find_yaml_key_lines(source);
                let is_openapi = (map.contains_key("openapi") || map.contains_key("swagger"))
                    && map.contains_key("paths");
                if is_openapi {
                    extract_openapi_yaml(map, &mut out, &push_idl);
                }
                for (k, v) in map.iter().take(16) {
                    let Some(key) = k.as_str() else { continue };
                    push_chan_at(
                        &mut out,
                        "yaml",
                        key,
                        &format!("yaml section {key}"),
                        EdgeKind::Configures,
                        key_lines.get(key).copied().unwrap_or(1),
                    );
                    if matches!(key, "services" | "jobs")
                        && let Some(sub) = v.as_mapping()
                    {
                        for sk in sub.keys().take(20).filter_map(|s| s.as_str()) {
                            let full_k = format!("{key}:{sk}");
                            push_chan_at(
                                &mut out,
                                "yaml",
                                &full_k,
                                &format!("{key}.{sk}"),
                                EdgeKind::Configures,
                                key_lines.get(&full_k).copied().unwrap_or(1),
                            );
                        }
                    }
                }
            }
        }
        ConfigLang::Markdown => {
            let body = source
                .strip_prefix("---\r\n")
                .and_then(|r| r.find("\r\n---\r\n").map(|e| &r[e + 7..]))
                .or_else(|| {
                    source
                        .strip_prefix("---\n")
                        .and_then(|r| r.find("\n---\n").map(|e| &r[e + 5..]))
                })
                .unwrap_or(source);
            let fm_offset = source.len().saturating_sub(body.len());
            let (mut in_h, mut h_line, mut cur, mut cnt) = (false, 1u32, String::new(), 0);
            for (ev, range) in Parser::new(body).into_offset_iter() {
                match ev {
                    Event::Start(Tag::Heading {
                        level: HeadingLevel::H1 | HeadingLevel::H2,
                        ..
                    }) => {
                        in_h = true;
                        h_line = lines.line_of_byte(fm_offset + range.start);
                        cur.clear();
                    }
                    Event::Text(t) | Event::Code(t) if in_h => cur.push_str(&t),
                    Event::End(TagEnd::Heading(_)) if in_h => {
                        in_h = false;
                        let h = cur.trim();
                        if !h.is_empty() && cnt < 12 {
                            push_chan_at(
                                &mut out,
                                "markdown",
                                h,
                                &format!("doc heading: {h}"),
                                EdgeKind::Contains,
                                h_line,
                            );
                            cnt += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        ConfigLang::Dockerfile => {
            for (idx, raw_line) in source.lines().enumerate() {
                let line = raw_line.trim();
                let u = line.to_ascii_uppercase();
                if ["FROM ", "EXPOSE ", "ENTRYPOINT ", "CMD "]
                    .iter()
                    .any(|p| u.starts_with(p))
                {
                    let key = line.split_whitespace().next().unwrap_or("DOCKER");
                    push_chan_at(
                        &mut out,
                        "dockerfile",
                        &format!("{key}:{}", line[key.len()..].trim()),
                        line,
                        EdgeKind::Configures,
                        (idx + 1) as u32,
                    );
                }
            }
        }
        ConfigLang::Shader => {
            parse_shader(rel_path, &file_id, source, file_hash, subsystem, &mut out)
        }
        ConfigLang::Bazel => parse_bazel(&file_id, source, &mut out, &push_chan),
        ConfigLang::CMake => parse_cmake(&file_id, source, &mut out, &push_chan),
        ConfigLang::Maven => parse_maven(&file_id, source, &mut out, &push_chan),
        ConfigLang::Gradle => parse_gradle(&file_id, source, &mut out, &push_chan),
        ConfigLang::Terraform => parse_terraform(&file_id, source, &mut out, &push_chan),
        ConfigLang::Proto => parse_proto(source, &mut out, &push_idl),
        ConfigLang::Thrift => parse_thrift(source, &mut out, &push_idl),
        ConfigLang::GraphQl => parse_graphql(source, &mut out, &push_idl),
        ConfigLang::SystemdUnit
        | ConfigLang::DesktopEntry
        | ConfigLang::DbusService
        | ConfigLang::KeyFile
        | ConfigLang::DconfLocks
        | ConfigLang::DconfProfile
        | ConfigLang::ShellVars
        | ConfigLang::Css
        | ConfigLang::SysXml
        | ConfigLang::UdevRules
        | ConfigLang::SymlinkRef => {
            return crate::os_parse::parse_os_config(
                lang, rel_path, source, file_hash, subsystem, home,
            );
        }
        ConfigLang::OsSnapshot => return ParsedConfig::default(),
    }
    out
}

fn extract_openapi_yaml<F>(map: &serde_yaml_ng::Mapping, out: &mut ParsedConfig, push_idl: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, &str),
{
    let Some(paths) = map.get("paths").and_then(|v| v.as_mapping()) else {
        return;
    };
    for (p_key, p_val) in paths.iter().take(64) {
        let Some(route) = p_key.as_str() else {
            continue;
        };
        let Some(methods) = p_val.as_mapping() else {
            continue;
        };
        for (m_key, m_val) in methods {
            let Some(method) = m_key.as_str() else {
                continue;
            };
            let m_low = method.to_ascii_lowercase();
            if !matches!(
                m_low.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                continue;
            }
            let m_up = m_low.to_ascii_uppercase();
            let op_id = m_val
                .as_mapping()
                .and_then(|m| m.get("operationId"))
                .and_then(|v| v.as_str());
            let sig = match op_id {
                Some(op) => format!("openapi {m_up} {route} ({op})"),
                None => format!("openapi {m_up} {route}"),
            };
            push_idl(
                out,
                "openapi",
                &format!("{m_up}:{route}"),
                &format!("{m_up} {route}"),
                &sig,
            );
            if let Some(op) = op_id {
                push_idl(out, "openapi", &format!("op:{op}"), op, &sig);
            }
        }
    }
}

fn extract_openapi_json<F>(
    obj: &serde_json::Map<String, serde_json::Value>,
    out: &mut ParsedConfig,
    push_idl: &F,
) where
    F: Fn(&mut ParsedConfig, &str, &str, &str, &str),
{
    let Some(paths) = obj.get("paths").and_then(|v| v.as_object()) else {
        return;
    };
    for (route, p_val) in paths.iter().take(64) {
        let Some(methods) = p_val.as_object() else {
            continue;
        };
        for (method, m_val) in methods {
            let m_low = method.to_ascii_lowercase();
            if !matches!(
                m_low.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                continue;
            }
            let m_up = m_low.to_ascii_uppercase();
            let op_id = m_val.get("operationId").and_then(|v| v.as_str());
            let sig = match op_id {
                Some(op) => format!("openapi {m_up} {route} ({op})"),
                None => format!("openapi {m_up} {route}"),
            };
            push_idl(
                out,
                "openapi",
                &format!("{m_up}:{route}"),
                &format!("{m_up} {route}"),
                &sig,
            );
            if let Some(op) = op_id {
                push_idl(out, "openapi", &format!("op:{op}"), op, &sig);
            }
        }
    }
}

fn parse_bazel<F>(file_id: &str, source: &str, out: &mut ParsedConfig, push_chan: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, EdgeKind),
{
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_load, re_name, re_dep) = RE.get_or_init(|| {
        (
            Regex::new(r#"(?m)^\s*load\s*\(\s*"([^"]+)""#).unwrap(),
            Regex::new(r#"(?m)\bname\s*=\s*"([A-Za-z0-9_.\-/]+)""#).unwrap(),
            Regex::new(r#""(//[^"]+|:[A-Za-z0-9_.\-/]+|@[A-Za-z0-9_.\-]+//[^"]+)""#).unwrap(),
        )
    });
    for cap in re_load.captures_iter(source).take(32) {
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("ext:bazel:{}", &cap[1]),
            EdgeKind::Imports,
            Confidence::ResolvedAst,
            "bazel load",
        ));
    }
    for cap in re_name.captures_iter(source).take(32) {
        let target = &cap[1];
        push_chan(
            out,
            "bazel",
            &format!("target:{target}"),
            &format!("bazel target :{target}"),
            EdgeKind::Configures,
        );
    }
    for cap in re_dep.captures_iter(source).take(48) {
        let dep = &cap[1];
        if !dep.ends_with(".bzl") {
            out.edges.push(EdgeRecord::new(
                file_id,
                format!("ext:bazel:{dep}"),
                EdgeKind::Imports,
                Confidence::ResolvedAst,
                "bazel dep",
            ));
        }
    }
}

fn parse_cmake<F>(file_id: &str, source: &str, out: &mut ParsedConfig, push_chan: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, EdgeKind),
{
    static RE: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (re_proj, re_target, re_sub, re_pkg) = RE.get_or_init(|| {
        (
            Regex::new(r"(?im)^\s*project\s*\(\s*([A-Za-z0-9_.\-]+)").unwrap(),
            Regex::new(r"(?im)^\s*add_(?:library|executable)\s*\(\s*([A-Za-z0-9_.\-]+)").unwrap(),
            Regex::new(r"(?im)^\s*add_subdirectory\s*\(\s*([A-Za-z0-9_.\-/]+)").unwrap(),
            Regex::new(r"(?im)^\s*find_package\s*\(\s*([A-Za-z0-9_.\-]+)").unwrap(),
        )
    });
    for cap in re_proj.captures_iter(source).take(4) {
        push_chan(
            out,
            "cmake",
            &format!("project:{}", &cap[1]),
            &format!("cmake project {}", &cap[1]),
            EdgeKind::Configures,
        );
    }
    for cap in re_target.captures_iter(source).take(32) {
        push_chan(
            out,
            "cmake",
            &format!("target:{}", &cap[1]),
            &format!("cmake target {}", &cap[1]),
            EdgeKind::Configures,
        );
    }
    for cap in re_sub.captures_iter(source).take(32) {
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("dir:{}", &cap[1]),
            EdgeKind::Configures,
            Confidence::ResolvedAst,
            "cmake add_subdirectory",
        ));
    }
    for cap in re_pkg.captures_iter(source).take(32) {
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("ext:cmake:{}", &cap[1]),
            EdgeKind::Imports,
            Confidence::ResolvedAst,
            "cmake find_package",
        ));
    }
}

fn parse_maven<F>(file_id: &str, source: &str, out: &mut ParsedConfig, push_chan: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, EdgeKind),
{
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_mod, re_dep, re_art) = RE.get_or_init(|| (
        Regex::new(r"<module>\s*([^<\s]+)\s*</module>").unwrap(),
        Regex::new(r"(?s)<dependency>\s*.*?<groupId>\s*([^<\s]+)\s*</groupId>\s*.*?<artifactId>\s*([^<\s]+)\s*</artifactId>.*?</dependency>").unwrap(),
        Regex::new(r"<artifactId>\s*([^<\s]+)\s*</artifactId>").unwrap(),
    ));
    if let Some(cap) = re_art.captures(source) {
        push_chan(
            out,
            "maven",
            &format!("artifact:{}", &cap[1]),
            &format!("maven artifact {}", &cap[1]),
            EdgeKind::Configures,
        );
    }
    for cap in re_mod.captures_iter(source).take(32) {
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("dir:{}", &cap[1]),
            EdgeKind::Configures,
            Confidence::ResolvedAst,
            "maven module",
        ));
    }
    for cap in re_dep.captures_iter(source).take(48) {
        let coord = format!("{}:{}", &cap[1], &cap[2]);
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("ext:maven:{coord}"),
            EdgeKind::Imports,
            Confidence::ResolvedAst,
            "maven dependency",
        ));
    }
}

fn parse_gradle<F>(file_id: &str, source: &str, out: &mut ParsedConfig, push_chan: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, EdgeKind),
{
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (re_inc, re_dep) = RE.get_or_init(|| (
        Regex::new(r#"(?m)^\s*include\s*\(?\s*['"]([^'"]+)['"]"#).unwrap(),
        Regex::new(r#"(?m)\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^'"]+)['"]"#).unwrap(),
    ));
    for cap in re_inc.captures_iter(source).take(32) {
        let m = cap[1].trim_start_matches(':').replace(':', "/");
        push_chan(
            out,
            "gradle",
            &format!("module:{m}"),
            &format!("gradle include {m}"),
            EdgeKind::Configures,
        );
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("dir:{m}"),
            EdgeKind::Configures,
            Confidence::ResolvedAst,
            "gradle include",
        ));
    }
    for cap in re_dep.captures_iter(source).take(48) {
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("ext:gradle:{}", &cap[1]),
            EdgeKind::Imports,
            Confidence::ResolvedAst,
            "gradle dep",
        ));
    }
}

fn parse_terraform<F>(file_id: &str, source: &str, out: &mut ParsedConfig, push_chan: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, EdgeKind),
{
    static RE: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (re_res, re_mod, re_src, re_var) = RE.get_or_init(|| {
        (
            Regex::new(r#"(?m)^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)""#).unwrap(),
            Regex::new(r#"(?m)^\s*module\s+"([^"]+)""#).unwrap(),
            Regex::new(r#"(?m)^\s*source\s*=\s*"([^"]+)""#).unwrap(),
            Regex::new(r#"(?m)^\s*(variable|output)\s+"([^"]+)""#).unwrap(),
        )
    });
    for cap in re_res.captures_iter(source).take(48) {
        let name = format!("{}:{}.{}", &cap[1], &cap[2], &cap[3]);
        push_chan(
            out,
            "terraform",
            &name,
            &format!("{} {} {}", &cap[1], &cap[2], &cap[3]),
            EdgeKind::Configures,
        );
    }
    for cap in re_mod.captures_iter(source).take(32) {
        push_chan(
            out,
            "terraform",
            &format!("module:{}", &cap[1]),
            &format!("terraform module {}", &cap[1]),
            EdgeKind::Configures,
        );
    }
    for cap in re_src.captures_iter(source).take(32) {
        out.edges.push(EdgeRecord::new(
            file_id,
            format!("ext:terraform:{}", &cap[1]),
            EdgeKind::Imports,
            Confidence::ResolvedAst,
            "terraform module source",
        ));
    }
    for cap in re_var.captures_iter(source).take(24) {
        push_chan(
            out,
            "terraform",
            &format!("{}:{}", &cap[1], &cap[2]),
            &format!("terraform {} {}", &cap[1], &cap[2]),
            EdgeKind::Configures,
        );
    }
}

fn parse_proto<F>(source: &str, out: &mut ParsedConfig, push_idl: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, &str),
{
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_svc, re_rpc, re_msg) = RE.get_or_init(|| {
        (
            Regex::new(r"(?m)^\s*service\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{").unwrap(),
            Regex::new(
                r"(?m)^\s*rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*returns\s*\(([^)]*)\)",
            )
            .unwrap(),
            Regex::new(r"(?m)^\s*message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{").unwrap(),
        )
    });
    let mut cur_service: Option<String> = None;
    let mut brace_depth: i32 = 0;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(cap) = re_svc.captures(trimmed) {
            cur_service = Some(cap[1].to_string());
            brace_depth = 1;
            continue;
        }
        if let Some(ref svc) = cur_service {
            if let Some(cap) = re_rpc.captures(trimmed) {
                let rpc = &cap[1];
                let key = format!("{svc}.{rpc}");
                let sig = format!(
                    "proto rpc {svc}.{rpc}({}) returns ({})",
                    cap[2].trim(),
                    cap[3].trim()
                );
                push_idl(out, "proto", &key, &key, &sig);
            }
            for ch in trimmed.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 {
                cur_service = None;
            }
        }
    }
    for cap in re_msg.captures_iter(source).take(48) {
        let msg = &cap[1];
        push_idl(out, "proto", msg, msg, &format!("proto message {msg}"));
    }
}

fn parse_thrift<F>(source: &str, out: &mut ParsedConfig, push_idl: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, &str),
{
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_svc, re_method, re_struct) = RE.get_or_init(|| {
        (
            Regex::new(r"(?m)^\s*service\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{").unwrap(),
            Regex::new(
                r"(?m)^\s*(?:oneway\s+)?[A-Za-z0-9_<>.,\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
            )
            .unwrap(),
            Regex::new(r"(?m)^\s*(?:struct|exception)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{").unwrap(),
        )
    });
    let mut cur_service: Option<String> = None;
    let mut brace_depth: i32 = 0;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        if let Some(cap) = re_svc.captures(trimmed) {
            cur_service = Some(cap[1].to_string());
            brace_depth = 1;
            continue;
        }
        if let Some(ref svc) = cur_service {
            if let Some(cap) = re_method.captures(trimmed) {
                let m = &cap[1];
                let key = format!("{svc}.{m}");
                push_idl(out, "thrift", &key, &key, &format!("thrift method {key}"));
            }
            for ch in trimmed.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 {
                cur_service = None;
            }
        }
    }
    for cap in re_struct.captures_iter(source).take(48) {
        let st = &cap[1];
        push_idl(out, "thrift", st, st, &format!("thrift struct {st}"));
    }
}

fn parse_graphql<F>(source: &str, out: &mut ParsedConfig, push_idl: &F)
where
    F: Fn(&mut ParsedConfig, &str, &str, &str, &str),
{
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (re_type, re_field) = RE.get_or_init(|| (
        Regex::new(r"(?m)^\s*(?:extend\s+)?(?:type|interface|input)\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{").unwrap(),
        Regex::new(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:\s*([^\s#]+)").unwrap(),
    ));
    let mut cur_type: Option<String> = None;
    let mut brace_depth: i32 = 0;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(cap) = re_type.captures(trimmed) {
            cur_type = Some(cap[1].to_string());
            brace_depth = 1;
            continue;
        }
        if let Some(ref ty) = cur_type {
            if let Some(cap) = re_field.captures(trimmed) {
                let field = &cap[1];
                let key = format!("{ty}.{field}");
                push_idl(
                    out,
                    "graphql",
                    &key,
                    &key,
                    &format!("graphql {key}: {}", &cap[2]),
                );
            }
            for ch in trimmed.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 {
                cur_type = None;
            }
        }
    }
}

fn parse_shader(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_uni, re_cb, re_fn) = RE.get_or_init(|| (
        Regex::new(r"(?m)^\s*uniform\s+[A-Za-z0-9_<>]+\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap(),
        Regex::new(r"(?m)^\s*(?:cbuffer|struct)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap(),
        Regex::new(r"(?m)^\s*(?:void|float[234]?|vec[234]|half[234]?|fn)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap(),
    ));
    for (re, label, rank) in [(re_uni, "uniform", 0.8), (re_cb, "cbuffer", 0.75)] {
        for cap in re.captures_iter(source) {
            let name = &cap[1];
            let id = format!("chan:shader:{name}");
            let mut n = NodeRecord::simple(
                &id,
                NodeKind::DataChannel,
                format!("shader:{name}"),
                format!("channel/shader/{name}"),
                "channel",
                "",
                rank,
                "channel/shader",
            );
            n.signature = format!("shader {label} {name}");
            out.nodes.push(n);
            out.edges.push(EdgeRecord::new(
                id,
                file_id,
                EdgeKind::Configures,
                Confidence::ResolvedAst,
                format!("{label} {name}"),
            ));
        }
    }
    let lines = LineIndex::new(source);
    for cap in re_fn.captures_iter(source) {
        let name = &cap[1];
        let id = format!("sym:{rel_path}#{name}");
        let mut n = NodeRecord::simple(
            &id,
            NodeKind::Callable,
            name,
            rel_path,
            "shader",
            file_hash,
            0.7,
            subsystem,
        );
        let ln = lines.line_of_byte(cap.get(0).map_or(0, |m| m.start()));
        n.start_line = ln;
        n.end_line = ln;
        n.signature = cap[0].trim().into();
        out.nodes.push(n);
        out.edges.push(EdgeRecord::new(
            file_id,
            id,
            EdgeKind::Contains,
            Confidence::ResolvedAst,
            "",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_toml_and_strips_markdown_frontmatter() {
        let cargo = parse_config_file(
            ConfigLang::CargoToml,
            "crates/demo/Cargo.toml",
            "[package]\nname = \"demo\"\n[dependencies]\nserde = \"1\"\n",
            "h1",
            "crates/demo",
        );
        assert!(cargo.nodes.iter().any(|n| n.name == "crate:demo"));
        assert!(cargo.edges.iter().any(|e| e.dst_id == "ext:crate:serde"));
        let md = parse_config_file(
            ConfigLang::Markdown,
            "SKILL.md",
            "---\nname: demo\ndescription: test\n---\n\n# Real Heading\n## Sub Heading\n",
            "h2",
            "root",
        );
        assert_eq!(
            md.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            vec!["Real Heading", "Sub Heading"]
        );
    }

    #[test]
    fn parses_build_manifests_bazel_cmake_maven_gradle_terraform() {
        let bazel = parse_config_file(
            ConfigLang::Bazel,
            "services/pay/BUILD.bazel",
            "load(\"@rules_rust//rust:defs.bzl\", \"rust_library\")\nrust_library(\n  name = \"payments\",\n  deps = [\"//libs/money:money\"],\n)\n",
            "hb",
            "services/pay",
        );
        assert!(bazel.nodes.iter().any(|n| n.name == "target:payments"));
        assert!(
            bazel
                .edges
                .iter()
                .any(|e| e.dst_id == "ext:bazel://libs/money:money")
        );

        let cmake = parse_config_file(
            ConfigLang::CMake,
            "CMakeLists.txt",
            "project(CoreEngine)\nfind_package(OpenSSL REQUIRED)\nadd_library(engine STATIC src/a.cpp)\nadd_subdirectory(submod)\n",
            "hc",
            "root",
        );
        assert!(cmake.nodes.iter().any(|n| n.name == "project:CoreEngine"));
        assert!(cmake.nodes.iter().any(|n| n.name == "target:engine"));
        assert!(cmake.edges.iter().any(|e| e.dst_id == "dir:submod"));
        assert!(cmake.edges.iter().any(|e| e.dst_id == "ext:cmake:OpenSSL"));

        let maven = parse_config_file(
            ConfigLang::Maven,
            "pom.xml",
            "<project><artifactId>billing</artifactId><modules><module>api</module></modules><dependencies><dependency><groupId>io.grpc</groupId><artifactId>grpc-core</artifactId></dependency></dependencies></project>",
            "hm",
            "root",
        );
        assert!(maven.nodes.iter().any(|n| n.name == "artifact:billing"));
        assert!(maven.edges.iter().any(|e| e.dst_id == "dir:api"));
        assert!(
            maven
                .edges
                .iter()
                .any(|e| e.dst_id == "ext:maven:io.grpc:grpc-core")
        );

        let gradle = parse_config_file(
            ConfigLang::Gradle,
            "settings.gradle.kts",
            "include(\":services:checkout\")\nimplementation(\"org.jetbrains.kotlin:kotlin-stdlib:2.0\")\n",
            "hg",
            "root",
        );
        assert!(
            gradle
                .nodes
                .iter()
                .any(|n| n.name == "module:services/checkout")
        );
        assert!(
            gradle
                .edges
                .iter()
                .any(|e| e.dst_id == "ext:gradle:org.jetbrains.kotlin:kotlin-stdlib:2.0")
        );

        let tf = parse_config_file(
            ConfigLang::Terraform,
            "infra/main.tf",
            "resource \"aws_s3_bucket\" \"ledger\" {}\nmodule \"vpc\" {\n  source = \"terraform-aws-modules/vpc/aws\"\n}\n",
            "ht",
            "infra",
        );
        assert!(
            tf.nodes
                .iter()
                .any(|n| n.name == "resource:aws_s3_bucket.ledger")
        );
        assert!(tf.nodes.iter().any(|n| n.name == "module:vpc"));
        assert!(
            tf.edges
                .iter()
                .any(|e| e.dst_id == "ext:terraform:terraform-aws-modules/vpc/aws")
        );
    }

    #[test]
    fn parses_idl_contracts_proto_thrift_graphql_and_openapi() {
        let proto = parse_config_file(
            ConfigLang::Proto,
            "proto/payments.proto",
            "syntax = \"proto3\";\nservice Payments {\n  rpc Charge(ChargeReq) returns (ChargeResp);\n}\nmessage ChargeReq { int64 cents = 1; }\n",
            "hp",
            "proto",
        );
        assert!(
            proto
                .nodes
                .iter()
                .any(|n| n.id == "chan:idl:proto:Payments.Charge" && n.subsystem == "channel/idl")
        );
        assert!(
            proto
                .nodes
                .iter()
                .any(|n| n.id == "chan:idl:proto:ChargeReq")
        );

        let thrift = parse_config_file(
            ConfigLang::Thrift,
            "idl/ledger.thrift",
            "struct Transfer { 1: i64 amount }\nservice Ledger {\n  bool RecordTransfer(1: Transfer tx)\n}\n",
            "ht",
            "idl",
        );
        assert!(
            thrift
                .nodes
                .iter()
                .any(|n| n.id == "chan:idl:thrift:Ledger.RecordTransfer")
        );
        assert!(
            thrift
                .nodes
                .iter()
                .any(|n| n.id == "chan:idl:thrift:Transfer")
        );

        let gql = parse_config_file(
            ConfigLang::GraphQl,
            "schema/api.graphql",
            "type Mutation {\n  createInvoice(amount: Int!): Invoice!\n}\n",
            "hq",
            "schema",
        );
        assert!(
            gql.nodes
                .iter()
                .any(|n| n.id == "chan:idl:graphql:Mutation.createInvoice")
        );

        let oapi = parse_config_file(
            ConfigLang::Yaml,
            "api/openapi.yaml",
            "openapi: 3.1.0\npaths:\n  /v1/charges:\n    post:\n      operationId: createCharge\n",
            "ho",
            "api",
        );
        assert!(
            oapi.nodes
                .iter()
                .any(|n| n.id == "chan:idl:openapi:POST:/v1/charges")
        );
        assert!(
            oapi.nodes
                .iter()
                .any(|n| n.id == "chan:idl:openapi:op:createCharge")
        );
    }
}

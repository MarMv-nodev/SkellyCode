use crate::languages::ConfigLang;
use crate::resolver::CargoDepRaw;
use skellycode_core::{Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord, redact_sensitive, sanitize_untrusted_text};
use pulldown_cmark::{Event, HeadingLevel, Parser, Tag, TagEnd};
use regex::Regex;
use std::sync::OnceLock;

#[derive(Default)]
pub struct ParsedConfig {
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub cargo_deps: Vec<CargoDepRaw>,
}

pub fn parse_config_file(lang: ConfigLang, rel_path: &str, source: &str, file_hash: &str, subsystem: &str) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let file_id = format!("file:{rel_path}");
    let push_chan = |out: &mut ParsedConfig, lang_s: &str, name: &str, sig: &str, kind: EdgeKind| {
        let clean_name = sanitize_untrusted_text(&redact_sensitive(name));
        let id = format!("chan:{rel_path}#{clean_name}");
        let mut n = NodeRecord::simple(&id, NodeKind::DataChannel, &clean_name, rel_path, lang_s, file_hash, 0.7, subsystem);
        let raw_sig: String = sig.chars().take(120).collect();
        n.signature = sanitize_untrusted_text(&redact_sensitive(&raw_sig));
        out.nodes.push(n);
        out.edges.push(EdgeRecord::new(&file_id, id, kind, Confidence::ResolvedAst, ""));
    };

    match lang {
        ConfigLang::CargoToml => if let Ok(val) = toml::from_str::<toml::Table>(source) {
            if let Some(name) = val.get("package").and_then(|v| v.get("name")).and_then(|v| v.as_str()) {
                push_chan(&mut out, "cargo_toml", &format!("crate:{name}"), &format!("cargo package {name}"), EdgeKind::Configures);
            }
            if let Some(members) = val.get("workspace").and_then(|w| w.get("members")).and_then(|m| m.as_array()) {
                for p in members.iter().filter_map(|m| m.as_str()) {
                    out.edges.push(EdgeRecord::new(&file_id, format!("dir:{p}"), EdgeKind::Configures, Confidence::ResolvedAst, "workspace member"));
                }
            }
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(deps) = val.get(section).and_then(|v| v.as_table()) {
                    for (dep, spec) in deps {
                        let path = spec.get("path").and_then(|p| p.as_str()).map(String::from);
                        let workspace = spec.get("workspace").and_then(|w| w.as_bool()).unwrap_or(false);
                        if path.is_some() || workspace {
                            out.cargo_deps.push(CargoDepRaw { dep_name: dep.clone(), path, workspace, section: section.into() });
                        } else {
                            out.edges.push(EdgeRecord::new(&file_id, format!("ext:crate:{dep}"), EdgeKind::Imports, Confidence::ResolvedAst, format!("cargo {section} {dep}")));
                        }
                    }
                }
            }
        },
        ConfigLang::PackageJson => if let Ok(val) = serde_json::from_str::<serde_json::Value>(source) {
            if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                push_chan(&mut out, "package_json", &format!("npm:{name}"), &format!("npm package {name}"), EdgeKind::Configures);
            }
            if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
                for (k, v) in scripts.iter().take(16) {
                    push_chan(&mut out, "package_json", &format!("script:{k}"), v.as_str().unwrap_or(""), EdgeKind::Configures);
                }
            }
            for key in ["dependencies", "devDependencies"] {
                if let Some(deps) = val.get(key).and_then(|v| v.as_object()) {
                    for dep in deps.keys().take(40) {
                        out.edges.push(EdgeRecord::new(&file_id, format!("ext:npm:{dep}"), EdgeKind::Imports, Confidence::ResolvedAst, key));
                    }
                }
            }
        },
        ConfigLang::Toml => if let Ok(tbl) = toml::from_str::<toml::Table>(source) {
            for k in tbl.keys().take(16) { push_chan(&mut out, "toml", k, &format!("[{k}]"), EdgeKind::Configures); }
        },
        ConfigLang::Json => if let Ok(val) = serde_json::from_str::<serde_json::Value>(source) {
            if let Some(obj) = val.as_object() {
                for k in obj.keys().take(16) { push_chan(&mut out, "json", k, &format!("json key \"{k}\""), EdgeKind::Configures); }
            }
        },
        ConfigLang::Yaml => if let Ok(val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(source) {
            if let Some(map) = val.as_mapping() {
                for (k, v) in map.iter().take(16) {
                    let Some(key) = k.as_str() else { continue };
                    push_chan(&mut out, "yaml", key, &format!("yaml section {key}"), EdgeKind::Configures);
                    if matches!(key, "services" | "jobs") {
                        if let Some(sub) = v.as_mapping() {
                            for sk in sub.keys().take(20).filter_map(|s| s.as_str()) {
                                push_chan(&mut out, "yaml", &format!("{key}:{sk}"), &format!("{key}.{sk}"), EdgeKind::Configures);
                            }
                        }
                    }
                }
            }
        },
        ConfigLang::Markdown => {
            let body = source.strip_prefix("---\n").and_then(|r| r.find("\n---\n").map(|e| &r[e + 5..])).unwrap_or(source);
            let (mut in_h, mut cur, mut cnt) = (false, String::new(), 0);
            for ev in Parser::new(body) {
                match ev {
                    Event::Start(Tag::Heading { level: HeadingLevel::H1 | HeadingLevel::H2, .. }) => { in_h = true; cur.clear(); }
                    Event::Text(t) | Event::Code(t) if in_h => cur.push_str(&t),
                    Event::End(TagEnd::Heading(_)) if in_h => {
                        in_h = false;
                        let h = cur.trim();
                        if !h.is_empty() && cnt < 12 {
                            push_chan(&mut out, "markdown", h, &format!("doc heading: {h}"), EdgeKind::Contains);
                            cnt += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        ConfigLang::Dockerfile => {
            for line in source.lines().map(str::trim) {
                let u = line.to_ascii_uppercase();
                if ["FROM ", "EXPOSE ", "ENTRYPOINT ", "CMD "].iter().any(|p| u.starts_with(p)) {
                    let key = line.split_whitespace().next().unwrap_or("DOCKER");
                    push_chan(&mut out, "dockerfile", &format!("{key}:{}", line[key.len()..].trim()), line, EdgeKind::Configures);
                }
            }
        }
        ConfigLang::Shader => parse_shader(rel_path, &file_id, source, file_hash, subsystem, &mut out),
    }
    out
}

fn parse_shader(rel_path: &str, file_id: &str, source: &str, file_hash: &str, subsystem: &str, out: &mut ParsedConfig) {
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
            let mut n = NodeRecord::simple(&id, NodeKind::DataChannel, format!("shader:{name}"), format!("channel/shader/{name}"), "channel", "", rank, "channel/shader");
            n.signature = format!("shader {label} {name}");
            out.nodes.push(n);
            out.edges.push(EdgeRecord::new(id, file_id, EdgeKind::Configures, Confidence::ResolvedAst, format!("{label} {name}")));
        }
    }
    for cap in re_fn.captures_iter(source) {
        let name = &cap[1];
        let id = format!("sym:{rel_path}#{name}");
        let mut n = NodeRecord::simple(&id, NodeKind::Callable, name, rel_path, "shader", file_hash, 0.7, subsystem);
        n.signature = cap[0].trim().into();
        out.nodes.push(n);
        out.edges.push(EdgeRecord::new(file_id, id, EdgeKind::Contains, Confidence::ResolvedAst, ""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_toml_and_strips_markdown_frontmatter() {
        let cargo = parse_config_file(ConfigLang::CargoToml, "crates/demo/Cargo.toml", "[package]\nname = \"demo\"\n[dependencies]\nserde = \"1\"\n", "h1", "crates/demo");
        assert!(cargo.nodes.iter().any(|n| n.name == "crate:demo"));
        assert!(cargo.edges.iter().any(|e| e.dst_id == "ext:crate:serde"));
        let md = parse_config_file(ConfigLang::Markdown, "SKILL.md", "---\nname: demo\ndescription: test\n---\n\n# Real Heading\n## Sub Heading\n", "h2", "root");
        assert_eq!(md.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), vec!["Real Heading", "Sub Heading"]);
    }
}

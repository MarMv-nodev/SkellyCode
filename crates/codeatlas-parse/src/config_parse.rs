use crate::languages::ConfigLang;
use crate::resolver::CargoDepRaw;
use codeatlas_core::{Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord};
use pulldown_cmark::{Event, HeadingLevel, Parser, Tag, TagEnd};

pub struct ParsedConfig {
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub cargo_deps: Vec<CargoDepRaw>,
}

pub fn parse_config_file(
    lang: ConfigLang,
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    let mut out = ParsedConfig {
        nodes: Vec::new(),
        edges: Vec::new(),
        cargo_deps: Vec::new(),
    };
    let file_id = format!("file:{rel_path}");

    match lang {
        ConfigLang::CargoToml => parse_cargo_toml(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::PackageJson => parse_package_json(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::Toml => parse_generic_toml(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::Json => parse_generic_json(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::Yaml => parse_generic_yaml(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::Markdown => parse_markdown(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::Dockerfile => parse_dockerfile(rel_path, &file_id, source, file_hash, subsystem, &mut out),
        ConfigLang::Shader => parse_shader(rel_path, &file_id, source, file_hash, subsystem, &mut out),
    }
    out
}

fn push_channel(
    out: &mut ParsedConfig,
    file_id: &str,
    rel_path: &str,
    lang: &str,
    name: &str,
    sig: &str,
    file_hash: &str,
    subsystem: &str,
    edge_kind: EdgeKind,
) {
    let id = format!("chan:{rel_path}#{name}");
    out.nodes.push(NodeRecord {
        id: id.clone(),
        kind: NodeKind::DataChannel,
        name: name.to_string(),
        path: rel_path.to_string(),
        language: lang.to_string(),
        start_line: 1,
        end_line: 1,
        signature: sig.chars().take(120).collect(),
        doc: String::new(),
        content_hash: file_hash.to_string(),
        rank_score: 0.7,
        subsystem: subsystem.to_string(),
    });
    out.edges.push(EdgeRecord {
        src_id: file_id.to_string(),
        dst_id: id,
        kind: edge_kind,
        confidence: Confidence::ResolvedAst,
        metadata: String::new(),
    });
}

fn parse_cargo_toml(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    let Ok(val) = toml::from_str::<toml::Table>(source) else {
        return;
    };
    if let Some(pkg) = val.get("package").and_then(|v| v.as_table()) {
        if let Some(name) = pkg.get("name").and_then(|v| v.as_str()) {
            push_channel(
                out,
                file_id,
                rel_path,
                "cargo_toml",
                &format!("crate:{name}"),
                &format!("cargo package {name}"),
                file_hash,
                subsystem,
                EdgeKind::Configures,
            );
        }
    }
    if let Some(members) = val
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
    {
        for m in members {
            if let Some(path) = m.as_str() {
                out.edges.push(EdgeRecord {
                    src_id: file_id.to_string(),
                    dst_id: format!("dir:{path}"),
                    kind: EdgeKind::Configures,
                    confidence: Confidence::ResolvedAst,
                    metadata: "workspace member".to_string(),
                });
            }
        }
    }
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = val.get(section).and_then(|v| v.as_table()) {
            for (dep, spec) in deps {
                let path = spec
                    .get("path")
                    .and_then(|p| p.as_str())
                    .map(ToString::to_string);
                let workspace = spec
                    .get("workspace")
                    .and_then(|w| w.as_bool())
                    .unwrap_or(false);
                if path.is_some() || workspace {
                    out.cargo_deps.push(CargoDepRaw {
                        dep_name: dep.clone(),
                        path,
                        workspace,
                        section: section.to_string(),
                    });
                } else {
                    out.edges.push(EdgeRecord {
                        src_id: file_id.to_string(),
                        dst_id: format!("ext:crate:{dep}"),
                        kind: EdgeKind::Imports,
                        confidence: Confidence::ResolvedAst,
                        metadata: format!("cargo {section} {dep}"),
                    });
                }
            }
        }
    }
}

fn parse_package_json(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(source) else {
        return;
    };
    if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
        push_channel(
            out,
            file_id,
            rel_path,
            "package_json",
            &format!("npm:{name}"),
            &format!("npm package {name}"),
            file_hash,
            subsystem,
            EdgeKind::Configures,
        );
    }
    if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
        for (k, v) in scripts.iter().take(16) {
            let cmd = v.as_str().unwrap_or("");
            push_channel(
                out,
                file_id,
                rel_path,
                "package_json",
                &format!("script:{k}"),
                cmd,
                file_hash,
                subsystem,
                EdgeKind::Configures,
            );
        }
    }
    for key in ["dependencies", "devDependencies"] {
        if let Some(deps) = val.get(key).and_then(|v| v.as_object()) {
            for dep in deps.keys().take(40) {
                out.edges.push(EdgeRecord {
                    src_id: file_id.to_string(),
                    dst_id: format!("ext:npm:{dep}"),
                    kind: EdgeKind::Imports,
                    confidence: Confidence::ResolvedAst,
                    metadata: key.to_string(),
                });
            }
        }
    }
}

fn parse_generic_toml(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    let Ok(tbl) = toml::from_str::<toml::Table>(source) else {
        return;
    };
    for key in tbl.keys().take(16) {
        push_channel(
            out,
            file_id,
            rel_path,
            "toml",
            key,
            &format!("[{key}]"),
            file_hash,
            subsystem,
            EdgeKind::Configures,
        );
    }
}

fn parse_generic_json(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(source) else {
        return;
    };
    if let Some(obj) = val.as_object() {
        for key in obj.keys().take(16) {
            push_channel(
                out,
                file_id,
                rel_path,
                "json",
                key,
                &format!("json key \"{key}\""),
                file_hash,
                subsystem,
                EdgeKind::Configures,
            );
        }
    }
}

fn parse_generic_yaml(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    let Ok(val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(source) else {
        return;
    };
    if let Some(map) = val.as_mapping() {
        for (k, v) in map.iter().take(16) {
            let Some(key) = k.as_str() else { continue };
            push_channel(
                out,
                file_id,
                rel_path,
                "yaml",
                key,
                &format!("yaml section {key}"),
                file_hash,
                subsystem,
                EdgeKind::Configures,
            );
            // Expand docker-compose services or GitHub Actions jobs
            if matches!(key, "services" | "jobs") {
                if let Some(sub) = v.as_mapping() {
                    for sk in sub.keys().take(20) {
                        if let Some(sname) = sk.as_str() {
                            push_channel(
                                out,
                                file_id,
                                rel_path,
                                "yaml",
                                &format!("{key}:{sname}"),
                                &format!("{key}.{sname}"),
                                file_hash,
                                subsystem,
                                EdgeKind::Configures,
                            );
                        }
                    }
                }
            }
        }
    }
}

fn strip_yaml_frontmatter(source: &str) -> &str {
    if let Some(rest) = source.strip_prefix("---\n") {
        if let Some(end) = rest.find("\n---\n") {
            return &rest[end + 5..];
        }
    }
    source
}

fn parse_markdown(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    let parser = Parser::new(strip_yaml_frontmatter(source));
    let mut in_heading = false;
    let mut current = String::new();
    let mut count = 0usize;
    for ev in parser {
        match ev {
            Event::Start(Tag::Heading {
                level: HeadingLevel::H1 | HeadingLevel::H2,
                ..
            }) => {
                in_heading = true;
                current.clear();
            }
            Event::Text(t) | Event::Code(t) if in_heading => {
                current.push_str(&t);
            }
            Event::End(TagEnd::Heading(_)) if in_heading => {
                in_heading = false;
                let heading = current.trim().to_string();
                if !heading.is_empty() && count < 12 {
                    push_channel(
                        out,
                        file_id,
                        rel_path,
                        "markdown",
                        &heading,
                        &format!("doc heading: {heading}"),
                        file_hash,
                        subsystem,
                        EdgeKind::Contains,
                    );
                    count += 1;
                }
            }
            _ => {}
        }
    }
}

fn parse_dockerfile(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    for line in source.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("FROM ")
            || upper.starts_with("EXPOSE ")
            || upper.starts_with("ENTRYPOINT ")
            || upper.starts_with("CMD ")
        {
            let key = trimmed.split_whitespace().next().unwrap_or("DOCKER");
            push_channel(
                out,
                file_id,
                rel_path,
                "dockerfile",
                &format!("{key}:{}", trimmed.chars().skip(key.len()).collect::<String>().trim()),
                trimmed,
                file_hash,
                subsystem,
                EdgeKind::Configures,
            );
        }
    }
}

/// Deterministic lightweight parser for HLSL/GLSL/WGSL shaders:
/// extracts `uniform` / `cbuffer` bindings as shared `chan:shader:<name>` DataChannels
/// (linking CPU code like `SetUniform("FoliageBend")` directly to GPU shaders!)
/// plus shader struct/entry functions.
fn parse_shader(
    rel_path: &str,
    file_id: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    out: &mut ParsedConfig,
) {
    use regex::Regex;
    use std::sync::OnceLock;

    struct ShaderRe {
        uniform: Regex,
        cbuffer: Regex,
        func: Regex,
    }
    static RE: OnceLock<ShaderRe> = OnceLock::new();
    let re = RE.get_or_init(|| ShaderRe {
        uniform: Regex::new(r"(?m)^\s*uniform\s+[A-Za-z0-9_<>]+\s+([A-Za-z_][A-Za-z0-9_]*)")
            .expect("valid regex"),
        cbuffer: Regex::new(r"(?m)^\s*(?:cbuffer|struct)\s+([A-Za-z_][A-Za-z0-9_]*)")
            .expect("valid regex"),
        func: Regex::new(
            r"(?m)^\s*(?:void|float[234]?|vec[234]|half[234]?|fn)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        )
        .expect("valid regex"),
    });

    for cap in re.uniform.captures_iter(source) {
        let name = &cap[1];
        let chan_id = format!("chan:shader:{name}");
        out.nodes.push(NodeRecord {
            id: chan_id.clone(),
            kind: NodeKind::DataChannel,
            name: format!("shader:{name}"),
            path: format!("channel/shader/{name}"),
            language: "channel".to_string(),
            start_line: 1,
            end_line: 1,
            signature: format!("shader uniform {name}"),
            doc: String::new(),
            content_hash: String::new(),
            rank_score: 0.8,
            subsystem: "channel/shader".to_string(),
        });
        out.edges.push(EdgeRecord {
            src_id: chan_id,
            dst_id: file_id.to_string(),
            kind: EdgeKind::Configures,
            confidence: Confidence::ResolvedAst,
            metadata: format!("uniform {name}"),
        });
    }

    for cap in re.cbuffer.captures_iter(source) {
        let name = &cap[1];
        let chan_id = format!("chan:shader:{name}");
        out.nodes.push(NodeRecord {
            id: chan_id.clone(),
            kind: NodeKind::DataChannel,
            name: format!("shader:{name}"),
            path: format!("channel/shader/{name}"),
            language: "channel".to_string(),
            start_line: 1,
            end_line: 1,
            signature: format!("shader buffer/struct {name}"),
            doc: String::new(),
            content_hash: String::new(),
            rank_score: 0.75,
            subsystem: "channel/shader".to_string(),
        });
        out.edges.push(EdgeRecord {
            src_id: chan_id,
            dst_id: file_id.to_string(),
            kind: EdgeKind::Configures,
            confidence: Confidence::ResolvedAst,
            metadata: format!("cbuffer {name}"),
        });
    }

    for cap in re.func.captures_iter(source) {
        let name = &cap[1];
        let fn_id = format!("sym:{rel_path}#{name}");
        out.nodes.push(NodeRecord {
            id: fn_id.clone(),
            kind: NodeKind::Callable,
            name: name.to_string(),
            path: rel_path.to_string(),
            language: "shader".to_string(),
            start_line: 1,
            end_line: 1,
            signature: cap[0].trim().to_string(),
            doc: String::new(),
            content_hash: file_hash.to_string(),
            rank_score: 0.7,
            subsystem: subsystem.to_string(),
        });
        out.edges.push(EdgeRecord {
            src_id: file_id.to_string(),
            dst_id: fn_id,
            kind: EdgeKind::Contains,
            confidence: Confidence::ResolvedAst,
            metadata: String::new(),
        });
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
        let names: Vec<&str> = md.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["Real Heading", "Sub Heading"]);
    }
}

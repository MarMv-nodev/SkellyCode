use crate::languages::CodeLang;
use codeatlas_core::{Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord};
use std::collections::HashSet;
use tree_sitter::{Language, Node, Parser};

pub struct ParsedCode {
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub raw_imports: Vec<String>,
    pub raw_calls: Vec<(String, String)>, // (caller_id, callee_name)
}

fn ts_language(lang: CodeLang) -> Option<Language> {
    match lang {
        #[cfg(feature = "lang-rust")]
        CodeLang::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        #[cfg(feature = "lang-python")]
        CodeLang::Python => Some(tree_sitter_python::LANGUAGE.into()),
        #[cfg(feature = "lang-js")]
        CodeLang::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(feature = "lang-ts")]
        CodeLang::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        #[cfg(feature = "lang-ts")]
        CodeLang::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        #[cfg(feature = "lang-bash")]
        CodeLang::Bash => Some(tree_sitter_bash::LANGUAGE.into()),
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

pub fn parse_code_file(
    lang: CodeLang,
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedCode {
    let mut result = ParsedCode {
        nodes: Vec::new(),
        edges: Vec::new(),
        raw_imports: Vec::new(),
        raw_calls: Vec::new(),
    };

    let Some(language) = ts_language(lang) else {
        return result;
    };
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return result;
    }
    let Some(tree) = parser.parse(source, None) else {
        return result;
    };

    let file_id = format!("file:{rel_path}");
    let bytes = source.as_bytes();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut ctx = WalkCtx {
        lang,
        rel_path,
        file_id: &file_id,
        source,
        bytes,
        file_hash,
        subsystem,
        seen_ids: &mut seen_ids,
        result: &mut result,
    };

    walk_node(tree.root_node(), None, &mut ctx);
    result
}

struct WalkCtx<'a> {
    lang: CodeLang,
    rel_path: &'a str,
    file_id: &'a str,
    source: &'a str,
    bytes: &'a [u8],
    file_hash: &'a str,
    subsystem: &'a str,
    seen_ids: &'a mut HashSet<String>,
    result: &'a mut ParsedCode,
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

fn first_line_signature(node: Node<'_>, bytes: &[u8]) -> String {
    let text = node_text(node, bytes);
    let first = text.lines().next().unwrap_or("").trim();
    let trimmed = first.trim_end_matches('{').trim_end_matches(':').trim();
    trimmed.chars().take(120).collect()
}

fn preceding_doc(node: Node<'_>, bytes: &[u8]) -> String {
    let mut lines = Vec::new();
    let mut cur = node.prev_sibling();
    while let Some(sib) = cur {
        let kind = sib.kind();
        if kind.contains("comment") {
            let txt = node_text(sib, bytes).trim();
            let cleaned = txt
                .trim_start_matches("///")
                .trim_start_matches("//!")
                .trim_start_matches("//")
                .trim_start_matches('#')
                .trim_start_matches("/**")
                .trim_end_matches("*/")
                .trim();
            if !cleaned.is_empty() {
                lines.push(cleaned.to_string());
            }
            cur = sib.prev_sibling();
        } else {
            break;
        }
    }
    lines.reverse();
    let joined = lines.join(" ");
    joined.chars().take(240).collect()
}

fn child_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let s = node_text(n, bytes).trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if matches!(
            ch.kind(),
            "identifier" | "type_identifier" | "property_identifier" | "word"
        ) {
            let s = node_text(ch, bytes).trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn extract_calls_in_subtree(node: Node<'_>, caller_id: &str, ctx: &mut WalkCtx<'_>) {
    let mut stack = vec![node];
    let mut local_seen: HashSet<String> = HashSet::new();
    while let Some(curr) = stack.pop() {
        let k = curr.kind();
        if matches!(k, "call_expression" | "call" | "command") {
            let callee = curr
                .child_by_field_name("function")
                .or_else(|| curr.child_by_field_name("name"))
                .map(|n| node_text(n, ctx.bytes))
                .unwrap_or("");
            // Take the terminal identifier (e.g. `foo::bar` -> `bar`, `self.run` -> `run`)
            let terminal = callee
                .rsplit([':', '.', ' '])
                .next()
                .unwrap_or("")
                .trim();
            if terminal.len() >= 2
                && terminal
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
                && local_seen.insert(terminal.to_string())
            {
                ctx.result
                    .raw_calls
                    .push((caller_id.to_string(), terminal.to_string()));
            }
        }
        let mut cursor = curr.walk();
        for ch in curr.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn walk_node(node: Node<'_>, parent_scope: Option<&str>, ctx: &mut WalkCtx<'_>) {
    let kind = node.kind();
    let start_line = node.start_position().row as u32 + 1;
    let end_line = node.end_position().row as u32 + 1;

    // 1. Imports
    let is_import = match ctx.lang {
        CodeLang::Rust => matches!(kind, "use_declaration" | "mod_item"),
        CodeLang::Python => matches!(kind, "import_statement" | "import_from_statement"),
        CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx => {
            matches!(kind, "import_statement")
        }
        CodeLang::Bash => {
            kind == "command"
                && node_text(node, ctx.bytes)
                    .trim_start()
                    .starts_with("source ")
        }
    };
    if is_import {
        let raw = node_text(node, ctx.bytes)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !raw.is_empty() {
            ctx.result.raw_imports.push(raw);
        }
    }

    // 2. Rust impl blocks (preserve enclosing type scope & trait implements edge)
    if ctx.lang == CodeLang::Rust && kind == "impl_item" {
        let ty_name = node
            .child_by_field_name("type")
            .map(|n| node_text(n, ctx.bytes).trim().to_string());
        let trait_name = node
            .child_by_field_name("trait")
            .map(|n| node_text(n, ctx.bytes).trim().to_string());

        if let (Some(tr), Some(ty)) = (&trait_name, &ty_name) {
            ctx.result.edges.push(EdgeRecord {
                src_id: format!("sym:{}#{ty}", ctx.rel_path),
                dst_id: format!("ext:trait:{tr}"),
                kind: EdgeKind::Implements,
                confidence: Confidence::ResolvedAst,
                metadata: format!("impl {tr} for {ty}"),
            });
        }
        let next_scope = ty_name.as_deref().or(parent_scope);
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            walk_node(ch, next_scope, ctx);
        }
        return;
    }

    // 3. Types & Callables
    let classified: Option<NodeKind> = match ctx.lang {
        CodeLang::Rust => match kind {
            "struct_item" | "enum_item" | "trait_item" | "type_item" => Some(NodeKind::Type),
            "function_item" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Python => match kind {
            "class_definition" => Some(NodeKind::Type),
            "function_definition" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx => match kind {
            "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration" => Some(NodeKind::Type),
            "function_declaration" | "method_definition" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Bash => match kind {
            "function_definition" => Some(NodeKind::Callable),
            _ => None,
        },
    };

    if let Some(nk) = classified {
        if let Some(name) = child_name(node, ctx.bytes) {
            let scoped_name = match parent_scope {
                Some(scope) if nk == NodeKind::Callable => format!("{scope}::{name}"),
                _ => name.clone(),
            };
            let mut sym_id = format!("sym:{}#{scoped_name}", ctx.rel_path);
            if !ctx.seen_ids.insert(sym_id.clone()) {
                sym_id = format!("sym:{}#{scoped_name}@{start_line}", ctx.rel_path);
                ctx.seen_ids.insert(sym_id.clone());
            }

            let sig = first_line_signature(node, ctx.bytes);
            let doc = preceding_doc(node, ctx.bytes);
            let sym_hash = blake3::hash(node_text(node, ctx.bytes).as_bytes()).to_hex()[..16]
                .to_string();

            ctx.result.nodes.push(NodeRecord {
                id: sym_id.clone(),
                kind: nk,
                name: scoped_name.clone(),
                path: ctx.rel_path.to_string(),
                language: ctx.lang.as_str().to_string(),
                start_line,
                end_line,
                signature: sig,
                doc,
                content_hash: if sym_hash.is_empty() {
                    ctx.file_hash.to_string()
                } else {
                    sym_hash
                },
                rank_score: if nk == NodeKind::Type { 0.8 } else { 0.6 },
                subsystem: ctx.subsystem.to_string(),
            });

            ctx.result.edges.push(EdgeRecord {
                src_id: ctx.file_id.to_string(),
                dst_id: sym_id.clone(),
                kind: EdgeKind::Contains,
                confidence: Confidence::ResolvedAst,
                metadata: String::new(),
            });

            if nk == NodeKind::Callable {
                extract_calls_in_subtree(node, &sym_id, ctx);
                return;
            }

            // Recurse into class/type body with updated scope
            let mut cursor = node.walk();
            for ch in node.children(&mut cursor) {
                walk_node(ch, Some(&name), ctx);
            }
            return;
        }
    }

    let _ = ctx.source;
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_node(ch, parent_scope, ctx);
    }
}

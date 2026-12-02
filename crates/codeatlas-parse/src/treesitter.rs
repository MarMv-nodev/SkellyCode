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
        #[cfg(feature = "lang-c")]
        CodeLang::C => Some(tree_sitter_c::LANGUAGE.into()),
        #[cfg(feature = "lang-cpp")]
        CodeLang::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        #[cfg(feature = "lang-csharp")]
        CodeLang::CSharp => Some(tree_sitter_c_sharp::LANGUAGE.into()),
        #[cfg(feature = "lang-go")]
        CodeLang::Go => Some(tree_sitter_go::LANGUAGE.into()),
        #[cfg(feature = "lang-java")]
        CodeLang::Java => Some(tree_sitter_java::LANGUAGE.into()),
        #[cfg(feature = "lang-ruby")]
        CodeLang::Ruby => Some(tree_sitter_ruby::LANGUAGE.into()),
        #[cfg(feature = "lang-php")]
        CodeLang::Php => Some(tree_sitter_php::LANGUAGE_PHP.into()),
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
    // C/C++ function_definition stores name inside `declarator`
    if let Some(decl) = node.child_by_field_name("declarator") {
        if let Some(inner) = extract_declarator_name(decl, bytes) {
            return Some(inner);
        }
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if matches!(
            ch.kind(),
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "field_identifier"
                | "constant"
                | "name"
                | "word"
        ) {
            let s = node_text(ch, bytes).trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn extract_declarator_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let k = node.kind();
    if matches!(
        k,
        "identifier" | "field_identifier" | "qualified_identifier" | "destructor_name"
    ) {
        let s = node_text(node, bytes).trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    if let Some(d) = node.child_by_field_name("declarator") {
        if let Some(found) = extract_declarator_name(d, bytes) {
            return Some(found);
        }
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if let Some(found) = extract_declarator_name(ch, bytes) {
            return Some(found);
        }
    }
    None
}

fn first_string_literal(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        let k = curr.kind();
        if k.contains("string") && !k.contains("content") {
            let raw = node_text(curr, bytes).trim();
            let stripped = raw
                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .trim();
            if stripped.len() >= 2 && stripped.len() <= 80 && !stripped.contains('\n') {
                return Some(stripped.to_string());
            }
        }
        let mut cursor = curr.walk();
        let children: Vec<Node<'_>> = curr.children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    None
}

fn emit_data_channel(
    ctx: &mut WalkCtx<'_>,
    caller_id: &str,
    channel_prefix: &str,
    topic: &str,
    edge_kind: EdgeKind,
) {
    let clean_topic: String = topic
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
        .collect();
    if clean_topic.len() < 2 {
        return;
    }
    let chan_id = format!("chan:{channel_prefix}:{clean_topic}");
    // Create a shared canonical DataChannel node so publishers and subscribers across
    // completely different files/languages link through the EXACT same node ID!
    if ctx.seen_ids.insert(chan_id.clone()) {
        ctx.result.nodes.push(NodeRecord {
            id: chan_id.clone(),
            kind: NodeKind::DataChannel,
            name: format!("{channel_prefix}:{clean_topic}"),
            path: format!("channel/{channel_prefix}/{clean_topic}"),
            language: "channel".to_string(),
            start_line: 1,
            end_line: 1,
            signature: format!("{channel_prefix} channel \"{clean_topic}\""),
            doc: String::new(),
            content_hash: String::new(),
            rank_score: 0.75,
            subsystem: format!("channel/{channel_prefix}"),
        });
    }
    ctx.result.edges.push(EdgeRecord {
        src_id: caller_id.to_string(),
        dst_id: chan_id,
        kind: edge_kind,
        confidence: Confidence::HeuristicName,
        metadata: clean_topic,
    });
}

fn extract_calls_and_channels(node: Node<'_>, caller_id: &str, ctx: &mut WalkCtx<'_>) {
    let mut stack = vec![node];
    let mut local_seen: HashSet<String> = HashSet::new();
    while let Some(curr) = stack.pop() {
        let k = curr.kind();
        if matches!(
            k,
            "call_expression"
                | "call"
                | "command"
                | "invocation_expression"
                | "method_invocation"
                | "function_call_expression"
                | "member_call_expression"
        ) {
            let callee = curr
                .child_by_field_name("function")
                .or_else(|| curr.child_by_field_name("name"))
                .or_else(|| curr.child_by_field_name("method"))
                .map(|n| node_text(n, ctx.bytes))
                .unwrap_or("");
            let terminal = callee
                .rsplit([':', '.', ' ', '>'])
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

            // Cross-subsystem DataChannel extraction (event buses, env keys, shader uniforms)
            let term_l = terminal.to_ascii_lowercase();
            let args_node = curr.child_by_field_name("arguments").unwrap_or(curr);
            if matches!(
                term_l.as_str(),
                "emit" | "publish" | "dispatch" | "broadcast" | "trigger" | "fire" | "send_event" | "post_event"
            ) {
                if let Some(topic) = first_string_literal(args_node, ctx.bytes) {
                    emit_data_channel(ctx, caller_id, "event", &topic, EdgeKind::Emits);
                }
            } else if matches!(
                term_l.as_str(),
                "subscribe"
                    | "on"
                    | "once"
                    | "listen"
                    | "addeventlistener"
                    | "register_handler"
                    | "on_event"
            ) {
                if let Some(topic) = first_string_literal(args_node, ctx.bytes) {
                    emit_data_channel(ctx, caller_id, "event", &topic, EdgeKind::Subscribes);
                }
            } else if matches!(
                term_l.as_str(),
                "setuniform"
                    | "getuniformlocation"
                    | "set_uniform"
                    | "setvector"
                    | "setfloat"
                    | "setmatrix"
                    | "set_shader_param"
                    | "bind_uniform"
            ) {
                if let Some(uniform) = first_string_literal(args_node, ctx.bytes) {
                    emit_data_channel(ctx, caller_id, "shader", &uniform, EdgeKind::ReadsWrites);
                }
            } else if matches!(term_l.as_str(), "getenv" | "var" | "env_var")
                && callee.to_ascii_lowercase().contains("env")
            {
                if let Some(key) = first_string_literal(args_node, ctx.bytes) {
                    emit_data_channel(ctx, caller_id, "env", &key, EdgeKind::ReadsWrites);
                }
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

    // 1. Imports across all 13 languages
    let is_import = match ctx.lang {
        CodeLang::Rust => {
            kind == "use_declaration"
                || (kind == "mod_item" && !node_text(node, ctx.bytes).contains('{'))
        }
        CodeLang::Python => matches!(kind, "import_statement" | "import_from_statement"),
        CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx => {
            kind == "import_statement"
                || (kind == "export_statement" && node_text(node, ctx.bytes).contains(" from "))
        }
        CodeLang::Bash => {
            kind == "command"
                && node_text(node, ctx.bytes)
                    .trim_start()
                    .starts_with("source ")
        }
        CodeLang::C | CodeLang::Cpp => matches!(kind, "preproc_include"),
        CodeLang::CSharp => matches!(kind, "using_directive"),
        CodeLang::Go => matches!(kind, "import_spec" | "import_declaration"),
        CodeLang::Java => matches!(kind, "import_declaration"),
        CodeLang::Ruby => {
            kind == "call"
                && (node_text(node, ctx.bytes).starts_with("require")
                    || node_text(node, ctx.bytes).starts_with("load"))
        }
        CodeLang::Php => matches!(kind, "namespace_use_declaration"),
    };
    if is_import {
        let raw: String = node_text(node, ctx.bytes)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(512)
            .collect();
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

    // 3. Types & Callables across all 13 languages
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
        CodeLang::C => match kind {
            "struct_specifier" | "enum_specifier" | "type_definition" => Some(NodeKind::Type),
            "function_definition" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Cpp => match kind {
            "class_specifier" | "struct_specifier" | "enum_specifier" => Some(NodeKind::Type),
            "function_definition" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::CSharp => match kind {
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => Some(NodeKind::Type),
            "method_declaration" | "constructor_declaration" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Go => match kind {
            "type_spec" => Some(NodeKind::Type),
            "function_declaration" | "method_declaration" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Java => match kind {
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => Some(NodeKind::Type),
            "method_declaration" | "constructor_declaration" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Ruby => match kind {
            "class" | "module" => Some(NodeKind::Type),
            "method" | "singleton_method" => Some(NodeKind::Callable),
            _ => None,
        },
        CodeLang::Php => match kind {
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => Some(NodeKind::Type),
            "function_definition" | "method_declaration" => Some(NodeKind::Callable),
            _ => None,
        },
    };

    if let Some(nk) = classified {
        if let Some(name) = child_name(node, ctx.bytes) {
            let scoped_name = match parent_scope {
                Some(scope) if nk == NodeKind::Callable && !name.contains("::") => {
                    format!("{scope}::{name}")
                }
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
                extract_calls_and_channels(node, &sym_id, ctx);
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

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_node(ch, parent_scope, ctx);
    }
}

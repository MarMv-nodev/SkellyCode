use crate::languages::CodeLang;
use codeatlas_core::{Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord};
use std::collections::HashSet;
use tree_sitter::{Language, Node, Parser};

#[derive(Default)]
pub struct ParsedCode {
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub raw_imports: Vec<String>,
    pub raw_calls: Vec<(String, String)>,
}

fn ts_language(lang: CodeLang) -> Option<Language> {
    match lang {
        #[cfg(feature = "lang-rust")] CodeLang::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        #[cfg(feature = "lang-python")] CodeLang::Python => Some(tree_sitter_python::LANGUAGE.into()),
        #[cfg(feature = "lang-js")] CodeLang::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(feature = "lang-ts")] CodeLang::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        #[cfg(feature = "lang-ts")] CodeLang::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        #[cfg(feature = "lang-bash")] CodeLang::Bash => Some(tree_sitter_bash::LANGUAGE.into()),
        #[cfg(feature = "lang-c")] CodeLang::C => Some(tree_sitter_c::LANGUAGE.into()),
        #[cfg(feature = "lang-cpp")] CodeLang::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        #[cfg(feature = "lang-csharp")] CodeLang::CSharp => Some(tree_sitter_c_sharp::LANGUAGE.into()),
        #[cfg(feature = "lang-go")] CodeLang::Go => Some(tree_sitter_go::LANGUAGE.into()),
        #[cfg(feature = "lang-java")] CodeLang::Java => Some(tree_sitter_java::LANGUAGE.into()),
        #[cfg(feature = "lang-ruby")] CodeLang::Ruby => Some(tree_sitter_ruby::LANGUAGE.into()),
        #[cfg(feature = "lang-php")] CodeLang::Php => Some(tree_sitter_php::LANGUAGE_PHP.into()),
        #[allow(unreachable_patterns)] _ => None,
    }
}

pub fn parse_code_file(lang: CodeLang, rel_path: &str, source: &str, file_hash: &str, subsystem: &str) -> ParsedCode {
    let mut result = ParsedCode::default();
    let Some(language) = ts_language(lang) else { return result; };
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() { return result; }
    let Some(tree) = parser.parse(source, None) else { return result; };

    let file_id = format!("file:{rel_path}");
    let mut seen_ids = HashSet::new();
    let mut ctx = WalkCtx { lang, rel_path, file_id: &file_id, bytes: source.as_bytes(), file_hash, subsystem, seen_ids: &mut seen_ids, result: &mut result };
    walk_node(tree.root_node(), None, &mut ctx);
    result
}

struct WalkCtx<'a> {
    lang: CodeLang, rel_path: &'a str, file_id: &'a str, bytes: &'a [u8],
    file_hash: &'a str, subsystem: &'a str, seen_ids: &'a mut HashSet<String>, result: &'a mut ParsedCode,
}

fn txt<'a>(n: Node<'_>, bytes: &'a [u8]) -> &'a str { n.utf8_text(bytes).unwrap_or("") }

fn first_line_sig(n: Node<'_>, bytes: &[u8]) -> String {
    txt(n, bytes).lines().next().unwrap_or("").trim().trim_end_matches(['{', ':']).trim().chars().take(120).collect()
}

fn preceding_doc(n: Node<'_>, bytes: &[u8]) -> String {
    let mut lines = Vec::new();
    let mut cur = n.prev_sibling();
    while let Some(s) = cur.filter(|s| s.kind().contains("comment")) {
        let c = txt(s, bytes).trim().trim_start_matches("///").trim_start_matches("//!").trim_start_matches("//")
            .trim_start_matches('#').trim_start_matches("/**").trim_end_matches("*/").trim();
        if !c.is_empty() { lines.push(c.to_string()); }
        cur = s.prev_sibling();
    }
    lines.reverse();
    lines.join(" ").chars().take(240).collect()
}

fn extract_declarator_name(n: Node<'_>, bytes: &[u8]) -> Option<String> {
    if matches!(n.kind(), "identifier" | "field_identifier" | "qualified_identifier" | "destructor_name") {
        let s = txt(n, bytes).trim();
        if !s.is_empty() { return Some(s.into()); }
    }
    if let Some(found) = n.child_by_field_name("declarator").and_then(|d| extract_declarator_name(d, bytes)) {
        return Some(found);
    }
    let mut c = n.walk();
    n.children(&mut c).find_map(|ch| extract_declarator_name(ch, bytes))
}

fn child_name(n: Node<'_>, bytes: &[u8]) -> Option<String> {
    if let Some(s) = n.child_by_field_name("name").map(|c| txt(c, bytes).trim()).filter(|s| !s.is_empty()) {
        return Some(s.into());
    }
    if let Some(s) = n.child_by_field_name("declarator").and_then(|d| extract_declarator_name(d, bytes)) {
        return Some(s);
    }
    let mut c = n.walk();
    n.children(&mut c)
        .filter(|ch| matches!(ch.kind(), "identifier" | "type_identifier" | "property_identifier" | "field_identifier" | "constant" | "name" | "word"))
        .map(|ch| txt(ch, bytes).trim())
        .find(|s| !s.is_empty())
        .map(String::from)
}

fn first_string_literal(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        let k = curr.kind();
        if k.contains("string") && !k.contains("content") {
            let s = txt(curr, bytes).trim().trim_matches(['"', '\'', '`']).trim();
            if (2..=80).contains(&s.len()) && !s.contains('\n') { return Some(s.into()); }
        }
        let mut c = curr.walk();
        let ch: Vec<_> = curr.children(&mut c).collect();
        stack.extend(ch.into_iter().rev());
    }
    None
}

fn emit_data_channel(ctx: &mut WalkCtx<'_>, caller_id: &str, prefix: &str, topic: &str, kind: EdgeKind) {
    let clean: String = topic.chars().filter(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/')).collect();
    if clean.len() < 2 { return; }
    let id = format!("chan:{prefix}:{clean}");
    if ctx.seen_ids.insert(id.clone()) {
        let mut n = NodeRecord::simple(&id, NodeKind::DataChannel, format!("{prefix}:{clean}"), format!("channel/{prefix}/{clean}"), "channel", "", 0.75, format!("channel/{prefix}"));
        n.signature = format!("{prefix} channel \"{clean}\"");
        ctx.result.nodes.push(n);
    }
    ctx.result.edges.push(EdgeRecord::new(caller_id, id, kind, Confidence::HeuristicName, clean));
}

fn extract_calls_and_channels(node: Node<'_>, caller_id: &str, ctx: &mut WalkCtx<'_>) {
    let (mut stack, mut seen) = (vec![node], HashSet::new());
    while let Some(curr) = stack.pop() {
        if matches!(curr.kind(), "call_expression" | "call" | "command" | "invocation_expression" | "method_invocation" | "function_call_expression" | "member_call_expression") {
            let callee = curr.child_by_field_name("function").or_else(|| curr.child_by_field_name("name")).or_else(|| curr.child_by_field_name("method")).map(|n| txt(n, ctx.bytes)).unwrap_or("");
            let term = callee.rsplit([':', '.', ' ', '>']).next().unwrap_or("").trim();
            if term.len() >= 2 && term.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-')) && seen.insert(term.to_string()) {
                ctx.result.raw_calls.push((caller_id.into(), term.into()));
            }
            let tl = term.to_ascii_lowercase();
            let args = curr.child_by_field_name("arguments").unwrap_or(curr);
            let chan = match tl.as_str() {
                "emit" | "publish" | "dispatch" | "broadcast" | "trigger" | "fire" | "send_event" | "post_event" => Some(("event", EdgeKind::Emits)),
                "subscribe" | "on" | "once" | "listen" | "addeventlistener" | "register_handler" | "on_event" => Some(("event", EdgeKind::Subscribes)),
                "setuniform" | "getuniformlocation" | "set_uniform" | "setvector" | "setfloat" | "setmatrix" | "set_shader_param" | "bind_uniform" => Some(("shader", EdgeKind::ReadsWrites)),
                "getenv" | "var" | "env_var" if callee.to_ascii_lowercase().contains("env") => Some(("env", EdgeKind::ReadsWrites)),
                _ => None,
            };
            if let Some((pfx, ek)) = chan {
                if let Some(topic) = first_string_literal(args, ctx.bytes) { emit_data_channel(ctx, caller_id, pfx, &topic, ek); }
            }
        }
        let mut c = curr.walk();
        stack.extend(curr.children(&mut c));
    }
}

fn classify_symbol(lang: CodeLang, kind: &str) -> Option<NodeKind> {
    Some(match (lang, kind) {
        (CodeLang::Rust, "struct_item" | "enum_item" | "trait_item" | "type_item")
        | (CodeLang::Python, "class_definition")
        | (CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx, "class_declaration" | "interface_declaration" | "type_alias_declaration" | "enum_declaration")
        | (CodeLang::C, "struct_specifier" | "enum_specifier" | "type_definition")
        | (CodeLang::Cpp, "class_specifier" | "struct_specifier" | "enum_specifier")
        | (CodeLang::CSharp, "class_declaration" | "struct_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration")
        | (CodeLang::Go, "type_spec")
        | (CodeLang::Java, "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration")
        | (CodeLang::Ruby, "class" | "module")
        | (CodeLang::Php, "class_declaration" | "interface_declaration" | "trait_declaration" | "enum_declaration") => NodeKind::Type,
        (CodeLang::Rust, "function_item")
        | (CodeLang::Python | CodeLang::Bash | CodeLang::C | CodeLang::Cpp, "function_definition")
        | (CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx, "function_declaration" | "method_definition")
        | (CodeLang::CSharp | CodeLang::Java, "method_declaration" | "constructor_declaration")
        | (CodeLang::Go, "function_declaration" | "method_declaration")
        | (CodeLang::Ruby, "method" | "singleton_method")
        | (CodeLang::Php, "function_definition" | "method_declaration") => NodeKind::Callable,
        _ => return None,
    })
}

fn walk_node(node: Node<'_>, parent_scope: Option<&str>, ctx: &mut WalkCtx<'_>) {
    let kind = node.kind();
    let (start_line, end_line) = (node.start_position().row as u32 + 1, node.end_position().row as u32 + 1);

    let is_import = match ctx.lang {
        CodeLang::Rust => kind == "use_declaration" || (kind == "mod_item" && !txt(node, ctx.bytes).contains('{')),
        CodeLang::Python => matches!(kind, "import_statement" | "import_from_statement"),
        CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx => kind == "import_statement" || (kind == "export_statement" && txt(node, ctx.bytes).contains(" from ")),
        CodeLang::Bash => kind == "command" && txt(node, ctx.bytes).trim_start().starts_with("source "),
        CodeLang::C | CodeLang::Cpp => kind == "preproc_include",
        CodeLang::CSharp => kind == "using_directive",
        CodeLang::Go => matches!(kind, "import_spec" | "import_declaration"),
        CodeLang::Java => kind == "import_declaration",
        CodeLang::Ruby => kind == "call" && (txt(node, ctx.bytes).starts_with("require") || txt(node, ctx.bytes).starts_with("load")),
        CodeLang::Php => kind == "namespace_use_declaration",
    };
    if is_import {
        let raw: String = txt(node, ctx.bytes).split_whitespace().collect::<Vec<_>>().join(" ").chars().take(512).collect();
        if !raw.is_empty() { ctx.result.raw_imports.push(raw); }
    }

    if ctx.lang == CodeLang::Rust && kind == "impl_item" {
        let ty = node.child_by_field_name("type").map(|n| txt(n, ctx.bytes).trim().to_string());
        if let (Some(tr), Some(ty_s)) = (node.child_by_field_name("trait").map(|n| txt(n, ctx.bytes).trim()), ty.as_deref()) {
            ctx.result.edges.push(EdgeRecord::new(format!("sym:{}#{ty_s}", ctx.rel_path), format!("ext:trait:{tr}"), EdgeKind::Implements, Confidence::ResolvedAst, format!("impl {tr} for {ty_s}")));
        }
        let next = ty.as_deref().or(parent_scope);
        let mut c = node.walk();
        for ch in node.children(&mut c) { walk_node(ch, next, ctx); }
        return;
    }

    if let Some(nk) = classify_symbol(ctx.lang, kind) {
        if let Some(name) = child_name(node, ctx.bytes) {
            let scoped = match parent_scope {
                Some(s) if nk == NodeKind::Callable && !name.contains("::") => format!("{s}::{name}"),
                _ => name.clone(),
            };
            let mut sym_id = format!("sym:{}#{scoped}", ctx.rel_path);
            if !ctx.seen_ids.insert(sym_id.clone()) {
                sym_id = format!("sym:{}#{scoped}@{start_line}", ctx.rel_path);
                ctx.seen_ids.insert(sym_id.clone());
            }
            let sym_hash = blake3::hash(txt(node, ctx.bytes).as_bytes()).to_hex()[..16].to_string();
            ctx.result.nodes.push(NodeRecord {
                id: sym_id.clone(), kind: nk, name: scoped, path: ctx.rel_path.into(), language: ctx.lang.as_str().into(),
                start_line, end_line, signature: first_line_sig(node, ctx.bytes), doc: preceding_doc(node, ctx.bytes),
                content_hash: if sym_hash.is_empty() { ctx.file_hash.into() } else { sym_hash },
                rank_score: if nk == NodeKind::Type { 0.8 } else { 0.6 }, subsystem: ctx.subsystem.into(),
            });
            ctx.result.edges.push(EdgeRecord::new(ctx.file_id, &sym_id, EdgeKind::Contains, Confidence::ResolvedAst, ""));
            if nk == NodeKind::Callable { extract_calls_and_channels(node, &sym_id, ctx); return; }
            let mut c = node.walk();
            for ch in node.children(&mut c) { walk_node(ch, Some(&name), ctx); }
            return;
        }
    }

    let mut c = node.walk();
    for ch in node.children(&mut c) { walk_node(ch, parent_scope, ctx); }
}

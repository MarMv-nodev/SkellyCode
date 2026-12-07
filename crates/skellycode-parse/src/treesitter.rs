use crate::languages::CodeLang;
use skellycode_core::{
    Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord, is_test_entity, redact_sensitive,
    sanitize_inline_untrusted, sanitize_untrusted_text,
};
use std::cell::RefCell;
use std::collections::HashSet;
use tree_sitter::{Language, Node, Parser};

#[derive(Default)]
pub struct ParsedCode {
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub raw_imports: Vec<String>,
    pub raw_calls: Vec<(String, String)>,
    pub raw_qualified_calls: Vec<String>,
    pub raw_impls: Vec<(String, String)>,
}

thread_local! {
    /// Reuses a single C tree-sitter Parser per thread (17x less permanent parser RAM than per-language cache).
    static PARSER: RefCell<(Option<CodeLang>, Parser)> = RefCell::new((None, Parser::new()));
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
        #[cfg(feature = "lang-kotlin")]
        CodeLang::Kotlin => Some(tree_sitter_kotlin_ng::LANGUAGE.into()),
        #[cfg(feature = "lang-swift")]
        CodeLang::Swift => Some(tree_sitter_swift::LANGUAGE.into()),
        #[cfg(feature = "lang-scala")]
        CodeLang::Scala => Some(tree_sitter_scala::LANGUAGE.into()),
        #[cfg(feature = "lang-sql")]
        CodeLang::Sql => Some(tree_sitter_sequel::LANGUAGE.into()),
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
    let mut result = ParsedCode::default();
    let tree = PARSER.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.0 != Some(lang) {
            let language = ts_language(lang)?;
            guard.1.set_language(&language).ok()?;
            guard.0 = Some(lang);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut on_progress = |_: &tree_sitter::ParseState| std::time::Instant::now() >= deadline;
        let opts = tree_sitter::ParseOptions::new().progress_callback(&mut on_progress);
        guard.1.parse_with_options(
            &mut |byte, _| source.as_bytes().get(byte..).unwrap_or(&[]),
            None,
            Some(opts),
        )
    });
    let Some(tree) = tree else {
        return result;
    };

    let file_id = format!("file:{rel_path}");
    let mut seen_ids = HashSet::with_capacity(16);
    let mut ctx = WalkCtx {
        lang,
        rel_path,
        file_id: &file_id,
        bytes: source.as_bytes(),
        file_hash,
        subsystem,
        is_test_file: is_test_entity(rel_path, "file", ""),
        seen_ids: &mut seen_ids,
        result: &mut result,
    };
    walk_node(tree.root_node(), None, false, &mut ctx);
    result
}

struct WalkCtx<'a> {
    lang: CodeLang,
    rel_path: &'a str,
    file_id: &'a str,
    bytes: &'a [u8],
    file_hash: &'a str,
    subsystem: &'a str,
    is_test_file: bool,
    seen_ids: &'a mut HashSet<String>,
    result: &'a mut ParsedCode,
}

fn has_rust_test_attr(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = node.prev_sibling();
    while let Some(s) = cur {
        if s.kind() == "attribute_item" {
            let t = txt(s, bytes);
            if t.contains("test") || t.contains("cfg(test)") {
                return true;
            }
            cur = s.prev_sibling();
        } else if s.kind().contains("comment") {
            cur = s.prev_sibling();
        } else {
            break;
        }
    }
    false
}

fn is_js_callable_wrapper(callee: &str) -> bool {
    let term = callee.rsplit(['.', ':']).next().unwrap_or(callee).trim();
    matches!(
        term,
        "memo"
            | "forwardRef"
            | "lazy"
            | "useCallback"
            | "observer"
            | "defineComponent"
            | "defineStore"
            | "debounce"
            | "throttle"
            | "curry"
            | "createSelector"
            | "connect"
    ) || (term.starts_with("with") && term.as_bytes().get(4).is_some_and(u8::is_ascii_uppercase))
}

fn is_js_callable_value(val: Node<'_>, bytes: &[u8]) -> bool {
    let mut stack = vec![(val, 0u8)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > 64 {
            continue;
        }
        match cur.kind() {
            "arrow_function" | "function_expression" | "function" | "generator_function" => {
                return true;
            }
            "parenthesized_expression" => {
                let mut c = cur.walk();
                for ch in cur.named_children(&mut c) {
                    stack.push((ch, depth + 1));
                }
            }
            "call_expression" => {
                let callee = cur
                    .child_by_field_name("function")
                    .map(|n| txt(n, bytes))
                    .unwrap_or("");
                if is_js_callable_wrapper(callee)
                    && let Some(args) = cur.child_by_field_name("arguments")
                {
                    let mut c = args.walk();
                    for ch in args.named_children(&mut c) {
                        stack.push((ch, depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
    false
}

#[inline]
fn txt<'a>(n: Node<'_>, bytes: &'a [u8]) -> &'a str {
    n.utf8_text(bytes).unwrap_or("")
}

#[inline]
fn short_blake3(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let h = blake3::hash(bytes);
    let b = h.as_bytes();
    let mut out = [0u8; 16];
    for i in 0..8 {
        out[i * 2] = HEX[(b[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(b[i] & 0xf) as usize];
    }
    String::from_utf8(out.to_vec()).unwrap_or_default()
}

fn is_symbol_public(lang: CodeLang, node: Node<'_>, name: &str, sig: &str) -> bool {
    let short = name.rsplit("::").next().unwrap_or(name);
    match lang {
        CodeLang::Rust => {
            if sig.starts_with("pub ") || sig.starts_with("pub(") {
                return true;
            }
            let mut c = node.walk();
            node.children(&mut c)
                .any(|ch| ch.kind() == "visibility_modifier")
        }
        CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx => {
            node.parent().is_some_and(|p| {
                p.kind() == "export_statement"
                    || p.parent().is_some_and(|gp| gp.kind() == "export_statement")
            })
        }
        CodeLang::Go => short.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
        CodeLang::Java | CodeLang::CSharp | CodeLang::Php => {
            sig.starts_with("public ") || sig.contains(" public ")
        }
        CodeLang::Kotlin | CodeLang::Swift | CodeLang::Scala => {
            !sig.starts_with("private ")
                && !sig.contains(" private ")
                && !sig.starts_with("fileprivate ")
        }
        CodeLang::Sql => true,
        CodeLang::C | CodeLang::Cpp => !sig.starts_with("static "),
        CodeLang::Python | CodeLang::Ruby | CodeLang::Bash => !short.starts_with('_'),
    }
}

fn first_line_sig(n: Node<'_>, bytes: &[u8]) -> String {
    let raw_line = txt(n, bytes)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches(['{', ':'])
        .trim();
    let bounded: String = raw_line.chars().take(4096).collect();
    let redacted = sanitize_untrusted_text(&redact_sensitive(&bounded));
    redacted.chars().take(120).collect()
}

fn preceding_doc(n: Node<'_>, bytes: &[u8]) -> String {
    let mut cur = n.prev_sibling();
    while let Some(s) = cur {
        if s.kind() == "attribute_item" || s.kind() == "decorator" || s.kind() == "annotation" {
            cur = s.prev_sibling();
        } else {
            break;
        }
    }
    if cur.is_none_or(|s| !s.kind().contains("comment")) {
        return String::new();
    }
    let mut lines = Vec::new();
    while let Some(s) = cur.filter(|s| s.kind().contains("comment")) {
        let c = txt(s, bytes)
            .trim()
            .trim_start_matches("///")
            .trim_start_matches("//!")
            .trim_start_matches("//")
            .trim_start_matches('#')
            .trim_start_matches("/**")
            .trim_end_matches("*/")
            .trim();
        if !c.is_empty() {
            lines.push(c);
        }
        cur = s.prev_sibling();
    }
    lines.reverse();
    let joined: String = lines.join(" ").chars().take(4096).collect();
    let redacted = sanitize_untrusted_text(&redact_sensitive(&joined));
    redacted.chars().take(240).collect()
}

fn extract_declarator_name<'a>(n: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let mut stack = vec![(n, 0u8)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > 64 {
            continue;
        }
        if matches!(
            cur.kind(),
            "identifier" | "field_identifier" | "qualified_identifier" | "destructor_name"
        ) {
            let s = txt(cur, bytes).trim();
            if !s.is_empty() {
                return Some(s);
            }
        }
        let mut c = cur.walk();
        let children: Vec<_> = cur.children(&mut c).collect();
        for ch in children.into_iter().rev() {
            stack.push((ch, depth + 1));
        }
        if let Some(d) = cur.child_by_field_name("declarator") {
            stack.push((d, depth + 1));
        }
    }
    None
}

fn child_name<'a>(n: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    if let Some(s) = n
        .child_by_field_name("name")
        .map(|c| txt(c, bytes).trim())
        .filter(|s| !s.is_empty())
    {
        return Some(s);
    }
    if let Some(s) = n
        .child_by_field_name("declarator")
        .and_then(|d| extract_declarator_name(d, bytes))
    {
        return Some(s);
    }
    let mut c = n.walk();
    n.children(&mut c)
        .filter(|ch| {
            matches!(
                ch.kind(),
                "identifier"
                    | "simple_identifier"
                    | "type_identifier"
                    | "property_identifier"
                    | "field_identifier"
                    | "constant"
                    | "name"
                    | "word"
                    | "object_reference"
            )
        })
        .map(|ch| txt(ch, bytes).trim())
        .find(|s| !s.is_empty())
}

fn first_string_literal(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        let k = curr.kind();
        if k.contains("string") && !k.contains("content") {
            let s = txt(curr, bytes)
                .trim()
                .trim_matches(['"', '\'', '`'])
                .trim();
            if (2..=80).contains(&s.len()) && !s.contains('\n') {
                return Some(s.into());
            }
        }
        let mut c = curr.walk();
        let ch: Vec<_> = curr.children(&mut c).collect();
        stack.extend(ch.into_iter().rev());
    }
    None
}

fn emit_data_channel(
    ctx: &mut WalkCtx<'_>,
    caller_id: &str,
    prefix: &str,
    topic: &str,
    kind: EdgeKind,
) {
    let redacted = sanitize_inline_untrusted(&redact_sensitive(topic));
    let clean: String = redacted
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
        .collect();
    if clean.len() < 2 {
        return;
    }
    let id = format!("chan:{prefix}:{clean}");
    if ctx.seen_ids.insert(id.clone()) {
        let mut n = NodeRecord::simple(
            &id,
            NodeKind::DataChannel,
            format!("{prefix}:{clean}"),
            format!("channel/{prefix}/{clean}"),
            "channel",
            "",
            0.75,
            format!("channel/{prefix}"),
        );
        n.signature = format!("{prefix} channel \"{clean}\"");
        ctx.result.nodes.push(n);
    }
    ctx.result.edges.push(EdgeRecord::new(
        caller_id,
        id,
        kind,
        Confidence::HeuristicName,
        "",
    ));
}

#[inline]
fn contains_env_ignore_case(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|w| w.eq_ignore_ascii_case(b"env"))
}

#[inline]
fn classify_channel_call(term: &str, callee: &str) -> Option<(&'static str, EdgeKind)> {
    if term.len() > 20 || !term.is_ascii() {
        return None;
    }
    let mut buf = [0u8; 20];
    for (i, &b) in term.as_bytes().iter().enumerate() {
        buf[i] = b.to_ascii_lowercase();
    }
    let tl = std::str::from_utf8(&buf[..term.len()]).ok()?;
    match tl {
        "emit" | "publish" | "dispatch" | "broadcast" | "trigger" | "fire" | "send_event"
        | "post_event" => Some(("event", EdgeKind::Emits)),
        "subscribe" | "on" | "once" | "listen" | "addeventlistener" | "register_handler"
        | "on_event" => Some(("event", EdgeKind::Subscribes)),
        "setuniform" | "getuniformlocation" | "set_uniform" | "setvector" | "setfloat"
        | "setmatrix" | "set_shader_param" | "bind_uniform" => {
            Some(("shader", EdgeKind::ReadsWrites))
        }
        "getenv" | "var" | "var_os" | "set_var" | "remove_var" | "env_var" | "lookupenv"
        | "get"
            if contains_env_ignore_case(callee) =>
        {
            Some(("env", EdgeKind::ReadsWrites))
        }
        _ => None,
    }
}

fn rust_base_ident(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim_start();
            continue;
        }
        if s.starts_with('\'')
            && let Some((_, rest)) = s.split_once(' ')
        {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    let no_gen = s.split('<').next().unwrap_or(s).trim();
    no_gen.rsplit("::").next().unwrap_or(no_gen).trim()
}

fn is_rust_macro_call_noise(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "while"
            | "for"
            | "loop"
            | "match"
            | "return"
            | "let"
            | "mut"
            | "ref"
            | "in"
            | "as"
            | "pub"
            | "fn"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "mod"
            | "use"
            | "where"
            | "async"
            | "await"
            | "move"
            | "unsafe"
            | "const"
            | "static"
            | "type"
            | "true"
            | "false"
            | "self"
            | "Self"
            | "super"
            | "crate"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
    )
}

fn extract_env_member_or_subscript(curr: Node<'_>, caller_id: &str, ctx: &mut WalkCtx<'_>) {
    match curr.kind() {
        "member_expression"
            if matches!(
                ctx.lang,
                CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx
            ) =>
        {
            if let (Some(obj), Some(prop)) = (
                curr.child_by_field_name("object"),
                curr.child_by_field_name("property"),
            ) {
                let obj_t = txt(obj, ctx.bytes).trim();
                if matches!(obj_t, "process.env" | "import.meta.env")
                    && prop.kind() == "property_identifier"
                {
                    let key = txt(prop, ctx.bytes).trim();
                    if !key.is_empty()
                        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        emit_data_channel(ctx, caller_id, "env", key, EdgeKind::ReadsWrites);
                    }
                }
            }
        }
        "subscript_expression" | "subscript" => {
            let obj = curr
                .child_by_field_name("object")
                .or_else(|| curr.child_by_field_name("value"));
            let idx = curr
                .child_by_field_name("index")
                .or_else(|| curr.child_by_field_name("subscript"));
            if let (Some(o), Some(ix)) = (obj, idx)
                && contains_env_ignore_case(txt(o, ctx.bytes))
                && let Some(key) = first_string_literal(ix, ctx.bytes)
            {
                emit_data_channel(ctx, caller_id, "env", &key, EdgeKind::ReadsWrites);
            }
        }
        _ => {}
    }
}

fn qualify_static_call(callee: &str, term: &str, enclosing_type: Option<&str>) -> Option<String> {
    if !callee.contains("::") {
        return None;
    }
    let trimmed = callee.trim();
    let before_term = trimmed.strip_suffix(term)?.trim_end();
    let before_sep = before_term.strip_suffix("::")?.trim_end();
    let raw_qual = before_sep.rsplit("::").next()?.trim();
    let qual_no_gen = raw_qual.split('<').next().unwrap_or(raw_qual).trim();
    let qual = if qual_no_gen == "Self" {
        enclosing_type?
    } else {
        qual_no_gen
    };
    if qual.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && qual.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Some(format!("{qual}::{term}"))
    } else {
        None
    }
}

fn record_rust_qualified_path(callee: &str, ctx: &mut WalkCtx<'_>) {
    if ctx.lang != CodeLang::Rust
        || !callee.contains("::")
        || callee.contains('.')
        || callee.contains('(')
    {
        return;
    }
    let clean = callee.trim().trim_start_matches("::");
    let first = clean.split("::").next().unwrap_or("");
    if first.bytes().next().is_some_and(|b| b.is_ascii_lowercase()) && first != "self" {
        ctx.result.raw_qualified_calls.push(clean.to_string());
    }
}

fn extract_single_call<'a>(
    curr: Node<'a>,
    caller_id: &str,
    enclosing_type: Option<&str>,
    seen: &mut HashSet<String>,
    ctx: &mut WalkCtx<'a>,
) {
    let callee = curr
        .child_by_field_name("function")
        .or_else(|| curr.child_by_field_name("name"))
        .or_else(|| curr.child_by_field_name("method"))
        .map(|n| txt(n, ctx.bytes))
        .unwrap_or("");
    record_rust_qualified_path(callee, ctx);
    let term = callee
        .rsplit([':', '.', ' ', '>'])
        .next()
        .unwrap_or("")
        .trim();
    if term.len() >= 2
        && term != "require"
        && term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        let call_key =
            qualify_static_call(callee, term, enclosing_type).unwrap_or_else(|| term.to_string());
        if seen.insert(call_key.clone()) {
            ctx.result.raw_calls.push((caller_id.into(), call_key));
        }
    }
    if let Some((pfx, ek)) = classify_channel_call(term, callee) {
        let args = curr.child_by_field_name("arguments").unwrap_or(curr);
        if let Some(topic) = first_string_literal(args, ctx.bytes) {
            emit_data_channel(ctx, caller_id, pfx, &topic, ek);
        }
    }
}

fn extract_calls_and_channels<'a>(
    node: Node<'a>,
    caller_id: &str,
    enclosing_type: Option<&str>,
    ctx: &mut WalkCtx<'a>,
) {
    let mut stack = Vec::with_capacity(32);
    stack.push(node);
    let mut seen: HashSet<String> = HashSet::with_capacity(8);
    while let Some(curr) = stack.pop() {
        if matches!(
            curr.kind(),
            "call_expression"
                | "call"
                | "command"
                | "invocation_expression"
                | "method_invocation"
                | "function_call_expression"
                | "member_call_expression"
        ) {
            extract_single_call(curr, caller_id, enclosing_type, &mut seen, ctx);
        } else if ctx.lang == CodeLang::Rust && curr.kind() == "token_tree" {
            let mut tc = curr.walk();
            let children: Vec<Node<'a>> = curr.children(&mut tc).collect();
            for i in 0..children.len() {
                if children[i].kind() != "identifier" {
                    continue;
                }
                let Some(next) = children.get(i + 1) else {
                    continue;
                };
                if next.kind() != "token_tree" || !txt(*next, ctx.bytes).starts_with('(') {
                    continue;
                }
                let term = txt(children[i], ctx.bytes);
                let mut qual_start = i;
                while qual_start >= 2
                    && txt(children[qual_start - 1], ctx.bytes) == "::"
                    && children[qual_start - 2].kind() == "identifier"
                {
                    qual_start -= 2;
                }
                let callee = if qual_start < i {
                    let mut q = String::new();
                    for ch in &children[qual_start..=i] {
                        q.push_str(txt(*ch, ctx.bytes));
                    }
                    q
                } else {
                    term.to_string()
                };
                record_rust_qualified_path(&callee, ctx);
                if term.len() >= 2
                    && !is_rust_macro_call_noise(term)
                    && term.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    let call_key = qualify_static_call(&callee, term, enclosing_type)
                        .unwrap_or_else(|| term.to_string());
                    if seen.insert(call_key.clone()) {
                        ctx.result.raw_calls.push((caller_id.into(), call_key));
                    }
                }
                if let Some((pfx, ek)) = classify_channel_call(term, &callee)
                    && let Some(topic) = first_string_literal(*next, ctx.bytes)
                {
                    emit_data_channel(ctx, caller_id, pfx, &topic, ek);
                }
            }
        } else {
            extract_env_member_or_subscript(curr, caller_id, ctx);
        }
        let mut c = curr.walk();
        stack.extend(curr.children(&mut c));
    }
}

#[inline]
fn classify_symbol(lang: CodeLang, kind: &str) -> Option<NodeKind> {
    Some(match (lang, kind) {
        (CodeLang::Rust, "struct_item" | "enum_item" | "trait_item" | "type_item")
        | (CodeLang::Python, "class_definition")
        | (
            CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx,
            "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration",
        )
        | (CodeLang::C, "struct_specifier" | "enum_specifier" | "type_definition")
        | (CodeLang::Cpp, "class_specifier" | "struct_specifier" | "enum_specifier")
        | (
            CodeLang::CSharp,
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration",
        )
        | (CodeLang::Go, "type_spec")
        | (
            CodeLang::Java,
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration",
        )
        | (CodeLang::Ruby, "class" | "module")
        | (
            CodeLang::Php,
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration",
        )
        | (
            CodeLang::Kotlin,
            "class_declaration" | "object_declaration" | "interface_declaration",
        )
        | (CodeLang::Swift, "class_declaration" | "protocol_declaration")
        | (
            CodeLang::Scala,
            "class_definition" | "trait_definition" | "object_definition" | "enum_definition",
        )
        | (
            CodeLang::Sql,
            "create_table"
            | "create_view"
            | "create_materialized_view"
            | "create_type"
            | "create_index",
        ) => NodeKind::Type,
        (CodeLang::Rust, "function_item")
        | (
            CodeLang::Python | CodeLang::Bash | CodeLang::C | CodeLang::Cpp,
            "function_definition",
        )
        | (
            CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx,
            "function_declaration" | "method_definition",
        )
        | (CodeLang::CSharp | CodeLang::Java, "method_declaration" | "constructor_declaration")
        | (CodeLang::Go, "function_declaration" | "method_declaration")
        | (CodeLang::Ruby, "method" | "singleton_method")
        | (CodeLang::Php, "function_definition" | "method_declaration")
        | (CodeLang::Kotlin, "function_declaration")
        | (CodeLang::Swift, "function_declaration" | "init_declaration")
        | (CodeLang::Scala, "function_definition" | "function_declaration")
        | (CodeLang::Sql, "create_function" | "create_procedure" | "create_trigger") => {
            NodeKind::Callable
        }
        _ => return None,
    })
}

fn walk_node<'a>(
    root: Node<'a>,
    init_scope: Option<&'a str>,
    init_test: bool,
    ctx: &mut WalkCtx<'a>,
) {
    let mut stack: Vec<(Node<'a>, Option<&'a str>, bool)> = Vec::with_capacity(64);
    stack.push((root, init_scope, init_test));
    let mut child_buf: Vec<Node<'a>> = Vec::with_capacity(16);
    let mut top_seen: HashSet<String> = HashSet::new();

    while let Some((node, parent_scope, in_test)) = stack.pop() {
        let kind = node.kind();

        let is_import = match ctx.lang {
            CodeLang::Rust => {
                kind == "use_declaration"
                    || (kind == "mod_item" && !txt(node, ctx.bytes).contains('{'))
            }
            CodeLang::Python => matches!(kind, "import_statement" | "import_from_statement"),
            CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx => {
                kind == "import_statement"
                    || (kind == "export_statement" && node.child_by_field_name("source").is_some())
                    || (kind == "call_expression"
                        && node.child_by_field_name("function").is_some_and(|f| {
                            matches!(txt(f, ctx.bytes).trim(), "require" | "import")
                        })
                        && node
                            .child_by_field_name("arguments")
                            .and_then(|a| first_string_literal(a, ctx.bytes))
                            .is_some())
            }
            CodeLang::Bash => {
                kind == "command" && txt(node, ctx.bytes).trim_start().starts_with("source ")
            }
            CodeLang::C | CodeLang::Cpp => kind == "preproc_include",
            CodeLang::CSharp => kind == "using_directive",
            CodeLang::Go => kind == "import_spec",
            CodeLang::Java => kind == "import_declaration",
            CodeLang::Ruby => {
                kind == "call"
                    && (txt(node, ctx.bytes).starts_with("require")
                        || txt(node, ctx.bytes).starts_with("load"))
            }
            CodeLang::Php => kind == "namespace_use_declaration",
            CodeLang::Kotlin => kind == "import_header" || kind == "import",
            CodeLang::Swift => kind == "import_declaration",
            CodeLang::Scala => kind == "import_declaration",
            CodeLang::Sql => false,
        };
        if is_import {
            let mut raw = String::new();
            for tok in txt(node, ctx.bytes).split_whitespace() {
                if !raw.is_empty() {
                    raw.push(' ');
                }
                raw.push_str(tok);
                if raw.len() >= 512 {
                    let mut end = 512.min(raw.len());
                    while !raw.is_char_boundary(end) {
                        end -= 1;
                    }
                    raw.truncate(end);
                    break;
                }
            }
            if !raw.is_empty() {
                ctx.result.raw_imports.push(raw);
            }
        }

        if ctx.lang == CodeLang::Rust && kind == "mod_item" && txt(node, ctx.bytes).contains('{') {
            let next_test = in_test
                || has_rust_test_attr(node, ctx.bytes)
                || child_name(node, ctx.bytes) == Some("tests");
            let mut c = node.walk();
            child_buf.clear();
            child_buf.extend(node.children(&mut c));
            for ch in child_buf.drain(..).rev() {
                stack.push((ch, parent_scope, next_test));
            }
            continue;
        }

        if ctx.lang == CodeLang::Rust && kind == "impl_item" {
            let ty = node
                .child_by_field_name("type")
                .map(|n| rust_base_ident(txt(n, ctx.bytes)))
                .filter(|s| !s.is_empty());
            if let (Some(tr), Some(ty_s)) = (
                node.child_by_field_name("trait")
                    .map(|n| rust_base_ident(txt(n, ctx.bytes)))
                    .filter(|s| !s.is_empty()),
                ty,
            ) {
                ctx.result
                    .raw_impls
                    .push((ty_s.to_string(), tr.to_string()));
            }
            let next = ty.or(parent_scope);
            let mut c = node.walk();
            child_buf.clear();
            child_buf.extend(node.children(&mut c));
            for ch in child_buf.drain(..).rev() {
                stack.push((ch, next, in_test));
            }
            continue;
        }

        // JS/TS/TSX arrow functions & React components assigned to const/let/var (`export const App: React.FC = () => ...`).
        if matches!(
            ctx.lang,
            CodeLang::JavaScript | CodeLang::TypeScript | CodeLang::Tsx
        ) && kind == "variable_declarator"
            && let (Some(name_n), Some(val_n)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
            && name_n.kind() == "identifier"
            && is_js_callable_value(val_n, ctx.bytes)
        {
            let name = txt(name_n, ctx.bytes).trim();
            if !name.is_empty() {
                let (start_line, end_line) = (
                    node.start_position().row as u32 + 1,
                    node.end_position().row as u32 + 1,
                );
                let mut sym_id = format!("sym:{}#{name}", ctx.rel_path);
                if !ctx.seen_ids.insert(sym_id.clone()) {
                    sym_id = format!("sym:{}#{name}@{start_line}", ctx.rel_path);
                    ctx.seen_ids.insert(sym_id.clone());
                }
                let doc_anchor = node
                    .parent()
                    .and_then(|p| {
                        p.parent()
                            .filter(|gp| gp.kind() == "export_statement")
                            .or(Some(p))
                    })
                    .unwrap_or(node);
                let sym_hash = short_blake3(txt(node, ctx.bytes).as_bytes());
                let sig = first_line_sig(node, ctx.bytes);
                let is_test =
                    ctx.is_test_file || in_test || is_test_entity(ctx.rel_path, "callable", name);
                let is_public = !is_test && is_symbol_public(ctx.lang, node, name, &sig);
                let rank = if is_test { 0.25 } else { 0.65 };
                ctx.result.nodes.push(NodeRecord {
                    id: sym_id.clone(),
                    kind: NodeKind::Callable,
                    name: sanitize_inline_untrusted(name),
                    path: ctx.rel_path.into(),
                    language: ctx.lang.as_str().into(),
                    start_line,
                    end_line,
                    signature: sig,
                    doc: preceding_doc(doc_anchor, ctx.bytes),
                    content_hash: if sym_hash.is_empty() {
                        ctx.file_hash.into()
                    } else {
                        sym_hash
                    },
                    rank_score: rank,
                    subsystem: ctx.subsystem.into(),
                    is_test,
                    is_public,
                });
                ctx.result.edges.push(EdgeRecord::new(
                    ctx.file_id,
                    &sym_id,
                    EdgeKind::Contains,
                    Confidence::ResolvedAst,
                    "",
                ));
                extract_calls_and_channels(val_n, &sym_id, parent_scope, ctx);
                continue;
            }
        }

        if !(ctx.lang == CodeLang::Rust && kind == "type_item" && parent_scope.is_some())
            && let Some(nk) = classify_symbol(ctx.lang, kind)
            && let Some(name) = child_name(node, ctx.bytes)
        {
            let (start_line, end_line) = (
                node.start_position().row as u32 + 1,
                node.end_position().row as u32 + 1,
            );
            let scoped = match parent_scope {
                Some(s) if nk == NodeKind::Callable && !name.contains("::") => {
                    format!("{s}::{name}")
                }
                _ => name.to_string(),
            };
            let mut sym_id = format!("sym:{}#{scoped}", ctx.rel_path);
            if !ctx.seen_ids.insert(sym_id.clone()) {
                sym_id = format!("sym:{}#{scoped}@{start_line}", ctx.rel_path);
                ctx.seen_ids.insert(sym_id.clone());
            }
            let sym_hash = short_blake3(txt(node, ctx.bytes).as_bytes());
            let sig = first_line_sig(node, ctx.bytes);
            let is_test = ctx.is_test_file
                || in_test
                || (ctx.lang == CodeLang::Rust && has_rust_test_attr(node, ctx.bytes))
                || is_test_entity(ctx.rel_path, nk.as_str(), &scoped);
            let is_public = !is_test && is_symbol_public(ctx.lang, node, &scoped, &sig);
            let rank = if is_test {
                0.25
            } else if nk == NodeKind::Type {
                0.8
            } else {
                0.6
            };
            ctx.result.nodes.push(NodeRecord {
                id: sym_id.clone(),
                kind: nk,
                name: sanitize_inline_untrusted(&scoped),
                path: ctx.rel_path.into(),
                language: ctx.lang.as_str().into(),
                start_line,
                end_line,
                signature: sig,
                doc: preceding_doc(node, ctx.bytes),
                content_hash: if sym_hash.is_empty() {
                    ctx.file_hash.into()
                } else {
                    sym_hash
                },
                rank_score: rank,
                subsystem: ctx.subsystem.into(),
                is_test,
                is_public,
            });
            ctx.result.edges.push(EdgeRecord::new(
                ctx.file_id,
                &sym_id,
                EdgeKind::Contains,
                Confidence::ResolvedAst,
                "",
            ));
            if nk == NodeKind::Callable {
                extract_calls_and_channels(node, &sym_id, parent_scope, ctx);
                continue;
            }
            let mut c = node.walk();
            child_buf.clear();
            child_buf.extend(node.children(&mut c));
            for ch in child_buf.drain(..).rev() {
                stack.push((ch, Some(name), is_test));
            }
            continue;
        }

        if !is_import
            && matches!(
                kind,
                "call_expression"
                    | "call"
                    | "command"
                    | "invocation_expression"
                    | "method_invocation"
                    | "function_call_expression"
                    | "member_call_expression"
            )
        {
            extract_single_call(node, ctx.file_id, parent_scope, &mut top_seen, ctx);
        } else {
            extract_env_member_or_subscript(node, ctx.file_id, ctx);
        }

        let mut c = node.walk();
        child_buf.clear();
        child_buf.extend(node.children(&mut c));
        for ch in child_buf.drain(..).rev() {
            stack.push((ch, parent_scope, in_test));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_multibyte_utf8_long_import_without_panicking() {
        for pad_len in 490..=505 {
            let pad = "a".repeat(pad_len);
            let src = format!("use foo::{{/* {pad} ———————————— */ bar}};\npub fn ok() {{}}\n");
            let parsed = parse_code_file(CodeLang::Rust, "src/utf8.rs", &src, "h1", "src");
            assert!(parsed.nodes.iter().any(|n| n.name == "ok"));
            assert!(!parsed.raw_imports.is_empty());
            assert!(parsed.raw_imports[0].len() <= 512);
        }
    }

    #[test]
    fn handles_deeply_nested_ast_without_stack_overflow() {
        let depth = 1500;
        let src = format!(
            "fn deep() {{ let x = {}1{}; }}",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        let parsed = parse_code_file(CodeLang::Rust, "src/deep.rs", &src, "h2", "src");
        assert!(parsed.nodes.iter().any(|n| n.name == "deep"));
    }

    #[test]
    fn parses_jvm_swift_and_sql_languages() {
        let kt = parse_code_file(
            CodeLang::Kotlin,
            "app/Billing.kt",
            "import com.acme.Ledger\nclass BillingService {\n  fun chargeCard() {}\n}\n",
            "h1",
            "app",
        );
        assert!(
            kt.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name == "BillingService"),
            "kt nodes: {:?}",
            kt.nodes
        );
        assert!(
            kt.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Callable && n.name.ends_with("chargeCard")),
            "kt nodes: {:?}",
            kt.nodes
        );
        assert!(!kt.raw_imports.is_empty(), "kt imports empty");

        let sw = parse_code_file(
            CodeLang::Swift,
            "ios/Cart.swift",
            "import Foundation\npublic protocol CartProtocol {}\npublic class CartManager {\n  public func checkout() {}\n}\n",
            "h2",
            "ios",
        );
        assert!(
            sw.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name == "CartProtocol"),
            "sw nodes: {:?}",
            sw.nodes
        );
        assert!(
            sw.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name == "CartManager"),
            "sw nodes: {:?}",
            sw.nodes
        );
        assert!(
            sw.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Callable && n.name.ends_with("checkout")),
            "sw nodes: {:?}",
            sw.nodes
        );
        assert!(!sw.raw_imports.is_empty(), "sw imports empty");

        let sc = parse_code_file(
            CodeLang::Scala,
            "svc/Orders.scala",
            "import scala.concurrent.Future\ntrait OrderRepo\nclass OrderService {\n  def createOrder(): Unit = ()\n}\n",
            "h3",
            "svc",
        );
        assert!(
            sc.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name == "OrderRepo"),
            "sc nodes: {:?}",
            sc.nodes
        );
        assert!(
            sc.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name == "OrderService"),
            "sc nodes: {:?}",
            sc.nodes
        );
        assert!(
            sc.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Callable && n.name.ends_with("createOrder")),
            "sc nodes: {:?}",
            sc.nodes
        );
        assert!(!sc.raw_imports.is_empty(), "sc imports empty");

        let sql = parse_code_file(
            CodeLang::Sql,
            "db/schema.sql",
            "CREATE TABLE payments (id INT PRIMARY KEY);\nCREATE VIEW active_payments AS SELECT * FROM payments;\nCREATE FUNCTION calc_tax(x INT) RETURNS INT AS $$ SELECT x $$ LANGUAGE SQL;\n",
            "h4",
            "db",
        );
        assert!(
            sql.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name.contains("payments")),
            "sql nodes: {:?}",
            sql.nodes
        );
        assert!(
            sql.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Type && n.name.contains("active_payments")),
            "sql nodes: {:?}",
            sql.nodes
        );
        assert!(
            sql.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Callable && n.name.contains("calc_tax")),
            "sql nodes: {:?}",
            sql.nodes
        );
    }
}

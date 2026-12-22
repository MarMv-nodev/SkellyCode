//! Pure-Rust line/regex parsers for Linux OS configuration files (systemd, desktop entries,
//! D-Bus services/policies, keyfiles/sysctl/dconf/mimeapps, shell vars, CSS, GSettings/Polkit XML,
//! udev rules, GNOME Shell extension metadata, and lexical symlink references).
//!
//! Security invariants:
//! - Zero external crates added; zero XML entity/DOCTYPE/XInclude expansion.
//! - Secret/value discipline: never store values outside explicit allowlists.
//! - Every extracted string passes through `sanitize_untrusted_text` + `redact_sensitive` (capped at 240 chars for IDs, 120 chars for signatures).

use crate::config_parse::{AbsRef, ParsedConfig};
use crate::languages::{CodeLang, ConfigLang};
use regex::Regex;
use skellycode_core::{
    Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord, normalize_path_separators,
    redact_sensitive, sanitize_untrusted_text,
};
use std::collections::HashSet;
use std::sync::OnceLock;

const MAX_SIG_CHARS: usize = 120;
const MAX_IDENT_CHARS: usize = 240;
const MAX_KEYFILE_SECTIONS: usize = 64;
const MAX_KEYFILE_KEYS: usize = 128;
const MAX_DESKTOP_MIME: usize = 32;
const MAX_CSS_SELECTORS: usize = 200;
const MAX_CSS_CUSTOM_PROPS: usize = 200;
const MAX_GSCHEMA_KEYS: usize = 256;
const MAX_UDEV_RULES: usize = 128;
const MAX_SCRIPT_OS_CHANNELS: usize = 64;

fn clean_text(raw: &str) -> String {
    let bounded: String = raw.chars().take(4096).collect();
    sanitize_untrusted_text(&redact_sensitive(&bounded))
        .chars()
        .take(MAX_SIG_CHARS)
        .collect()
}

fn clean_ident(raw: &str) -> String {
    let bounded: String = raw.chars().take(1024).collect();
    sanitize_untrusted_text(&redact_sensitive(&bounded))
        .chars()
        .take(MAX_IDENT_CHARS)
        .collect()
}

struct EmitCtx<'a> {
    out: &'a mut ParsedConfig,
    seen: &'a mut HashSet<String>,
    file_id: &'a str,
}

impl<'a> EmitCtx<'a> {
    fn sys(&mut self, chan_id: &str, display_name: &str, sig: &str, kind: EdgeKind, label: &str) {
        let clean_id = clean_ident(chan_id);
        if clean_id.is_empty() {
            return;
        }
        if self.seen.insert(clean_id.clone()) {
            let clean_name = clean_ident(display_name);
            let tail = clean_id.strip_prefix("chan:sys:").unwrap_or(&clean_id);
            let mut n = NodeRecord::simple(
                &clean_id,
                NodeKind::DataChannel,
                &clean_name,
                format!("channel/sys/{tail}"),
                "channel",
                "",
                0.85,
                "channel/sys",
            );
            n.signature = clean_text(sig);
            self.out.nodes.push(n);
        }
        self.out.edges.push(EdgeRecord::new(
            self.file_id,
            clean_id,
            kind,
            Confidence::ResolvedAst,
            clean_text(label),
        ));
    }

    fn local(
        &mut self,
        meta: (&str, &str, &str, &str),
        name: &str,
        sig: &str,
        kind: EdgeKind,
        line: u32,
    ) {
        let (rel_path, file_hash, subsystem, lang_s) = meta;
        let clean_name = clean_ident(name);
        if clean_name.is_empty() {
            return;
        }
        let id = format!("chan:{rel_path}#{clean_name}");
        if self.seen.insert(id.clone()) {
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
            n.signature = clean_text(sig);
            self.out.nodes.push(n);
        }
        self.out.edges.push(EdgeRecord::new(
            self.file_id,
            id,
            kind,
            Confidence::ResolvedAst,
            "",
        ));
    }
}

fn systemd_scope_of(rel_path: &str) -> Option<&'static str> {
    let norm = normalize_path_separators(rel_path);
    if norm.contains("systemd/system/") {
        Some("system")
    } else if norm.contains("systemd/user/") {
        Some("user")
    } else {
        None
    }
}

fn normalize_systemd_unit(unit: &str) -> String {
    let trimmed = unit.trim();
    if let (Some(at_idx), Some(dot_idx)) = (trimmed.find('@'), trimmed.rfind('.'))
        && at_idx < dot_idx
    {
        return format!("{}@{}", &trimmed[..at_idx], &trimmed[dot_idx..]);
    }
    trimmed.to_string()
}

fn systemd_channel_id(scope: Option<&str>, unit: &str) -> String {
    let norm = normalize_systemd_unit(unit);
    match scope {
        Some(sc) => format!("chan:sys:systemd:{sc}:{norm}"),
        None => format!("chan:sys:systemd:{norm}"),
    }
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        words.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_interpreter_basename(argv0: &str) -> bool {
    let base = argv0
        .rsplit('/')
        .next()
        .unwrap_or(argv0)
        .to_ascii_lowercase();
    base.starts_with("python")
        || matches!(
            base.as_str(),
            "bash" | "sh" | "dash" | "zsh" | "ksh" | "node" | "ruby" | "php" | "perl"
        )
}

fn expand_percent_h(path: &str, scope: Option<&str>, home: Option<&str>) -> String {
    if scope == Some("user")
        && let Some(h) = home
    {
        let h_trimmed = h.trim_end_matches('/');
        if path == "%h" {
            return h_trimmed.to_string();
        }
        if let Some(rest) = path.strip_prefix("%h/") {
            return format!("{h_trimmed}/{rest}");
        }
    }
    path.to_string()
}

/// Extracts `(argv0, optional_script_argv1)` from an Exec command line, stripping systemd prefixes
/// and leading `env VAR=VAL ...` wrappers. Never returns secrets or flags.
fn extract_exec_targets(
    raw: &str,
    strip_systemd_prefixes: bool,
    strip_desktop_codes: bool,
    scope: Option<&str>,
    home: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let mut cmd = raw.trim();
    if strip_systemd_prefixes {
        cmd = cmd.trim_start_matches(['@', '-', ':', '+', '!']);
    }
    let words = split_shell_words(cmd);
    let mut filtered: Vec<String> = Vec::with_capacity(words.len());
    for w in words {
        if strip_desktop_codes && w.len() == 2 && w.starts_with('%') {
            continue;
        }
        filtered.push(w);
    }
    let mut idx = 0usize;
    while idx < filtered.len() {
        let base = filtered[idx].rsplit('/').next().unwrap_or(&filtered[idx]);
        if base == "env" {
            idx += 1;
            while idx < filtered.len()
                && (filtered[idx].starts_with('-') || filtered[idx].contains('='))
            {
                idx += 1;
            }
            continue;
        }
        if filtered[idx].contains('=') && !filtered[idx].starts_with('/') {
            idx += 1;
            continue;
        }
        break;
    }
    let Some(first) = filtered.get(idx) else {
        return (None, None, None);
    };
    let argv0_raw = if strip_systemd_prefixes {
        first.trim_start_matches(['@', '-', ':', '+', '!'])
    } else {
        first.as_str()
    };
    let argv0 = expand_percent_h(argv0_raw, scope, home);

    // Check `flatpak run <app-id>`
    let flatpak_app = if argv0.rsplit('/').next() == Some("flatpak")
        && filtered.get(idx + 1).map(String::as_str) == Some("run")
    {
        filtered[idx + 2..]
            .iter()
            .find(|tok| !tok.starts_with('-') && !tok.contains('=') && tok.contains('.'))
            .cloned()
    } else {
        None
    };

    let mut script_arg = None;
    if is_interpreter_basename(&argv0) {
        for tok in &filtered[idx + 1..] {
            if matches!(tok.as_str(), "-c" | "-e" | "--command") {
                break;
            }
            if tok.starts_with('-') {
                continue;
            }
            let expanded = expand_percent_h(tok, scope, home);
            if expanded.starts_with('/') {
                script_arg = Some(expanded);
            }
            break;
        }
    }

    let abs0 = argv0.starts_with('/').then_some(argv0);
    (abs0, script_arg, flatpak_app)
}

/// Dispatches OS configuration parsers by `ConfigLang`.
pub fn parse_os_config(
    lang: ConfigLang,
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    home: Option<&str>,
) -> ParsedConfig {
    match lang {
        ConfigLang::SystemdUnit => parse_systemd_unit(rel_path, source, file_hash, subsystem, home),
        ConfigLang::DesktopEntry => parse_desktop_entry(rel_path, source, file_hash, subsystem),
        ConfigLang::DbusService => parse_dbus_service(rel_path, source, file_hash, subsystem),
        ConfigLang::KeyFile => parse_keyfile(rel_path, source, file_hash, subsystem),
        ConfigLang::DconfLocks => parse_dconf_locks(rel_path, source),
        ConfigLang::DconfProfile => parse_dconf_profile(rel_path, source),
        ConfigLang::ShellVars => parse_shell_vars(rel_path, source, file_hash, subsystem),
        ConfigLang::Css => parse_css(rel_path, source, file_hash, subsystem),
        ConfigLang::SysXml => parse_sys_xml(rel_path, source, file_hash, subsystem),
        ConfigLang::UdevRules => parse_udev_rules(rel_path, source),
        ConfigLang::SymlinkRef => parse_symlink_ref(rel_path, source.trim(), file_hash, subsystem),
        _ => ParsedConfig::default(),
    }
}

fn parse_systemd_unit(
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
    home: Option<&str>,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let scope = systemd_scope_of(rel_path);
    let norm_path = normalize_path_separators(rel_path);

    let (own_unit, is_dropin) = if let Some((before_d, after_d)) = norm_path.rsplit_once(".d/")
        && after_d.ends_with(".conf")
        && !after_d.contains('/')
    {
        let unit = before_d.rsplit('/').next().unwrap_or(before_d);
        (unit.to_string(), true)
    } else {
        let fname = norm_path.rsplit('/').next().unwrap_or(&norm_path);
        (fname.to_string(), false)
    };

    if !own_unit.is_empty() {
        let chan_id = systemd_channel_id(scope, &own_unit);
        let label = if is_dropin {
            "systemd drop-in"
        } else {
            "systemd unit"
        };
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &chan_id,
            &normalize_systemd_unit(&own_unit),
            &format!("{label} {}", normalize_systemd_unit(&own_unit)),
            EdgeKind::Configures,
            label,
        );
    }

    let mut explicit_activation_unit: Option<String> = None;
    let mut current_section = String::new();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let sec_name = sec.trim();
            current_section.clear();
            current_section.push_str(sec_name);
            if matches!(
                sec_name,
                "Unit" | "Service" | "Install" | "Timer" | "Socket" | "Path" | "Mount"
            ) {
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .local(
                    (rel_path, file_hash, subsystem, "systemd_unit"),
                    &format!("[{sec_name}]"),
                    &format!("systemd section [{sec_name}]"),
                    EdgeKind::Configures,
                    line_no,
                );
            }
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }

        match key {
            "Wants" | "Requires" | "Requisite" | "BindsTo" | "PartOf" | "Upholds" | "OnFailure"
            | "OnSuccess" | "Also" | "WantedBy" | "RequiredBy" | "UpheldBy" => {
                for target in val.split_whitespace() {
                    let tid = systemd_channel_id(scope, target);
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &tid,
                        &normalize_systemd_unit(target),
                        &format!("systemd {key} {target}"),
                        EdgeKind::Imports,
                        key,
                    );
                }
            }
            "After" | "Before" | "Conflicts" => {
                for target in val.split_whitespace() {
                    let tid = systemd_channel_id(scope, target);
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &tid,
                        &normalize_systemd_unit(target),
                        &format!("systemd order {key} {target}"),
                        EdgeKind::Configures,
                        &format!("order {key}"),
                    );
                }
            }
            "Alias" => {
                for target in val.split_whitespace() {
                    let tid = systemd_channel_id(scope, target);
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &tid,
                        &normalize_systemd_unit(target),
                        &format!("systemd alias {target}"),
                        EdgeKind::Configures,
                        "alias",
                    );
                }
            }
            "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecStop" | "ExecStopPost"
            | "ExecReload" | "ExecCondition" => {
                let (argv0, script_arg, _) = extract_exec_targets(val, true, false, scope, home);
                if let Some(p) = argv0 {
                    out.abs_refs.push(AbsRef {
                        path: clean_ident(&p),
                        label: key.to_string(),
                        kind: EdgeKind::Calls,
                    });
                }
                if let Some(script) = script_arg {
                    out.abs_refs.push(AbsRef {
                        path: clean_ident(&script),
                        label: format!("{key} script"),
                        kind: EdgeKind::Calls,
                    });
                }
            }
            "EnvironmentFile" => {
                let unquoted = val.trim_matches('"').trim_matches('\'');
                let raw_p = unquoted.trim_start_matches('-').trim();
                let expanded = expand_percent_h(raw_p, scope, home);
                if expanded.starts_with('/') {
                    out.abs_refs.push(AbsRef {
                        path: clean_ident(&expanded),
                        label: "EnvironmentFile".to_string(),
                        kind: EdgeKind::ReadsWrites,
                    });
                }
            }
            "Environment" => {
                for tok in split_shell_words(val) {
                    if let Some((var_name, _)) = tok.split_once('=') {
                        let var_name = var_name.trim();
                        if !var_name.is_empty()
                            && var_name
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            EmitCtx {
                                out: &mut out,
                                seen: &mut seen,
                                file_id: &file_id,
                            }
                            .local(
                                (rel_path, file_hash, subsystem, "systemd_unit"),
                                &format!("env:{var_name}"),
                                &format!("systemd env {var_name}"),
                                EdgeKind::ReadsWrites,
                                line_no,
                            );
                        }
                    }
                }
            }
            "Unit" if matches!(current_section.as_str(), "Timer" | "Path") => {
                if let Some(first) = val.split_whitespace().next() {
                    explicit_activation_unit = Some(first.to_string());
                }
            }
            "Service" if current_section == "Socket" => {
                if let Some(first) = val.split_whitespace().next() {
                    explicit_activation_unit = Some(first.to_string());
                }
            }
            _ => {}
        }
    }

    if !is_dropin
        && let Some((stem, ext)) = own_unit.rsplit_once('.')
        && matches!(ext, "timer" | "socket" | "path")
    {
        let target = explicit_activation_unit.unwrap_or_else(|| format!("{stem}.service"));
        let tid = systemd_channel_id(scope, &target);
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &tid,
            &normalize_systemd_unit(&target),
            &format!("systemd activates {target}"),
            EdgeKind::Calls,
            "activates",
        );
    }

    out
}

fn parse_desktop_entry(
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let norm = normalize_path_separators(rel_path);
    let desktop_id = norm.rsplit('/').next().unwrap_or(&norm);
    let is_autostart = norm.contains("autostart/");

    let mut allowed_fields: Vec<String> = Vec::new();
    let mut dbus_activatable = false;
    let mut in_desktop_entry = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_desktop_entry = sec.trim() == "Desktop Entry";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }

        match key {
            "Name" | "Icon" | "StartupWMClass" | "Categories" | "Hidden" | "NoDisplay"
            | "NotShowIn" | "OnlyShowIn" => {
                let clean_v = clean_text(val);
                allowed_fields.push(format!("{key}={clean_v}"));
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .local(
                    (rel_path, file_hash, subsystem, "desktop_entry"),
                    key,
                    &format!("{key}={clean_v}"),
                    EdgeKind::Configures,
                    line_no,
                );
            }
            "Exec" | "TryExec" => {
                let (argv0, script_arg, flatpak_app) =
                    extract_exec_targets(val, false, true, None, None);
                if let Some(app) = flatpak_app {
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &format!("chan:sys:flatpak:{app}"),
                        &app,
                        &format!("flatpak run {app}"),
                        EdgeKind::Calls,
                        "flatpak run",
                    );
                } else {
                    if let Some(p) = argv0 {
                        out.abs_refs.push(AbsRef {
                            path: clean_ident(&p),
                            label: key.to_string(),
                            kind: EdgeKind::Calls,
                        });
                    }
                    if let Some(script) = script_arg {
                        out.abs_refs.push(AbsRef {
                            path: clean_ident(&script),
                            label: format!("{key} script"),
                            kind: EdgeKind::Calls,
                        });
                    }
                }
            }
            "MimeType" => {
                for mime in val
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .take(MAX_DESKTOP_MIME)
                {
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &format!("chan:sys:mime:{mime}"),
                        mime,
                        &format!("mime {mime}"),
                        EdgeKind::Configures,
                        "MimeType",
                    );
                }
            }
            "DBusActivatable" if val.eq_ignore_ascii_case("true") => {
                dbus_activatable = true;
            }
            _ => {}
        }
    }

    let sig = if allowed_fields.is_empty() {
        format!("desktop {desktop_id}")
    } else {
        allowed_fields.join("; ")
    };
    let label = if is_autostart {
        "autostart"
    } else {
        "desktop entry"
    };
    EmitCtx {
        out: &mut out,
        seen: &mut seen,
        file_id: &file_id,
    }
    .sys(
        &format!("chan:sys:desktop:{desktop_id}"),
        desktop_id,
        &sig,
        EdgeKind::Configures,
        label,
    );

    if dbus_activatable {
        let stem = desktop_id.strip_suffix(".desktop").unwrap_or(desktop_id);
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &format!("chan:sys:dbus:{stem}"),
            stem,
            &format!("dbus activatable {stem}"),
            EdgeKind::Calls,
            "DBusActivatable",
        );
    }

    out
}

fn parse_dbus_service(
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let norm = normalize_path_separators(rel_path);
    let scope = if norm.contains("system-services/") {
        "system"
    } else {
        "user"
    };

    let mut bus_name: Option<String> = None;
    let mut user_val: Option<String> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "Name" => {
                bus_name = Some(val.to_string());
            }
            "User" => {
                user_val = Some(val.to_string());
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .local(
                    (rel_path, file_hash, subsystem, "dbus_service"),
                    "User",
                    &format!("User={}", clean_text(val)),
                    EdgeKind::Configures,
                    line_no,
                );
            }
            "Exec" => {
                let (argv0, script_arg, _) = extract_exec_targets(val, false, false, None, None);
                if let Some(p) = argv0 {
                    out.abs_refs.push(AbsRef {
                        path: clean_ident(&p),
                        label: "Exec".to_string(),
                        kind: EdgeKind::Calls,
                    });
                }
                if let Some(script) = script_arg {
                    out.abs_refs.push(AbsRef {
                        path: clean_ident(&script),
                        label: "Exec script".to_string(),
                        kind: EdgeKind::Calls,
                    });
                }
            }
            "SystemdService" => {
                let tid = systemd_channel_id(Some(scope), val);
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &tid,
                    &normalize_systemd_unit(val),
                    &format!("dbus SystemdService {val}"),
                    EdgeKind::Calls,
                    "SystemdService",
                );
            }
            _ => {}
        }
    }

    if let Some(name) = bus_name {
        let sig = match user_val {
            Some(u) => format!("dbus {name} (User={u})"),
            None => format!("dbus {name}"),
        };
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &format!("chan:sys:dbus:{name}"),
            &name,
            &sig,
            EdgeKind::Configures,
            "dbus service",
        );
    }

    out
}

fn parse_keyfile(rel_path: &str, source: &str, file_hash: &str, subsystem: &str) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let norm = normalize_path_separators(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    let fl = fname.to_ascii_lowercase();

    let is_sysctl = norm.contains("sysctl.d/")
        || norm == "etc/sysctl.conf"
        || norm.ends_with("/etc/sysctl.conf");
    let is_dconf_db = norm.contains("etc/dconf/db/") && norm.contains(".d/");
    let is_mimeapps = fl == "mimeapps.list" || fl.ends_with("-mimeapps.list");
    let is_gschema_override = fl.ends_with(".gschema.override");

    let mut current_section: Option<String> = None;
    let mut sections_count = 0usize;
    let mut keys_count = 0usize;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let sec_name = sec.trim();
            if sec_name.is_empty() {
                continue;
            }
            current_section = Some(sec_name.to_string());
            if is_dconf_db {
                let dconf_path = format!("/{}/", sec_name.trim_matches('/'));
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &format!("chan:sys:dconf-path:{dconf_path}"),
                    &dconf_path,
                    &format!("dconf path {dconf_path}"),
                    EdgeKind::Configures,
                    "dconf section",
                );
            } else if is_gschema_override {
                let schema_id = sec_name.split(':').next().unwrap_or(sec_name).trim();
                if is_dotted_os_id(schema_id) {
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &format!("chan:sys:gsettings:{schema_id}"),
                        schema_id,
                        &format!("gschema override {schema_id}"),
                        EdgeKind::Configures,
                        "gschema override",
                    );
                }
            } else if !is_sysctl && !is_mimeapps && sections_count < MAX_KEYFILE_SECTIONS {
                sections_count += 1;
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .local(
                    (rel_path, file_hash, subsystem, "keyfile"),
                    sec_name,
                    &format!("section [{sec_name}]"),
                    EdgeKind::Configures,
                    line_no,
                );
            }
            continue;
        }

        // Check include directives (`include /path`, `Include /path`, `.include /path`)
        if let Some(inc_rest) = trimmed
            .strip_prefix("include ")
            .or_else(|| trimmed.strip_prefix("Include "))
            .or_else(|| trimmed.strip_prefix(".include "))
        {
            let inc_path = inc_rest.trim().trim_matches('"');
            if inc_path.starts_with('/') {
                out.abs_refs.push(AbsRef {
                    path: clean_ident(inc_path),
                    label: "include".to_string(),
                    kind: EdgeKind::ReadsWrites,
                });
            }
            continue;
        }

        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() {
            continue;
        }

        if is_sysctl {
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:sysctl:{key}"),
                key,
                &format!("sysctl {key} = {}", clean_text(val)),
                EdgeKind::Configures,
                "sysctl",
            );
            continue;
        }

        if is_dconf_db {
            if let Some(ref sec) = current_section {
                let dconf_key = format!("/{}/{}", sec.trim_matches('/'), key);
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &format!("chan:sys:dconf-key:{dconf_key}"),
                    &dconf_key,
                    &format!("dconf key {dconf_key}"),
                    EdgeKind::Configures,
                    "dconf key",
                );
            }
            continue;
        }

        if is_gschema_override {
            if let Some(ref sec) = current_section {
                let schema_id = sec.split(':').next().unwrap_or(sec).trim();
                if is_dotted_os_id(schema_id) && is_safe_os_token(key) {
                    let full = format!("{schema_id}/{key}");
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &format!("chan:sys:gsettings:{full}"),
                        &full,
                        &format!("gschema override key {full}"),
                        EdgeKind::Configures,
                        "gschema override key",
                    );
                }
            }
            continue;
        }

        if is_mimeapps {
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:mime:{key}"),
                key,
                &format!("mimeapps {key}"),
                EdgeKind::Configures,
                "mimeapps",
            );
            for desktop in val
                .split(';')
                .map(str::trim)
                .filter(|s| s.ends_with(".desktop"))
            {
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &format!("chan:sys:desktop:{desktop}"),
                    desktop,
                    &format!("mimeapps handler {desktop}"),
                    EdgeKind::Configures,
                    &format!("mime {key}"),
                );
            }
            continue;
        }

        if matches!(key, "include" | "Include" | ".include") {
            let inc_path = val.trim_matches('"');
            if inc_path.starts_with('/') {
                out.abs_refs.push(AbsRef {
                    path: clean_ident(inc_path),
                    label: "include".to_string(),
                    kind: EdgeKind::ReadsWrites,
                });
            }
            continue;
        }

        if keys_count < MAX_KEYFILE_KEYS {
            keys_count += 1;
            let qualified = match current_section {
                Some(ref sec) => format!("{sec}.{key}"),
                None => key.to_string(),
            };
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .local(
                (rel_path, file_hash, subsystem, "keyfile"),
                &qualified,
                &format!("key {qualified}"),
                EdgeKind::Configures,
                line_no,
            );
        }
    }

    out
}

fn parse_dconf_locks(rel_path: &str, source: &str) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");

    for raw_line in source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || !trimmed.starts_with('/') {
            continue;
        }
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &format!("chan:sys:dconf-key:{trimmed}"),
            trimmed,
            &format!("dconf lock {trimmed}"),
            EdgeKind::Configures,
            "dconf lock",
        );
        if let Some(slash) = trimmed.rfind('/')
            && slash > 0
        {
            let parent = &trimmed[..=slash];
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:dconf-path:{parent}"),
                parent,
                &format!("dconf lock parent {parent}"),
                EdgeKind::Configures,
                "dconf lock",
            );
        }
    }

    out
}

fn parse_dconf_profile(rel_path: &str, source: &str) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");

    for raw_line in source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(name) = trimmed.strip_prefix("user-db:") {
            let db = name.trim();
            if !db.is_empty() {
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &format!("chan:sys:dconf-db:user:{db}"),
                    &format!("user-db:{db}"),
                    &format!("dconf user-db:{db}"),
                    EdgeKind::Configures,
                    "dconf user-db",
                );
            }
        } else if let Some(name) = trimmed.strip_prefix("system-db:") {
            let db = name.trim();
            if !db.is_empty() {
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &format!("chan:sys:dconf-db:system:{db}"),
                    &format!("system-db:{db}"),
                    &format!("dconf system-db:{db}"),
                    EdgeKind::Configures,
                    "dconf system-db",
                );
            }
        }
    }

    out
}

fn parse_shell_vars(
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((var_name, _)) = body.split_once('=') else {
            continue;
        };
        let var_name = var_name.trim();
        if !var_name.is_empty()
            && var_name
                .as_bytes()
                .first()
                .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
            && var_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .local(
                (rel_path, file_hash, subsystem, "shell_vars"),
                var_name,
                &format!("env var {var_name}"),
                EdgeKind::Configures,
                line_no,
            );
        }
    }

    out
}

fn strip_css_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn parse_css(rel_path: &str, source: &str, file_hash: &str, subsystem: &str) -> ParsedConfig {
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_import, re_var, re_sel) = RE.get_or_init(|| {
        (
            Regex::new(r#"(?i)@import\s+(?:url\(\s*['"]?([^'")\s]+)['"]?\s*\)|['"]([^'"]+)['"])"#)
                .unwrap(),
            Regex::new(r"(--[A-Za-z0-9_-]+)\s*:").unwrap(),
            Regex::new(r"(?m)^([^{}@;][^{};]{0,120})\{").unwrap(),
        )
    });

    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let cleaned = strip_css_comments(source);

    for cap in re_import.captures_iter(&cleaned) {
        let target = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        let target_low = target.to_ascii_lowercase();
        if target.is_empty()
            || target_low.starts_with("http://")
            || target_low.starts_with("https://")
        {
            continue;
        }
        if target.starts_with('/') {
            out.abs_refs.push(AbsRef {
                path: clean_ident(target),
                label: "@import".to_string(),
                kind: EdgeKind::ReadsWrites,
            });
        } else {
            out.file_refs
                .push((clean_ident(target), "@import".to_string()));
        }
    }

    for cap in re_var.captures_iter(&cleaned).take(MAX_CSS_CUSTOM_PROPS) {
        let prop = &cap[1];
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .local(
            (rel_path, file_hash, subsystem, "css"),
            prop,
            &format!("css var {prop}"),
            EdgeKind::Configures,
            1,
        );
    }

    let mut sel_count = 0usize;
    for cap in re_sel.captures_iter(&cleaned) {
        if sel_count >= MAX_CSS_SELECTORS {
            break;
        }
        let raw_sel = cap[1].trim();
        if raw_sel.is_empty() || raw_sel.starts_with('@') {
            continue;
        }
        sel_count += 1;
        let sel_clean = clean_text(raw_sel);
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .local(
            (rel_path, file_hash, subsystem, "css"),
            &sel_clean,
            &format!("css selector {sel_clean}"),
            EdgeKind::Configures,
            1,
        );
    }

    out
}

/// Strips XML comments (`<!-- ... -->`), CDATA (`<![CDATA[...]]>`), and DOCTYPE blocks
/// (`<!DOCTYPE ...>` including internal `[...]` entity subsets) in O(N) without ever expanding entities.
fn strip_xml_non_markup(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut i = 0;

    while i < n {
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = source[i + 4..].find("-->") {
                i = i + 4 + end + 3;
            } else {
                break;
            }
        } else if bytes[i..].starts_with(b"<![CDATA[") {
            if let Some(end) = source[i + 9..].find("]]>") {
                i = i + 9 + end + 3;
            } else {
                break;
            }
        } else if i + 9 <= n && bytes[i..i + 9].eq_ignore_ascii_case(b"<!DOCTYPE") {
            i += 9;
            let mut bracket_depth = 0usize;
            let mut quote: Option<u8> = None;
            while i < n {
                if let Some(q) = quote {
                    if bytes[i] == q {
                        quote = None;
                    }
                    i += 1;
                    continue;
                }
                if bytes[i..].starts_with(b"<!--") {
                    if let Some(end) = source[i + 4..].find("-->") {
                        i = i + 4 + end + 3;
                        continue;
                    } else {
                        i = n;
                        break;
                    }
                }
                match bytes[i] {
                    b'"' | b'\'' => quote = Some(bytes[i]),
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'>' if bracket_depth == 0 => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
        } else {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn parse_sys_xml(rel_path: &str, source: &str, _file_hash: &str, _subsystem: &str) -> ParsedConfig {
    static RE: OnceLock<(Regex, Regex, Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (re_schema, re_key, re_iface, re_own, re_dest, re_action, re_exec) = RE.get_or_init(|| {
        (
            Regex::new(r#"(?s)<schema\b([^>]*)>(.*?)</schema>"#).unwrap(),
            Regex::new(r#"(?s)<key\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>(.*?)</key>"#).unwrap(),
            Regex::new(r#"<interface\b[^>]*\bname\s*=\s*["']([^"']+)["']"#).unwrap(),
            Regex::new(r#"<(?:allow|deny)\b[^>]*\bown\s*=\s*["']([^"']+)["']"#).unwrap(),
            Regex::new(r#"<(?:allow|deny)\b[^>]*\bsend_destination\s*=\s*["']([^"']+)["']"#)
                .unwrap(),
            Regex::new(r#"<action\b[^>]*\bid\s*=\s*["']([^"']+)["']"#).unwrap(),
            Regex::new(
                r#"(?s)<annotate\b[^>]*\bkey\s*=\s*["']org\.freedesktop\.policykit\.exec\.path["'][^>]*>\s*([^<\s]+)\s*</annotate>"#,
            )
            .unwrap(),
        )
    });
    static RE_ATTR: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (re_id_attr, re_path_attr, re_summary, re_desc) = RE_ATTR.get_or_init(|| {
        (
            Regex::new(r#"\bid\s*=\s*["']([^"']+)["']"#).unwrap(),
            Regex::new(r#"\bpath\s*=\s*["']([^"']+)["']"#).unwrap(),
            Regex::new(r"(?s)<summary>([^<]*)</summary>").unwrap(),
            Regex::new(r"(?s)<description>([^<]*)</description>").unwrap(),
        )
    });

    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let norm = normalize_path_separators(rel_path);
    let stripped = strip_xml_non_markup(source);

    // 1. GSettings schemas
    if norm.ends_with(".gschema.xml") || stripped.contains("<schema ") {
        let mut total_keys = 0usize;
        for cap in re_schema.captures_iter(&stripped) {
            let attrs = &cap[1];
            let body = &cap[2];
            let Some(schema_id) = re_id_attr.captures(attrs).map(|c| c[1].to_string()) else {
                continue;
            };
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:gsettings:{schema_id}"),
                &schema_id,
                &format!("gschema {schema_id}"),
                EdgeKind::Configures,
                "gschema",
            );
            let schema_path = re_path_attr.captures(attrs).map(|c| c[1].to_string());
            if let Some(ref sp) = schema_path {
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &format!("chan:sys:dconf-path:{sp}"),
                    sp,
                    &format!("gschema path {sp}"),
                    EdgeKind::Configures,
                    "gschema path",
                );
            }
            for kcap in re_key.captures_iter(body) {
                if total_keys >= MAX_GSCHEMA_KEYS {
                    break;
                }
                total_keys += 1;
                let kname = &kcap[1];
                let kbody = &kcap[2];
                let doc = re_summary
                    .captures(kbody)
                    .or_else(|| re_desc.captures(kbody))
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().trim())
                    .unwrap_or("");
                if let Some(ref sp) = schema_path {
                    let full_key = format!("{}/{kname}", sp.trim_end_matches('/'));
                    let sig = if doc.is_empty() {
                        format!("gschema key {full_key}")
                    } else {
                        format!("gschema key {full_key}: {doc}")
                    };
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &format!("chan:sys:dconf-key:{full_key}"),
                        &full_key,
                        &sig,
                        EdgeKind::Configures,
                        "gschema key",
                    );
                } else {
                    let full_key = format!("{schema_id}/{kname}");
                    EmitCtx {
                        out: &mut out,
                        seen: &mut seen,
                        file_id: &file_id,
                    }
                    .sys(
                        &format!("chan:sys:gsettings:{full_key}"),
                        &full_key,
                        &format!("gschema key {full_key}"),
                        EdgeKind::Configures,
                        "gschema key",
                    );
                }
            }
        }
    }

    // 2. D-Bus policies & interfaces
    if norm.contains("dbus-1/system.d/")
        || norm.contains("dbus-1/interfaces/")
        || stripped.contains("<busconfig")
        || stripped.contains("<interface ")
    {
        for cap in re_iface.captures_iter(&stripped) {
            let name = &cap[1];
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:dbus:{name}"),
                name,
                &format!("dbus interface {name}"),
                EdgeKind::Configures,
                "dbus interface",
            );
        }
        for cap in re_own.captures_iter(&stripped) {
            let name = &cap[1];
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:dbus:{name}"),
                name,
                &format!("dbus own {name}"),
                EdgeKind::Configures,
                "dbus own",
            );
        }
        for cap in re_dest.captures_iter(&stripped) {
            let name = &cap[1];
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:dbus:{name}"),
                name,
                &format!("dbus send_destination {name}"),
                EdgeKind::Calls,
                "dbus send_destination",
            );
        }
    }

    // 3. Polkit actions
    if norm.contains("polkit-1/actions/")
        || norm.ends_with(".policy")
        || stripped.contains("<action ")
    {
        for cap in re_action.captures_iter(&stripped) {
            let id = &cap[1];
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &format!("chan:sys:polkit:{id}"),
                id,
                &format!("polkit action {id}"),
                EdgeKind::Configures,
                "polkit action",
            );
        }
        for cap in re_exec.captures_iter(&stripped) {
            let exec_path = cap[1].trim();
            if exec_path.starts_with('/') {
                out.abs_refs.push(AbsRef {
                    path: clean_ident(exec_path),
                    label: "polkit exec.path".to_string(),
                    kind: EdgeKind::Calls,
                });
            }
        }
    }

    out
}

fn parse_udev_rules(rel_path: &str, source: &str) -> ParsedConfig {
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (re_sys_wants, re_user_wants, re_run) = RE.get_or_init(|| {
        (
            Regex::new(r#"ENV\{SYSTEMD_WANTS\}\s*\+?=\s*"([^"]+)""#).unwrap(),
            Regex::new(r#"ENV\{SYSTEMD_USER_WANTS\}\s*\+?=\s*"([^"]+)""#).unwrap(),
            Regex::new(r#"RUN(?:\{[^}]+\})?\s*\+?=\s*"([^"]+)""#).unwrap(),
        )
    });

    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let mut rules_count = 0usize;

    for raw_line in source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if rules_count >= MAX_UDEV_RULES {
            break;
        }
        rules_count += 1;

        for cap in re_sys_wants.captures_iter(trimmed) {
            for unit in cap[1].split_whitespace() {
                let tid = systemd_channel_id(Some("system"), unit);
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &tid,
                    &normalize_systemd_unit(unit),
                    &format!("udev SYSTEMD_WANTS {unit}"),
                    EdgeKind::Calls,
                    "SYSTEMD_WANTS",
                );
            }
        }
        for cap in re_user_wants.captures_iter(trimmed) {
            for unit in cap[1].split_whitespace() {
                let tid = systemd_channel_id(Some("user"), unit);
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .sys(
                    &tid,
                    &normalize_systemd_unit(unit),
                    &format!("udev SYSTEMD_USER_WANTS {unit}"),
                    EdgeKind::Calls,
                    "SYSTEMD_USER_WANTS",
                );
            }
        }
        for cap in re_run.captures_iter(trimmed) {
            let (argv0, script_arg, _) = extract_exec_targets(&cap[1], false, false, None, None);
            if let Some(p) = argv0 {
                out.abs_refs.push(AbsRef {
                    path: clean_ident(&p),
                    label: "udev RUN".to_string(),
                    kind: EdgeKind::Calls,
                });
            }
            if let Some(script) = script_arg {
                out.abs_refs.push(AbsRef {
                    path: clean_ident(&script),
                    label: "udev RUN script".to_string(),
                    kind: EdgeKind::Calls,
                });
            }
        }
    }

    out
}

/// Parses a GNOME Shell extension `metadata.json` file using an explicit field allowlist.
pub fn parse_gnome_ext_metadata(
    rel_path: &str,
    source: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");

    let Ok(val) = serde_json::from_str::<serde_json::Value>(source) else {
        return out;
    };
    let Some(obj) = val.as_object() else {
        return out;
    };

    let mut summary_parts = Vec::new();
    for field in ["uuid", "name", "shell-version", "session-modes"] {
        if let Some(v) = obj.get(field) {
            let rendered = match v {
                serde_json::Value::String(s) => clean_text(s),
                serde_json::Value::Array(arr) => {
                    let items: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(clean_text))
                        .collect();
                    items.join(",")
                }
                _ => continue,
            };
            if !rendered.is_empty() {
                summary_parts.push(format!("{field}={rendered}"));
                EmitCtx {
                    out: &mut out,
                    seen: &mut seen,
                    file_id: &file_id,
                }
                .local(
                    (rel_path, file_hash, subsystem, "json"),
                    field,
                    &format!("{field}={rendered}"),
                    EdgeKind::Configures,
                    1,
                );
            }
        }
    }

    if let Some(uuid) = obj.get("uuid").and_then(|v| v.as_str()) {
        let sig = if summary_parts.is_empty() {
            format!("gnome-ext {uuid}")
        } else {
            summary_parts.join("; ")
        };
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &format!("chan:sys:gnome-ext:{uuid}"),
            uuid,
            &sig,
            EdgeKind::Configures,
            "gnome-shell extension",
        );
    }

    if let Some(schema) = obj.get("settings-schema").and_then(|v| v.as_str()) {
        EmitCtx {
            out: &mut out,
            seen: &mut seen,
            file_id: &file_id,
        }
        .sys(
            &format!("chan:sys:gsettings:{schema}"),
            schema,
            &format!("gnome-ext settings-schema {schema}"),
            EdgeKind::Configures,
            "settings-schema",
        );
    }

    out
}

/// Lexically resolves `target` relative to `rel_path`'s parent directory without touching the filesystem.
fn resolve_lexical_symlink(rel_path: &str, target: &str) -> String {
    let raw = if target.starts_with('/') {
        target.to_string()
    } else {
        let norm_rel = normalize_path_separators(rel_path);
        let parent = norm_rel
            .rfind('/')
            .map(|i| &norm_rel[..i])
            .unwrap_or("")
            .trim_start_matches('/');
        if parent.is_empty() {
            format!("/{target}")
        } else {
            format!("/{parent}/{target}")
        }
    };

    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Parses a symlink entry purely from its path and link target without following or reading targets.
pub fn parse_symlink_ref(
    rel_path: &str,
    target: &str,
    file_hash: &str,
    subsystem: &str,
) -> ParsedConfig {
    let mut out = ParsedConfig::default();
    let mut seen = HashSet::new();
    let file_id = format!("file:{rel_path}");
    let target = target.trim();
    let norm = normalize_path_separators(rel_path);
    let resolved = resolve_lexical_symlink(&norm, target);
    let sig = clean_text(&format!("→ {target}"));

    EmitCtx {
        out: &mut out,
        seen: &mut seen,
        file_id: &file_id,
    }
    .local(
        (rel_path, file_hash, subsystem, "symlink_ref"),
        "symlink",
        &sig,
        EdgeKind::Configures,
        1,
    );

    let scope = systemd_scope_of(&norm);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);

    if target.trim() == "/dev/null" || resolved == "/dev/null" {
        if let Some(sc) = scope {
            let tid = systemd_channel_id(Some(sc), fname);
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &tid,
                &normalize_systemd_unit(fname),
                &format!("masked {fname}"),
                EdgeKind::Configures,
                "masked",
            );
        } else {
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .local(
                (rel_path, file_hash, subsystem, "symlink_ref"),
                "masked",
                "masked -> /dev/null",
                EdgeKind::Configures,
                1,
            );
        }
        return out;
    }

    if let Some(parent_path) = norm.rfind('/').map(|i| &norm[..i]) {
        let parent_dir = parent_path.rsplit('/').next().unwrap_or(parent_path);
        let target_unit = parent_dir
            .strip_suffix(".wants")
            .or_else(|| parent_dir.strip_suffix(".requires"))
            .or_else(|| parent_dir.strip_suffix(".upholds"));
        if let Some(t_unit) = target_unit {
            let enabled_id = systemd_channel_id(scope, fname);
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &enabled_id,
                &normalize_systemd_unit(fname),
                &format!("enabled-by {parent_dir}"),
                EdgeKind::Imports,
                &format!("enabled-by {parent_dir}"),
            );
            let target_id = systemd_channel_id(scope, t_unit);
            EmitCtx {
                out: &mut out,
                seen: &mut seen,
                file_id: &file_id,
            }
            .sys(
                &target_id,
                &normalize_systemd_unit(t_unit),
                &format!("enables {fname}"),
                EdgeKind::Configures,
                &format!("enables {fname}"),
            );
            return out;
        }
    }

    out.abs_refs.push(AbsRef {
        path: clean_ident(&resolved),
        label: "symlink".to_string(),
        kind: EdgeKind::Configures,
    });
    out
}

fn is_safe_os_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 200
        && !tok.contains("..")
        && !tok.bytes().any(|b| {
            b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'$' | b'%'
                        | b'{'
                        | b'}'
                        | b'\''
                        | b'"'
                        | b'`'
                        | b';'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                )
        })
}

fn is_dotted_os_id(tok: &str) -> bool {
    is_safe_os_token(tok)
        && tok.bytes().filter(|&b| b == b'.').count() >= 2
        && tok.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_dconf_target(tok: &str) -> bool {
    tok.starts_with('/')
        && tok.len() >= 2
        && !tok.contains("//")
        && !tok.contains("..")
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

/// Extracts bounded heuristic `chan:sys:*` edges from scripts and GNOME Shell JS files.
/// Called ONLY in `VfsMode::OsProfile` so ordinary code repositories are never polluted.
pub fn extract_os_script_channels(
    rel_path: &str,
    lang: CodeLang,
    source: &str,
) -> (Vec<NodeRecord>, Vec<EdgeRecord>) {
    if !matches!(
        lang,
        CodeLang::Bash | CodeLang::Python | CodeLang::JavaScript
    ) {
        return (Vec::new(), Vec::new());
    }

    let file_id = format!("file:{rel_path}");
    let mut seen: HashSet<String> = HashSet::new();
    let mut nodes: Vec<NodeRecord> = Vec::new();
    let mut edges: Vec<EdgeRecord> = Vec::new();

    let mut emit = |chan_id: String, display_name: &str, sig: &str, label: &str| {
        if seen.len() >= MAX_SCRIPT_OS_CHANNELS {
            return;
        }
        let clean_id = clean_ident(&chan_id);
        if clean_id.is_empty() || !seen.insert(clean_id.clone()) {
            return;
        }
        let clean_name = clean_ident(display_name);
        let tail = clean_id.strip_prefix("chan:sys:").unwrap_or(&clean_id);
        let mut n = NodeRecord::simple(
            &clean_id,
            NodeKind::DataChannel,
            &clean_name,
            format!("channel/sys/{tail}"),
            "channel",
            "",
            0.85,
            "channel/sys",
        );
        n.signature = clean_text(sig);
        nodes.push(n);
        edges.push(EdgeRecord::new(
            &file_id,
            clean_id,
            EdgeKind::Configures,
            Confidence::HeuristicName,
            clean_text(label),
        ));
    };

    match lang {
        CodeLang::Bash | CodeLang::Python => {
            static RE_DBUS_DEST: OnceLock<Regex> = OnceLock::new();
            static RE_BUSCTL_CALL: OnceLock<Regex> = OnceLock::new();
            static RE_SYSTEMCTL_LINE: OnceLock<Regex> = OnceLock::new();
            static RE_UNIT: OnceLock<Regex> = OnceLock::new();
            static RE_GSETTINGS: OnceLock<Regex> = OnceLock::new();
            static RE_DCONF: OnceLock<Regex> = OnceLock::new();
            static RE_FLATPAK: OnceLock<Regex> = OnceLock::new();

            let re_dbus_dest = RE_DBUS_DEST.get_or_init(|| {
                Regex::new(
                    r#"(?:gdbus|busctl)[^\n;]*?--dest(?:=|\s+)(?:['"]?)([A-Za-z][A-Za-z0-9_.-]+)"#,
                )
                .unwrap()
            });
            let re_busctl_call = RE_BUSCTL_CALL.get_or_init(|| {
                Regex::new(r#"busctl[^\n;]*?\b(?:call|introspect|monitor|tree|get-property|set-property)(?:\s+|['"]\s*,\s*['"])([A-Za-z][A-Za-z0-9_.-]+)"#)
                    .unwrap()
            });
            let re_systemctl_line = RE_SYSTEMCTL_LINE
                .get_or_init(|| Regex::new(r#"\bsystemctl\b([^\n;|&\]]*)"#).unwrap());
            let re_unit = RE_UNIT.get_or_init(|| {
                Regex::new(
                    r#"([A-Za-z0-9@._:\\-]+\.(?:service|timer|socket|target|mount|path|slice))"#,
                )
                .unwrap()
            });
            let re_gsettings = RE_GSETTINGS.get_or_init(|| {
                Regex::new(r#"\bgsettings(?:[ \t]+['"]?|['"]\s*,\s*['"])(get|set|reset|reset-recursively|describe|list-keys|list-recursively|writable|range)(?:[ \t]+['"]?|['"]\s*,\s*['"])([A-Za-z][A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+)(?:(?:[ \t]+['"]?|['"]\s*,\s*['"])([A-Za-z0-9][A-Za-z0-9_.-]*))?"#)
                    .unwrap()
            });
            let re_dconf = RE_DCONF.get_or_init(|| {
                Regex::new(r#"\bdconf(?:[ \t]+['"]?|['"]\s*,\s*['"])(?:read|write|reset|list|watch|dump|load)(?:[ \t]+-f)?(?:[ \t]+['"]?|['"]\s*,\s*['"])(/[A-Za-z0-9_./-]+)"#)
                    .unwrap()
            });
            let re_flatpak = RE_FLATPAK.get_or_init(|| {
                Regex::new(r#"\bflatpak(?:[ \t]+['"]?|['"]\s*,\s*['"])run(?:[ \t]+--?[A-Za-z0-9_=.-]+)*(?:[ \t]+['"]?|['"]\s*,\s*['"])([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){2,})"#)
                    .unwrap()
            });

            for cap in re_dbus_dest
                .captures_iter(source)
                .chain(re_busctl_call.captures_iter(source))
            {
                let bus = &cap[1];
                if is_dotted_os_id(bus) {
                    emit(
                        format!("chan:sys:dbus:{bus}"),
                        bus,
                        &format!("dbus call {bus}"),
                        "script dbus",
                    );
                }
            }
            for line_cap in re_systemctl_line.captures_iter(source) {
                let args = &line_cap[1];
                let scope = if args.contains("--user") {
                    "user"
                } else {
                    "system"
                };
                for ucap in re_unit.captures_iter(args) {
                    let m = ucap.get(1).unwrap();
                    let raw_u = m.as_str();
                    if raw_u.starts_with('-') || !is_safe_os_token(raw_u) {
                        continue;
                    }
                    // Reject shell/systemd placeholder expansions immediately before the match (e.g. "$VAR.service", "${VAR}.service", "%i.service").
                    let prefix = &args[..m.start()];
                    if prefix.ends_with('$') || prefix.ends_with('%') || prefix.ends_with('}') {
                        continue;
                    }
                    let norm_u = normalize_systemd_unit(raw_u);
                    emit(
                        format!("chan:sys:systemd:{scope}:{norm_u}"),
                        &norm_u,
                        &format!("systemctl {scope} {norm_u}"),
                        "script systemctl",
                    );
                }
            }
            for cap in re_gsettings.captures_iter(source) {
                let subcmd = &cap[1];
                let schema = &cap[2];
                if !is_dotted_os_id(schema) {
                    continue;
                }
                emit(
                    format!("chan:sys:gsettings:{schema}"),
                    schema,
                    &format!("gsettings {schema}"),
                    "script gsettings",
                );
                let takes_key = matches!(
                    subcmd,
                    "get" | "set" | "reset" | "describe" | "writable" | "range"
                );
                if takes_key && let Some(km) = cap.get(3) {
                    let key = km.as_str();
                    if is_safe_os_token(key) && !key.starts_with('-') {
                        let full = format!("{schema}/{key}");
                        emit(
                            format!("chan:sys:gsettings:{full}"),
                            &full,
                            &format!("gsettings {full}"),
                            "script gsettings key",
                        );
                    }
                }
            }
            for cap in re_dconf.captures_iter(source) {
                let target = &cap[1];
                if !is_dconf_target(target) {
                    continue;
                }
                if target.ends_with('/') {
                    emit(
                        format!("chan:sys:dconf-path:{target}"),
                        target,
                        &format!("dconf path {target}"),
                        "script dconf path",
                    );
                } else {
                    emit(
                        format!("chan:sys:dconf-key:{target}"),
                        target,
                        &format!("dconf key {target}"),
                        "script dconf key",
                    );
                }
            }
            for cap in re_flatpak.captures_iter(source) {
                let app = &cap[1];
                if is_dotted_os_id(app) {
                    emit(
                        format!("chan:sys:flatpak:{app}"),
                        app,
                        &format!("flatpak run {app}"),
                        "script flatpak",
                    );
                }
            }
        }
        CodeLang::JavaScript => {
            static RE_JS_GSETTINGS: OnceLock<Regex> = OnceLock::new();
            static RE_JS_DBUS: OnceLock<Regex> = OnceLock::new();

            let re_gs = RE_JS_GSETTINGS.get_or_init(|| {
                Regex::new(r#"(?:new\s+Gio\.Settings\s*\(\s*\{\s*schema(?:_id)?\s*:\s*|new\s+Gio\.Settings\s*\(\s*|this\.getSettings\s*\(\s*)['"]([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){2,})['"]"#)
                    .unwrap()
            });
            let re_dbus = RE_JS_DBUS.get_or_init(|| {
                Regex::new(r#"['"]((?:org\.gnome|org\.freedesktop)\.[A-Za-z0-9_.-]+)['"]"#).unwrap()
            });

            let mut seen_schemas: HashSet<String> = HashSet::new();
            for cap in re_gs.captures_iter(source) {
                let schema = &cap[1];
                if is_dotted_os_id(schema) {
                    seen_schemas.insert(schema.to_string());
                    emit(
                        format!("chan:sys:gsettings:{schema}"),
                        schema,
                        &format!("gsettings {schema}"),
                        "js gsettings",
                    );
                }
            }
            if source.contains("Gio.DBus")
                || source.contains("DBusProxy")
                || source.contains("makeProxyWrapper")
            {
                for cap in re_dbus.captures_iter(source) {
                    let bus = &cap[1];
                    if is_dotted_os_id(bus) && !seen_schemas.contains(bus) {
                        emit(
                            format!("chan:sys:dbus:{bus}"),
                            bus,
                            &format!("dbus {bus}"),
                            "js dbus",
                        );
                    }
                }
            }
        }
        _ => {}
    }

    (nodes, edges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn systemd_unit_emits_directive_edges_and_argv0_only() {
        let src = r#"[Unit]
Description=My Service
Wants=network-online.target
After=network-online.target
Alias=myalias.service

[Service]
Environment="API_KEY=SUPER_SECRET_VALUE_999" NORMAL_VAR=another_secret
EnvironmentFile=-/etc/default/myservice
ExecStart=+/usr/bin/env FOO=bar /usr/local/bin/mytool --token=TOP_SECRET_TOKEN_123
ExecStartPost=-/usr/bin/python3 /usr/local/lib/helper.py --password=HUNTER2

[Install]
WantedBy=multi-user.target
"#;
        let parsed = parse_os_config(
            ConfigLang::SystemdUnit,
            "etc/systemd/system/myservice.service",
            src,
            "h1",
            "etc/systemd",
            None,
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:network-online.target"
                && e.kind == EdgeKind::Imports
        }));
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:network-online.target"
                && e.kind == EdgeKind::Configures
                && e.metadata == "order After"
        }));
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:multi-user.target" && e.kind == EdgeKind::Imports
        }));
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/usr/local/bin/mytool" && r.kind == EdgeKind::Calls })
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/usr/bin/python3" && r.kind == EdgeKind::Calls })
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/usr/local/lib/helper.py" && r.kind == EdgeKind::Calls })
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/etc/default/myservice" && r.kind == EdgeKind::ReadsWrites })
        );
        assert!(parsed.nodes.iter().any(|n| n.name == "env:API_KEY"));

        // Verify NO secret appears anywhere in nodes, edges, or abs_refs
        for secret in [
            "SUPER_SECRET_VALUE_999",
            "another_secret",
            "TOP_SECRET_TOKEN_123",
            "HUNTER2",
        ] {
            assert!(
                !parsed.nodes.iter().any(|n| n.id.contains(secret)
                    || n.name.contains(secret)
                    || n.signature.contains(secret)),
                "secret leaked into node: {secret}"
            );
            assert!(
                !parsed
                    .edges
                    .iter()
                    .any(|e| e.dst_id.contains(secret) || e.metadata.contains(secret)),
                "secret leaked into edge: {secret}"
            );
            assert!(
                !parsed
                    .abs_refs
                    .iter()
                    .any(|r| r.path.contains(secret) || r.label.contains(secret)),
                "secret leaked into abs_ref: {secret}"
            );
        }
    }

    #[test]
    fn systemd_dropins_attach_to_parent_unit_channel() {
        let parsed = parse_os_config(
            ConfigLang::SystemdUnit,
            "etc/systemd/system/sshd.service.d/override.conf",
            "[Service]\nExecStart=/usr/sbin/sshd -D\n",
            "h1",
            "etc/systemd",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:sshd.service")
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:sshd.service" && e.metadata == "systemd drop-in"
        }));
    }

    #[test]
    fn systemd_timer_socket_path_implicit_activation() {
        let timer = parse_os_config(
            ConfigLang::SystemdUnit,
            "usr/lib/systemd/system/backup.timer",
            "[Timer]\nOnCalendar=daily\n",
            "h1",
            "usr/lib/systemd",
            None,
        );
        assert!(timer.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:backup.service" && e.kind == EdgeKind::Calls
        }));

        let socket = parse_os_config(
            ConfigLang::SystemdUnit,
            "usr/lib/systemd/system/app.socket",
            "[Socket]\nListenStream=8080\nService=custom-app.service\n",
            "h1",
            "usr/lib/systemd",
            None,
        );
        assert!(socket.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:custom-app.service" && e.kind == EdgeKind::Calls
        }));
    }

    #[test]
    fn systemd_template_instance_maps_to_template_channel() {
        let parsed = parse_os_config(
            ConfigLang::SystemdUnit,
            "etc/systemd/system/getty@tty1.service",
            "[Unit]\nWants=foo@bar.service\n",
            "h1",
            "etc/systemd",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:getty@.service")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:foo@.service")
        );
    }

    #[test]
    fn systemd_percent_h_expanded_only_in_user_scopes() {
        let src =
            "[Service]\nExecStart=%h/.local/bin/agent\nEnvironmentFile=%h/.config/agent.env\n";
        let user = parse_os_config(
            ConfigLang::SystemdUnit,
            "home/alice/.config/systemd/user/agent.service",
            src,
            "h1",
            "home/alice",
            Some("/home/alice"),
        );
        assert!(
            user.abs_refs
                .iter()
                .any(|r| r.path == "/home/alice/.local/bin/agent")
        );
        assert!(
            user.abs_refs
                .iter()
                .any(|r| r.path == "/home/alice/.config/agent.env")
        );

        let sys = parse_os_config(
            ConfigLang::SystemdUnit,
            "etc/systemd/system/agent.service",
            src,
            "h1",
            "etc/systemd",
            Some("/home/alice"),
        );
        assert!(sys.abs_refs.is_empty());
    }

    #[test]
    fn systemd_system_and_user_channels_do_not_collide() {
        let sys = parse_os_config(
            ConfigLang::SystemdUnit,
            "usr/lib/systemd/system/syncthing.service",
            "[Unit]\nDescription=System\n",
            "h1",
            "usr",
            None,
        );
        let usr = parse_os_config(
            ConfigLang::SystemdUnit,
            "usr/lib/systemd/user/syncthing.service",
            "[Unit]\nDescription=User\n",
            "h2",
            "usr",
            None,
        );
        assert!(
            sys.nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:syncthing.service")
        );
        assert!(
            usr.nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:user:syncthing.service")
        );
    }

    #[test]
    fn desktop_entry_extracts_allowed_fields_strips_field_codes_and_env_prefix() {
        let src = r#"[Desktop Entry]
Name=MyApp
Icon=myapp-icon
Categories=Utility;Development;
X-Custom-Secret=DO_NOT_STORE_ME
Exec=env FOO=1 /usr/bin/myapp %U --flag
MimeType=text/plain;application/json;
DBusActivatable=true
"#;
        let parsed = parse_os_config(
            ConfigLang::DesktopEntry,
            "usr/share/applications/org.example.MyApp.desktop",
            src,
            "h1",
            "usr/share",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:desktop:org.example.MyApp.desktop")
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| r.path == "/usr/bin/myapp" && r.kind == EdgeKind::Calls)
        );
        assert!(
            parsed
                .edges
                .iter()
                .any(|e| e.dst_id == "chan:sys:mime:text/plain")
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:dbus:org.example.MyApp" && e.kind == EdgeKind::Calls
        }));
        assert!(
            !parsed
                .nodes
                .iter()
                .any(|n| n.signature.contains("DO_NOT_STORE_ME"))
        );

        // Flatpak run support
        let fp = parse_os_config(
            ConfigLang::DesktopEntry,
            "usr/share/applications/firefox.desktop",
            "[Desktop Entry]\nName=Firefox\nExec=flatpak run org.mozilla.firefox %u\n",
            "h2",
            "usr/share",
            None,
        );
        assert!(fp.edges.iter().any(|e| {
            e.dst_id == "chan:sys:flatpak:org.mozilla.firefox" && e.kind == EdgeKind::Calls
        }));
    }

    #[test]
    fn autostart_hidden_override_shares_channel_with_etc_xdg() {
        let sys = parse_os_config(
            ConfigLang::DesktopEntry,
            "etc/xdg/autostart/tracker.desktop",
            "[Desktop Entry]\nName=Tracker\nExec=/usr/libexec/tracker\n",
            "h1",
            "etc",
            None,
        );
        let usr = parse_os_config(
            ConfigLang::DesktopEntry,
            "home/alice/.config/autostart/tracker.desktop",
            "[Desktop Entry]\nHidden=true\n",
            "h2",
            "home",
            None,
        );
        assert!(sys.edges.iter().any(|e| {
            e.dst_id == "chan:sys:desktop:tracker.desktop" && e.metadata == "autostart"
        }));
        assert!(usr.edges.iter().any(|e| {
            e.dst_id == "chan:sys:desktop:tracker.desktop" && e.metadata == "autostart"
        }));
    }

    #[test]
    fn keyfile_emits_sections_and_key_names_never_values() {
        let src = "[General]\nPassword=MY_SUPER_SECRET_PW\ninclude /etc/myapp/extra.conf\n";
        let parsed = parse_os_config(
            ConfigLang::KeyFile,
            "etc/myapp/app.conf",
            src,
            "h1",
            "etc",
            None,
        );
        assert!(parsed.nodes.iter().any(|n| n.name == "General"));
        assert!(parsed.nodes.iter().any(|n| n.name == "General.Password"));
        assert!(
            !parsed
                .nodes
                .iter()
                .any(|n| n.signature.contains("MY_SUPER_SECRET_PW"))
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/etc/myapp/extra.conf" && r.kind == EdgeKind::ReadsWrites })
        );
    }

    #[test]
    fn sysctl_keys_bridge_usr_lib_and_etc_overrides() {
        let a = parse_os_config(
            ConfigLang::KeyFile,
            "usr/lib/sysctl.d/50-default.conf",
            "vm.swappiness = 60\n",
            "h1",
            "usr",
            None,
        );
        let b = parse_os_config(
            ConfigLang::KeyFile,
            "etc/sysctl.d/99-override.conf",
            "vm.swappiness = 10\n",
            "h2",
            "etc",
            None,
        );
        assert!(
            a.nodes
                .iter()
                .any(|n| n.id == "chan:sys:sysctl:vm.swappiness")
        );
        assert!(
            b.nodes
                .iter()
                .any(|n| n.id == "chan:sys:sysctl:vm.swappiness")
        );
    }

    #[test]
    fn dconf_keyfile_sections_and_locks_bridge_to_gschema_keys() {
        let db = parse_os_config(
            ConfigLang::KeyFile,
            "etc/dconf/db/local.d/00-lockdown",
            "[org/gnome/desktop/lockdown]\ndisable-save-to-disk=true\n",
            "h1",
            "etc",
            None,
        );
        assert!(
            db.nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-path:/org/gnome/desktop/lockdown/")
        );
        assert!(db.nodes.iter().any(|n| {
            n.id == "chan:sys:dconf-key:/org/gnome/desktop/lockdown/disable-save-to-disk"
        }));

        let locks = parse_os_config(
            ConfigLang::DconfLocks,
            "etc/dconf/db/local.d/locks/00-lockdown",
            "# lock it\n/org/gnome/desktop/lockdown/disable-save-to-disk\n",
            "h2",
            "etc",
            None,
        );
        assert!(locks.edges.iter().any(|e| {
            e.dst_id == "chan:sys:dconf-key:/org/gnome/desktop/lockdown/disable-save-to-disk"
                && e.metadata == "dconf lock"
        }));
        assert!(locks.edges.iter().any(|e| {
            e.dst_id == "chan:sys:dconf-path:/org/gnome/desktop/lockdown/"
                && e.metadata == "dconf lock"
        }));
    }

    #[test]
    fn dconf_profile_emits_db_channels_only() {
        let parsed = parse_os_config(
            ConfigLang::DconfProfile,
            "etc/dconf/profile/user",
            "user-db:user\nsystem-db:local\n",
            "h1",
            "etc",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-db:user:user")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-db:system:local")
        );
        assert_eq!(parsed.nodes.len(), 2);
    }

    #[test]
    fn mimeapps_list_bridges_mime_types_and_desktop_ids() {
        let src = "[Default Applications]\ntext/html=firefox.desktop;chromium.desktop;\n";
        let parsed = parse_os_config(
            ConfigLang::KeyFile,
            "home/alice/.config/mimeapps.list",
            src,
            "h1",
            "home",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:mime:text/html")
        );
        assert!(
            parsed
                .edges
                .iter()
                .any(|e| e.dst_id == "chan:sys:desktop:firefox.desktop")
        );
        assert!(
            parsed
                .edges
                .iter()
                .any(|e| e.dst_id == "chan:sys:desktop:chromium.desktop")
        );
    }

    #[test]
    fn shellvars_emit_names_only() {
        let src = "export MY_TOKEN=SECRET_XYZ_999\nEDITOR=vim\n";
        let parsed = parse_os_config(
            ConfigLang::ShellVars,
            "etc/environment",
            src,
            "h1",
            "etc",
            None,
        );
        assert!(parsed.nodes.iter().any(|n| n.name == "MY_TOKEN"));
        assert!(parsed.nodes.iter().any(|n| n.name == "EDITOR"));
        assert!(
            !parsed
                .nodes
                .iter()
                .any(|n| n.signature.contains("SECRET_XYZ_999"))
        );
    }

    #[test]
    fn css_selectors_custom_props_and_imports_capped() {
        let mut src = String::from(
            "@import url(\"/etc/gtk/base.css\");\n@import \"local.css\";\n:root { --accent-color: #fff; }\n",
        );
        for i in 0..250 {
            src.push_str(&format!(".cls-{i} {{ color: red; }}\n"));
        }
        let parsed = parse_os_config(
            ConfigLang::Css,
            "home/alice/.config/gtk-4.0/gtk.css",
            &src,
            "h1",
            "home",
            None,
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| r.path == "/etc/gtk/base.css")
        );
        assert!(parsed.file_refs.iter().any(|(p, _)| p == "local.css"));
        assert!(parsed.nodes.iter().any(|n| n.name == "--accent-color"));
        // 1 custom prop + at most 200 selectors
        assert_eq!(parsed.nodes.len(), 201);
    }

    #[test]
    fn gschema_ids_paths_and_keys_capped() {
        let mut src = String::from(
            r#"<schemalist><schema id="org.gnome.desktop.lockdown" path="/org/gnome/desktop/lockdown/">"#,
        );
        for i in 0..300 {
            src.push_str(&format!(
                r#"<key name="k{i}" type="b"><summary>Key {i}</summary></key>"#
            ));
        }
        src.push_str("</schema></schemalist>");
        let parsed = parse_os_config(
            ConfigLang::SysXml,
            "usr/share/glib-2.0/schemas/org.gnome.desktop.lockdown.gschema.xml",
            &src,
            "h1",
            "usr",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.lockdown")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-path:/org/gnome/desktop/lockdown/")
        );
        let key_nodes = parsed
            .nodes
            .iter()
            .filter(|n| n.id.starts_with("chan:sys:dconf-key:"))
            .count();
        assert_eq!(key_nodes, MAX_GSCHEMA_KEYS);
    }

    #[test]
    fn dbus_policy_own_and_send_destination() {
        let src = r#"<busconfig>
  <policy user="root">
    <allow own="org.freedesktop.UDisks2"/>
    <allow send_destination="org.freedesktop.PolicyKit1"/>
  </policy>
</busconfig>"#;
        let parsed = parse_os_config(
            ConfigLang::SysXml,
            "usr/share/dbus-1/system.d/org.freedesktop.UDisks2.conf",
            src,
            "h1",
            "usr",
            None,
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:dbus:org.freedesktop.UDisks2" && e.kind == EdgeKind::Configures
        }));
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:dbus:org.freedesktop.PolicyKit1" && e.kind == EdgeKind::Calls
        }));
    }

    #[test]
    fn polkit_policy_actions_and_exec_path() {
        let src = r#"<policyconfig>
  <action id="org.example.admin.run">
    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/example-admin</annotate>
  </action>
</policyconfig>"#;
        let parsed = parse_os_config(
            ConfigLang::SysXml,
            "usr/share/polkit-1/actions/org.example.admin.policy",
            src,
            "h1",
            "usr",
            None,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:polkit:org.example.admin.run")
        );
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/usr/bin/example-admin" && r.kind == EdgeKind::Calls })
        );
    }

    #[test]
    fn xml_scanner_ignores_comments_cdata_doctype_and_never_expands_entities() {
        let billion_laughs = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
 <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
 <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
 <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
 <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
 <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<policyconfig>
  <!-- <action id="fake.comment.action"/> -->
  <![CDATA[<action id="fake.cdata.action"/>]]>
  <action id="real.action"><description>Configuración español — ñ</description>&lol9;</action>
</policyconfig>"#;

        let t0 = Instant::now();
        let parsed = parse_os_config(
            ConfigLang::SysXml,
            "usr/share/polkit-1/actions/test.policy",
            billion_laughs,
            "h1",
            "usr",
            None,
        );
        assert!(
            t0.elapsed().as_millis() < 50,
            "XML scanner took too long: {:?}",
            t0.elapsed()
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:polkit:real.action")
        );
        assert!(
            !parsed
                .nodes
                .iter()
                .any(|n| n.id.contains("fake.comment.action"))
        );
        assert!(
            !parsed
                .nodes
                .iter()
                .any(|n| n.id.contains("fake.cdata.action"))
        );
    }

    #[test]
    fn udev_rules_systemd_wants_and_run_argv0() {
        let src = r#"ACTION=="add", SUBSYSTEM=="usb", ENV{SYSTEMD_WANTS}+="usb-sync.service", ENV{SYSTEMD_USER_WANTS}+="user-sync.service", RUN+="/usr/local/bin/on-usb --arg=secret"
"#;
        let parsed = parse_os_config(
            ConfigLang::UdevRules,
            "usr/lib/udev/rules.d/99-usb.rules",
            src,
            "h1",
            "usr",
            None,
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:usb-sync.service" && e.kind == EdgeKind::Calls
        }));
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:user:user-sync.service" && e.kind == EdgeKind::Calls
        }));
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/usr/local/bin/on-usb" && r.kind == EdgeKind::Calls })
        );
        assert!(!parsed.abs_refs.iter().any(|r| r.path.contains("secret")));
    }

    #[test]
    fn gnome_extension_metadata_links_uuid_schema_and_session_modes() {
        let src = r#"{
  "uuid": "dash-to-dock@micxgx.gmail.com",
  "name": "Dash to Dock",
  "settings-schema": "org.gnome.shell.extensions.dash-to-dock",
  "shell-version": ["46", "47"],
  "session-modes": ["user", "unlock-dialog"],
  "x-secret": "SHOULD_NOT_BE_INDEXED"
}"#;
        let parsed = parse_gnome_ext_metadata(
            "home/alice/.local/share/gnome-shell/extensions/dash-to-dock/metadata.json",
            src,
            "h1",
            "home",
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| { n.id == "chan:sys:gnome-ext:dash-to-dock@micxgx.gmail.com" })
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:gsettings:org.gnome.shell.extensions.dash-to-dock"
                && e.kind == EdgeKind::Configures
        }));
        assert!(parsed.nodes.iter().any(|n| n.name == "session-modes"));
        assert!(
            !parsed
                .nodes
                .iter()
                .any(|n| n.signature.contains("SHOULD_NOT_BE_INDEXED"))
        );
    }

    #[test]
    fn wants_symlinks_become_enablement_edges_without_reading_targets() {
        let parsed = parse_symlink_ref(
            "etc/systemd/system/multi-user.target.wants/sshd.service",
            "/usr/lib/systemd/system/sshd.service",
            "h1",
            "etc",
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:sshd.service"
                && e.kind == EdgeKind::Imports
                && e.metadata == "enabled-by multi-user.target.wants"
        }));
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:multi-user.target"
                && e.kind == EdgeKind::Configures
        }));
    }

    #[test]
    fn dev_null_symlink_marks_unit_masked() {
        let parsed = parse_symlink_ref(
            "etc/systemd/system/bluetooth.service",
            "/dev/null",
            "h1",
            "etc",
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:bluetooth.service"
                && e.kind == EdgeKind::Configures
                && e.metadata == "masked"
        }));
    }

    #[test]
    fn relative_symlink_resolves_lexically_without_following() {
        let parsed = parse_symlink_ref("etc/myapp/current.conf", "../other/real.conf", "h1", "etc");
        assert!(
            parsed
                .abs_refs
                .iter()
                .any(|r| { r.path == "/etc/other/real.conf" && r.kind == EdgeKind::Configures })
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.signature == "→ ../other/real.conf")
        );
    }

    #[test]
    fn parses_gschema_override_without_raw_values() {
        let secret = "sk_live_should_never_appear_123456";
        let src = format!(
            "[org.gnome.desktop.interface:GNOME]\ncolor-scheme='prefer-dark'\napi-token='{secret}'\n"
        );
        let parsed = parse_keyfile(
            "usr/share/glib-2.0/schemas/10_fedora.gschema.override",
            &src,
            "h1",
            "usr",
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.interface")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.interface/color-scheme")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.interface/api-token")
        );
        for n in &parsed.nodes {
            assert!(!n.signature.contains(secret));
            assert!(!n.signature.contains("prefer-dark"));
        }
    }

    #[test]
    fn extracts_os_script_channels_for_bash_python_and_js() {
        let sh = r#"
#!/bin/bash
gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell
gdbus call --session --dest org.gnome.ScreenSaver --object-path /org/gnome/ScreenSaver
systemctl --user restart wireplumber.service
systemctl enable "$DYNAMIC_UNIT.service"
gsettings set org.gnome.desktop.interface color-scheme 'prefer-dark'
dconf read /org/gnome/shell/enabled-extensions
dconf dump /org/gnome/shell/
flatpak run org.mozilla.firefox
"#;
        let (sn, se) = extract_os_script_channels("home/u/.local/bin/lock.sh", CodeLang::Bash, sh);
        assert!(sn.iter().any(|n| n.id == "chan:sys:dbus:org.gnome.Shell"));
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:dbus:org.gnome.ScreenSaver")
        );
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:systemd:user:wireplumber.service")
        );
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.interface")
        );
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.interface/color-scheme")
        );
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:dconf-key:/org/gnome/shell/enabled-extensions")
        );
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:dconf-path:/org/gnome/shell/")
        );
        assert!(
            sn.iter()
                .any(|n| n.id == "chan:sys:flatpak:org.mozilla.firefox")
        );
        assert!(!sn.iter().any(|n| n.id.contains("DYNAMIC_UNIT")));
        assert!(se.iter().all(|e| e.confidence == Confidence::HeuristicName));

        let py =
            r#"subprocess.run(["gsettings", "set", "org.gnome.Ptyxis", "font-name", "secret"])"#;
        let (pn, _) = extract_os_script_channels("home/u/.local/bin/tool.py", CodeLang::Python, py);
        assert!(
            pn.iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.Ptyxis/font-name")
        );
        assert!(!pn.iter().any(|n| n.signature.contains("secret")));

        let sh_list = "gsettings list-keys org.gnome.desktop.wm.preferences\necho done\n";
        let (ln, _) =
            extract_os_script_channels("home/u/.local/bin/list.sh", CodeLang::Bash, sh_list);
        assert!(
            ln.iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.wm.preferences")
        );
        assert!(
            !ln.iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.desktop.wm.preferences/echo")
        );

        let js = r#"
const s = this.getSettings('org.gnome.shell.extensions.terrazas');
Gio.DBus.session.call('org.gnome.Shell', '/org/gnome/Shell', null, null, null, null, -1, null, null);
"#;
        let (jn, _) = extract_os_script_channels("ext/extension.js", CodeLang::JavaScript, js);
        assert!(
            jn.iter()
                .any(|n| n.id == "chan:sys:gsettings:org.gnome.shell.extensions.terrazas")
        );
        assert!(jn.iter().any(|n| n.id == "chan:sys:dbus:org.gnome.Shell"));
        assert!(
            !jn.iter()
                .any(|n| n.id == "chan:sys:dbus:org.gnome.shell.extensions.terrazas")
        );
    }
}

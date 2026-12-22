//! Pure-Rust normalizer and parser for opt-in OS runtime snapshots (`VfsMode::OsProfile`).
//!
//! Security invariants:
//! - Strictly pure text parsing; NEVER spawns external OS commands.
//! - Passes every emitted identifier and metadata string through `redact_sensitive` + `sanitize_untrusted_text`.
//! - Enforces `MAX_SNAPSHOT_ITEMS` (4096) per snapshot.
//! - For `dconf`, discards ALL raw values completely during both pre-disk normalization and graph parsing,
//!   so no `dconf` values (secrets, tokens, histories, personal strings) ever touch disk or SQLite.

use crate::config_parse::ParsedConfig;
use skellycode_core::{
    Confidence, EdgeKind, EdgeRecord, NodeKind, NodeRecord, SnapshotKind, redact_sensitive,
    sanitize_untrusted_text,
};
use std::collections::HashSet;

/// Maximum number of runtime entries accepted per snapshot file.
pub const MAX_SNAPSHOT_ITEMS: usize = 4096;

const MAX_IDENT_CHARS: usize = 240;
const MAX_SIG_CHARS: usize = 120;

const SYSTEMD_UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".timer",
    ".socket",
    ".target",
    ".mount",
    ".path",
    ".slice",
    ".scope",
    ".swap",
    ".automount",
];

const VALID_SYSTEMD_STATES: &[&str] = &[
    "enabled",
    "disabled",
    "masked",
    "static",
    "indirect",
    "generated",
    "linked",
    "linked-runtime",
    "alias",
    "enabled-runtime",
    "masked-runtime",
    "transient",
    "bad",
];

/// Output of pre-disk snapshot normalization and redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedSnapshot {
    pub kind: SnapshotKind,
    pub content: String,
    pub items: usize,
    pub skipped_lines: usize,
}

fn clean_ident(raw: &str) -> String {
    let bounded: String = raw.chars().take(1024).collect();
    sanitize_untrusted_text(&redact_sensitive(&bounded))
        .chars()
        .take(MAX_IDENT_CHARS)
        .collect()
}

fn clean_sig(raw: &str) -> String {
    let bounded: String = raw.chars().take(1024).collect();
    sanitize_untrusted_text(&redact_sensitive(&bounded))
        .chars()
        .take(MAX_SIG_CHARS)
        .collect()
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

fn is_valid_systemd_unit(unit: &str) -> bool {
    if unit.is_empty() || unit.len() > 200 || unit.contains("..") || unit.starts_with('-') {
        return false;
    }
    if !SYSTEMD_UNIT_SUFFIXES.iter().any(|s| unit.ends_with(s)) {
        return false;
    }
    let bytes = unit.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            // Allow systemd-escape `\xHH` sequences (e.g. `system-systemd\x2dmute\x2dconsole.slice`).
            if i + 3 < bytes.len()
                && bytes[i + 1] == b'x'
                && bytes[i + 2].is_ascii_hexdigit()
                && bytes[i + 3].is_ascii_hexdigit()
            {
                i += 4;
                continue;
            }
            return false;
        }
        if !b.is_ascii_alphanumeric() && !matches!(b, b'@' | b'.' | b'_' | b'-' | b':') {
            return false;
        }
        i += 1;
    }
    true
}

fn parse_systemd_line(line: &str) -> Option<(String, String)> {
    let mut parts = line.split_whitespace();
    let unit = parts.next()?;
    let state = parts.next()?.to_ascii_lowercase();
    if !is_valid_systemd_unit(unit) || !VALID_SYSTEMD_STATES.contains(&state.as_str()) {
        return None;
    }
    let clean_unit = clean_ident(unit);
    if !is_valid_systemd_unit(&clean_unit) {
        return None;
    }
    Some((clean_unit, state))
}

fn is_valid_gnome_ext_uuid(uuid: &str) -> bool {
    if uuid.is_empty() || uuid.len() > 160 || uuid.contains("..") || uuid.starts_with('-') {
        return false;
    }
    uuid.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-'))
}

fn is_valid_pkg_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.contains("..") {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn is_valid_pkg_version(ver: &str) -> bool {
    if ver.is_empty() || ver.len() > 64 || ver.contains("..") {
        return false;
    }
    ver.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'+' | b'~' | b'-'))
}

/// Parses a package line from:
/// - `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'`
/// - `rpm -qa` (`name-version-release.arch`)
/// - `dpkg-query -W` (`name[:arch]\tversion`)
/// - `flatpak list --app --columns=application` (`org.example.App`)
fn parse_package_line(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let first = parts.next()?;
    let second = parts.next();

    let (raw_name, raw_ver) = if let Some(v) = second {
        // Tab/space separated: `rpm --qf` or `dpkg-query -W` (strip optional `:arch`).
        let name_no_arch = first.split(':').next().unwrap_or(first);
        (name_no_arch, Some(v))
    } else if let Some((name, ver)) = split_rpm_nevra(first) {
        (name, Some(ver))
    } else {
        let name_no_arch = first.split(':').next().unwrap_or(first);
        (name_no_arch, None)
    };

    let clean_name = clean_ident(raw_name);
    if !is_valid_pkg_name(&clean_name) {
        return None;
    }
    let clean_ver = raw_ver.map(clean_ident).filter(|v| is_valid_pkg_version(v));
    Some((clean_name, clean_ver))
}

/// Splits standard `rpm -qa` NEVRA strings (`bash-5.2.26-3.fc40.x86_64`) into `(name, version-release)`.
fn split_rpm_nevra(token: &str) -> Option<(&str, &str)> {
    let last_dash = token.rfind('-')?;
    let before_rel = &token[..last_dash];
    let ver_dash = before_rel.rfind('-')?;
    let name = &token[..ver_dash];
    let ver = &before_rel[ver_dash + 1..];
    if !name.is_empty() && ver.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        Some((name, &token[ver_dash + 1..]))
    } else {
        None
    }
}

fn is_valid_dconf_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn update_gvariant_value_state(
    segment: &str,
    quote: &mut Option<char>,
    escaped: &mut bool,
    depth: &mut usize,
) {
    for c in segment.chars() {
        if let Some(q) = *quote {
            if *escaped {
                *escaped = false;
            } else if c == '\\' {
                *escaped = true;
            } else if c == q {
                *quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => *quote = Some(c),
            '[' | '(' | '{' => *depth += 1,
            ']' | ')' | '}' => *depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

fn normalize_dconf_header(raw_header: &str) -> Option<String> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "/" {
        return Some("/".to_string());
    }
    let inner = trimmed.trim_matches('/');
    if inner.is_empty() {
        return None;
    }
    let mut segs = Vec::new();
    for seg in inner.split('/') {
        let cleaned = clean_ident(seg);
        if !is_valid_dconf_segment(&cleaned) {
            return None;
        }
        segs.push(cleaned);
    }
    Some(format!("/{}/", segs.join("/")))
}

fn is_valid_dconf_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && !key.contains("..")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Normalizes, validates, and redacts raw user-exported snapshot text BEFORE persisting to disk.
///
/// For `SnapshotKind::Dconf`, all values after `=` are discarded completely so raw values
/// never reach disk or SQLite.
pub fn normalize_snapshot_text(kind: SnapshotKind, raw: &str) -> NormalizedSnapshot {
    let mut lines_out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut items = 0usize;
    let mut skipped_lines = 0usize;

    match kind {
        SnapshotKind::SystemdSystemUnits | SnapshotKind::SystemdUserUnits => {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if items >= MAX_SNAPSHOT_ITEMS {
                    skipped_lines += 1;
                    continue;
                }
                if let Some((unit, state)) = parse_systemd_line(t) {
                    let norm_unit = normalize_systemd_unit(&unit);
                    if seen.insert(norm_unit.clone()) {
                        lines_out.push(format!("{norm_unit} {state}"));
                        items += 1;
                    }
                } else {
                    skipped_lines += 1;
                }
            }
        }
        SnapshotKind::GnomeExtensions => {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if items >= MAX_SNAPSHOT_ITEMS {
                    skipped_lines += 1;
                    continue;
                }
                let uuid = clean_ident(t);
                if is_valid_gnome_ext_uuid(&uuid) {
                    if seen.insert(uuid.clone()) {
                        lines_out.push(uuid);
                        items += 1;
                    }
                } else {
                    skipped_lines += 1;
                }
            }
        }
        SnapshotKind::Packages => {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if items >= MAX_SNAPSHOT_ITEMS {
                    skipped_lines += 1;
                    continue;
                }
                if let Some((name, ver)) = parse_package_line(t) {
                    if seen.insert(name.clone()) {
                        match ver {
                            Some(v) => lines_out.push(format!("{name}\t{v}")),
                            None => lines_out.push(name),
                        }
                        items += 1;
                    }
                } else {
                    skipped_lines += 1;
                }
            }
        }
        SnapshotKind::Dconf => {
            let mut current_path: Option<String> = None;
            let mut emitted_header_for_current = false;
            let mut in_value_quote: Option<char> = None;
            let mut in_value_escaped = false;
            let mut in_value_depth = 0usize;
            for line in raw.lines() {
                // Skip continuation lines of multiline GVariant strings/arrays/tuples so value fragments can never become keys or headers.
                if in_value_quote.is_some() || in_value_depth > 0 {
                    update_gvariant_value_state(
                        line,
                        &mut in_value_quote,
                        &mut in_value_escaped,
                        &mut in_value_depth,
                    );
                    skipped_lines += 1;
                    continue;
                }
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(rest) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    if let Some(norm_path) = normalize_dconf_header(rest) {
                        current_path = Some(norm_path);
                        emitted_header_for_current = false;
                    } else {
                        current_path = None;
                        emitted_header_for_current = false;
                        skipped_lines += 1;
                    }
                    continue;
                }
                let Some((raw_key, discarded_value)) = t.split_once('=') else {
                    skipped_lines += 1;
                    continue;
                };
                update_gvariant_value_state(
                    discarded_value,
                    &mut in_value_quote,
                    &mut in_value_escaped,
                    &mut in_value_depth,
                );
                let Some(ref path) = current_path else {
                    skipped_lines += 1;
                    continue;
                };
                if items >= MAX_SNAPSHOT_ITEMS {
                    skipped_lines += 1;
                    continue;
                }
                let key = clean_ident(raw_key.trim());
                if !is_valid_dconf_key(&key) {
                    skipped_lines += 1;
                    continue;
                }
                let full_key = format!("{path}{key}");
                if seen.insert(full_key) {
                    if !emitted_header_for_current {
                        let header_label = if path == "/" {
                            "/"
                        } else {
                            path.trim_matches('/')
                        };
                        lines_out.push(format!("[{header_label}]"));
                        emitted_header_for_current = true;
                    }
                    // Strictly omit values after `=` so no raw dconf value is ever persisted.
                    lines_out.push(format!("{key}="));
                    items += 1;
                }
            }
        }
    }

    let mut content = lines_out.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }

    NormalizedSnapshot {
        kind,
        content,
        items,
        skipped_lines,
    }
}

/// Counts valid runtime entries inside an already-normalized (or raw) snapshot text.
pub fn count_snapshot_items(kind: SnapshotKind, content: &str) -> usize {
    normalize_snapshot_text(kind, content).items
}

fn emit_sys_channel(
    out: &mut ParsedConfig,
    seen: &mut HashSet<String>,
    file_id: &str,
    chan_id: &str,
    display_name: &str,
    sig: &str,
    label: &str,
) {
    let clean_id = clean_ident(chan_id);
    if clean_id.is_empty() {
        return;
    }
    if seen.insert(clean_id.clone()) {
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
        n.signature = clean_sig(sig);
        out.nodes.push(n);
    }
    out.edges.push(EdgeRecord::new(
        file_id,
        clean_id,
        EdgeKind::Configures,
        Confidence::ResolvedAst,
        clean_sig(label),
    ));
}

/// Parses a snapshot text into `DataChannel` nodes and `EdgeKind::Configures` edges onto `chan:sys:*`.
pub fn parse_snapshot_file(kind: SnapshotKind, rel_path: &str, content: &str) -> ParsedConfig {
    let norm = normalize_snapshot_text(kind, content);
    let file_id = format!("file:{rel_path}");
    let mut out = ParsedConfig::default();
    let mut seen: HashSet<String> = HashSet::new();

    match kind {
        SnapshotKind::SystemdSystemUnits | SnapshotKind::SystemdUserUnits => {
            let scope = if kind == SnapshotKind::SystemdSystemUnits {
                "system"
            } else {
                "user"
            };
            for line in norm.content.lines() {
                let Some((unit, state)) = parse_systemd_line(line) else {
                    continue;
                };
                let norm_unit = normalize_systemd_unit(&unit);
                let chan_id = format!("chan:sys:systemd:{scope}:{norm_unit}");
                let sig = format!("systemd {scope} unit ({state})");
                let label = format!("runtime state: {state}");
                emit_sys_channel(
                    &mut out, &mut seen, &file_id, &chan_id, &norm_unit, &sig, &label,
                );
            }
        }
        SnapshotKind::GnomeExtensions => {
            for line in norm.content.lines() {
                let uuid = line.trim();
                if !is_valid_gnome_ext_uuid(uuid) {
                    continue;
                }
                let chan_id = format!("chan:sys:gnome-ext:{uuid}");
                emit_sys_channel(
                    &mut out,
                    &mut seen,
                    &file_id,
                    &chan_id,
                    uuid,
                    "GNOME extension (enabled)",
                    "runtime enabled",
                );
            }
        }
        SnapshotKind::Packages => {
            for line in norm.content.lines() {
                let Some((name, ver)) = parse_package_line(line) else {
                    continue;
                };
                let chan_id = format!("chan:sys:pkg:{name}");
                let (sig, label) = match ver {
                    Some(v) => (
                        format!("installed package ({v})"),
                        format!("runtime package {v}"),
                    ),
                    None => (
                        "installed package".to_string(),
                        "runtime package".to_string(),
                    ),
                };
                emit_sys_channel(&mut out, &mut seen, &file_id, &chan_id, &name, &sig, &label);
            }
        }
        SnapshotKind::Dconf => {
            let mut current_path: Option<String> = None;
            let mut seen_paths: HashSet<String> = HashSet::new();
            for line in norm.content.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    current_path = normalize_dconf_header(rest);
                    if let Some(ref p) = current_path
                        && seen_paths.insert(p.clone())
                    {
                        let chan_id = format!("chan:sys:dconf-path:{p}");
                        emit_sys_channel(
                            &mut out,
                            &mut seen,
                            &file_id,
                            &chan_id,
                            p,
                            "dconf path",
                            "runtime dconf path",
                        );
                    }
                    continue;
                }
                if let Some((raw_key, _)) = t.split_once('=')
                    && let Some(ref p) = current_path
                {
                    let key = raw_key.trim();
                    if !is_valid_dconf_key(key) {
                        continue;
                    }
                    let full_key = format!("{p}{key}");
                    let chan_id = format!("chan:sys:dconf-key:{full_key}");
                    emit_sys_channel(
                        &mut out,
                        &mut seen,
                        &file_id,
                        &chan_id,
                        &full_key,
                        "dconf key",
                        "runtime dconf key",
                    );
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemd_system_and_user_units() {
        let raw = "\
UNIT FILE                        STATE    PRESET
sshd.service                     enabled  enabled
getty@tty1.service               enabled  enabled
getty@tty2.service               enabled  enabled
fstrim.timer                     disabled enabled
invalid-line-no-state
weird.unknown                    enabled
3 unit files listed.
";
        let norm = normalize_snapshot_text(SnapshotKind::SystemdSystemUnits, raw);
        assert_eq!(norm.items, 3);
        assert!(norm.content.contains("sshd.service enabled\n"));
        assert!(!norm.content.contains("UNIT FILE"));

        let parsed = parse_snapshot_file(
            SnapshotKind::SystemdSystemUnits,
            "snapshot/systemd-system-units",
            &norm.content,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:sshd.service")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:getty@.service")
        );
        assert_eq!(
            parsed
                .edges
                .iter()
                .filter(|e| e.dst_id == "chan:sys:systemd:system:getty@.service")
                .count(),
            1,
            "template instances must deduplicate to a single edge"
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:system:fstrim.timer")
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:systemd:system:sshd.service"
                && e.kind == EdgeKind::Configures
                && e.metadata == "runtime state: enabled"
        }));

        let user_parsed = parse_snapshot_file(
            SnapshotKind::SystemdUserUnits,
            "snapshot/systemd-user-units",
            "pipewire.service enabled\n",
        );
        assert!(
            user_parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:systemd:user:pipewire.service")
        );
    }

    #[test]
    fn parses_gnome_extensions() {
        let raw = "\
dash-to-dock@micxgx.gmail.com
appindicatorsupport@rgcjonas.gmail.com
bad/path/traversal
";
        let norm = normalize_snapshot_text(SnapshotKind::GnomeExtensions, raw);
        assert_eq!(norm.items, 2);
        assert_eq!(norm.skipped_lines, 1);

        let parsed = parse_snapshot_file(
            SnapshotKind::GnomeExtensions,
            "snapshot/gnome-extensions",
            &norm.content,
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:gnome-ext:dash-to-dock@micxgx.gmail.com")
        );
        assert!(parsed.edges.iter().any(|e| {
            e.dst_id == "chan:sys:gnome-ext:dash-to-dock@micxgx.gmail.com"
                && e.kind == EdgeKind::Configures
                && e.metadata == "runtime enabled"
        }));
    }

    #[test]
    fn parses_packages_from_rpm_dpkg_and_flatpak() {
        let raw = "\
systemd\t255.4-1.fc40
bash-5.2.26-3.fc40.x86_64
libc6:amd64\t2.39-0ubuntu8
org.mozilla.firefox
../bad-pkg
";
        let norm = normalize_snapshot_text(SnapshotKind::Packages, raw);
        assert_eq!(norm.items, 4);
        let parsed =
            parse_snapshot_file(SnapshotKind::Packages, "snapshot/packages", &norm.content);
        for expected in [
            "chan:sys:pkg:systemd",
            "chan:sys:pkg:bash",
            "chan:sys:pkg:libc6",
            "chan:sys:pkg:org.mozilla.firefox",
        ] {
            assert!(
                parsed.nodes.iter().any(|n| n.id == expected),
                "missing expected package channel {expected}"
            );
        }
    }

    #[test]
    fn dconf_strips_all_raw_values_including_secrets() {
        let secret = format!("{}{}", "ghp", "_SuperSecretTokenValue1234567890abcdef");
        let secret = secret.as_str();
        let raw = format!(
            "\
[org/gnome/desktop/interface]
color-scheme='prefer-dark'
api-token='{secret}'

[org/gnome/shell]
enabled-extensions=['dash-to-dock@micxgx.gmail.com']

[/]
root-key='root-secret'

[]
ignored-key='x'
"
        );
        let norm = normalize_snapshot_text(SnapshotKind::Dconf, &raw);
        assert_eq!(norm.items, 4);
        assert!(norm.content.contains("[/]\nroot-key=\n"));
        assert!(!norm.content.contains("[]"));
        assert!(!norm.content.contains(secret));
        assert!(!norm.content.contains("prefer-dark"));
        assert!(!norm.content.contains("dash-to-dock"));
        assert!(norm.content.contains("[org/gnome/desktop/interface]\n"));
        assert!(norm.content.contains("color-scheme=\n"));
        assert!(norm.content.contains("api-token=\n"));

        let parsed = parse_snapshot_file(SnapshotKind::Dconf, "snapshot/dconf", &norm.content);
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-path:/org/gnome/desktop/interface/")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-key:/org/gnome/desktop/interface/color-scheme")
        );
        assert!(
            parsed
                .nodes
                .iter()
                .any(|n| n.id == "chan:sys:dconf-key:/org/gnome/desktop/interface/api-token")
        );
        for n in &parsed.nodes {
            assert!(!n.signature.contains(secret));
            assert!(!n.name.contains(secret));
        }
        for e in &parsed.edges {
            assert!(!e.metadata.contains(secret));
        }
    }

    #[test]
    fn dconf_skips_multiline_values_and_allows_relocatable_colon_segments() {
        let raw = "\
[org/gnome/terminal/legacy/profiles:/:b1dcc9dd-5262-4d8d-a863-c897e6d979b9]
custom-script='line1
leaked_key=should_not_exist
[fake/hijack]
line4'
list-val=[
  'a=b',
  'c=d'
]
real-key='ok'
";
        let norm = normalize_snapshot_text(SnapshotKind::Dconf, raw);
        assert!(norm.content.contains(
            "[org/gnome/terminal/legacy/profiles:/:b1dcc9dd-5262-4d8d-a863-c897e6d979b9]\n"
        ));
        assert!(norm.content.contains("custom-script=\n"));
        assert!(norm.content.contains("list-val=\n"));
        assert!(norm.content.contains("real-key=\n"));
        assert!(!norm.content.contains("leaked_key"));
        assert!(!norm.content.contains("fake/hijack"));
        assert!(!norm.content.contains("a=b"));
        assert_eq!(norm.items, 3);
    }

    #[test]
    fn enforces_max_snapshot_items_cap() {
        let mut raw = String::new();
        for i in 0..(MAX_SNAPSHOT_ITEMS + 50) {
            raw.push_str(&format!("unit-{i}.service enabled\n"));
        }
        let norm = normalize_snapshot_text(SnapshotKind::SystemdSystemUnits, &raw);
        assert_eq!(norm.items, MAX_SNAPSHOT_ITEMS);
        assert_eq!(norm.skipped_lines, 50);
    }
}

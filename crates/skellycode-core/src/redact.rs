//! Offline 2-stage secret redaction pipeline:
//! - Stage 1: SIMD multi-pattern prefilter (`aho-corasick`) for zero-allocation fast path on clean text.
//! - Stage 2A: High-confidence provider & format rules (Gitleaks / GitHub Secret Scanning style).
//! - Stage 2B: Shannon entropy detection for generic secret assignments with smart false-positive exclusions.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::{Captures, Regex, RegexSet};
use std::borrow::Cow;
use std::sync::OnceLock;

const PREFILTER_ANCHORS: &[&str] = &[
    "<private>",
    "-----begin",
    "akia",
    "asia",
    "aida",
    "aroa",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "hooks.slack.com",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "sk_live_",
    "rk_live_",
    "sk_test_",
    "whsec_",
    "sk-",
    "aiza",
    "ya29.",
    "eyj",
    "hf_",
    "npm_",
    "pypi-",
    "hvs.",
    "hvb.",
    "sg.",
    "dapi",
    "sbp_",
    "lin_api_",
    "://",
    "bearer ",
    "basic ",
    "key",
    "secret",
    "token",
    "pass",
    "pwd",
    "auth",
    "cred",
    "dsn",
    "salt",
];

fn prefilter() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(PREFILTER_ANCHORS)
            .expect("valid aho-corasick prefilter")
    })
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_benign_placeholder_or_hash(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    if is_uuid(&low) {
        return true;
    }
    if low.starts_with("sha256-") || low.starts_with("sha512-") || low.starts_with("blake3:") {
        return true;
    }
    if (val.starts_with('<') && val.ends_with('>')) || val.starts_with("${") {
        return true;
    }
    if [
        "changeme",
        "placeholder",
        "dummy",
        "your_",
        "xxxx",
        "redacted",
    ]
    .iter()
    .any(|p| low.contains(p))
        || low == "example"
        || low.starts_with("example_")
        || low.ends_with("_example")
    {
        return true;
    }
    if (val.starts_with("./") || val.starts_with("../") || val.starts_with('/'))
        && !val.contains('@')
        && !val.contains('+')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return true;
    }
    false
}

fn is_benign_hash_key(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    [
        "commit",
        "sha",
        "hash",
        "checksum",
        "integrity",
        "digest",
        "rev",
        "oid",
        "uuid",
        "etag",
        "version",
        "request_id",
        "trace_id",
    ]
    .iter()
    .any(|k| low.contains(k))
}

fn is_sensitive_key(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    [
        "key", "secret", "token", "pass", "pwd", "auth", "cred", "dsn", "salt",
    ]
    .iter()
    .any(|k| low.contains(k))
}

struct RedactRules {
    high_conf_set: RegexSet,
    high_conf: Vec<(Regex, &'static str)>,
    kv_explicit: Regex,
    kv_generic: Regex,
}

fn rules() -> &'static RedactRules {
    static RULES: OnceLock<RedactRules> = OnceLock::new();
    RULES.get_or_init(|| {
        let patterns: [(&str, &str); 9] = [
            (r"(?is)<private>.*?(?:</private>|$)", "[redacted]"),
            (r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", "[REDACTED_PRIVATE_KEY]"),
            (r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+", "[REDACTED_WEBHOOK]"),
            (r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+", "[REDACTED_WEBHOOK]"),
            (
                r"\b(?:(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{25,}|ya29\.[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hv[sb]\.[A-Za-z0-9_-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dapi[0-9a-f]{32}|sbp_[0-9a-f]{32,}|lin_api_[A-Za-z0-9]{24,})\b",
                "[REDACTED_TOKEN]",
            ),
            (r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "[REDACTED_JWT]"),
            (
                r#"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|mssql|cockroachdb|nats|kafka|ldaps?|smtps?|s?ftp|ssh|https?)://)([^:\s/@"']+:[^@\s"']+)@"#,
                "${1}[REDACTED_CREDENTIALS]@",
            ),
            (
                r#"(?i)\b(https?://)([A-Za-z0-9._~-]{16,})@"#,
                "${1}[REDACTED_CREDENTIALS]@",
            ),
            (r"(?i)\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{16,}", "${1}[REDACTED_TOKEN]"),
        ];
        let high_conf_set = RegexSet::new(patterns.iter().map(|(p, _)| *p)).expect("valid high_conf RegexSet");
        let high_conf = patterns
            .into_iter()
            .map(|(p, r)| (Regex::new(p).expect("valid high-confidence regex"), r))
            .collect();

        let kv_explicit = Regex::new(
            r#"(?i)\b((?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|password|passwd|auth[_-]?token|aws_secret_access_key)["']?\s*[:=]\s*["']?)([^\s"']{8,})(["']?)"#,
        )
        .expect("valid kv_explicit regex");

        let kv_generic = Regex::new(
            r#"\b([A-Za-z_][A-Za-z0-9_-]{2,48})(["']?\s*[:=]\s*["']?)([A-Za-z0-9+/=_~$!@#%^&*-]{16,})(["']?)"#,
        )
        .expect("valid kv_generic regex");

        RedactRules { high_conf_set, high_conf, kv_explicit, kv_generic }
    })
}

/// Zero-allocation fast path when no prefilter anchor matches.
pub fn redact_sensitive_cow<'a>(input: &'a str) -> Cow<'a, str> {
    if input.is_empty() || !prefilter().is_match(input) {
        return Cow::Borrowed(input);
    }
    let r = rules();
    let mut cur = Cow::Borrowed(input);

    let matches = r.high_conf_set.matches(&cur);
    if matches.matched_any() {
        for idx in matches.iter() {
            let (re, rep) = &r.high_conf[idx];
            if let Cow::Owned(next) = re.replace_all(&cur, *rep) {
                cur = Cow::Owned(next);
            }
        }
    }

    if let Cow::Owned(next) = r.kv_explicit.replace_all(&cur, |caps: &Captures<'_>| {
        let val = &caps[2];
        if is_benign_placeholder_or_hash(val) {
            caps[0].to_string()
        } else {
            format!("{}[REDACTED_SECRET]{}", &caps[1], &caps[3])
        }
    }) {
        cur = Cow::Owned(next);
    }

    if let Cow::Owned(next) = r.kv_generic.replace_all(&cur, |caps: &Captures<'_>| {
        let key = &caps[1];
        let val = &caps[3];
        if !is_sensitive_key(key) || is_benign_hash_key(key) || is_benign_placeholder_or_hash(val) {
            return caps[0].to_string();
        }
        let is_hex = val.bytes().all(|b| b.is_ascii_hexdigit());
        let h = shannon_entropy(val);
        let suspicious = (is_hex && val.len() >= 32 && h >= 3.0) || h >= 3.5;
        if suspicious {
            format!("{}{}[REDACTED_SECRET]{}", key, &caps[2], &caps[4])
        } else {
            caps[0].to_string()
        }
    }) {
        cur = Cow::Owned(next);
    }

    cur
}

/// Redacts `<private>...</private>` blocks, provider secrets, connection strings, and high-entropy secret assignments.
pub fn redact_sensitive(input: &str) -> String {
    redact_sensitive_cow(input).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_private_blocks_and_tokens() {
        let clean = redact_sensitive(
            "Summary <private>my secret note\nline2</private> token ghp_1234567890abcdefghijklmno and AIzaSyDummyKeyValue1234567890abcdef",
        );
        assert!(
            !clean.contains("my secret note") && !clean.contains("ghp_") && !clean.contains("AIza")
        );
        assert!(clean.contains("[redacted]") && clean.contains("[REDACTED_TOKEN]"));
    }

    #[test]
    fn redacts_key_value_passwords() {
        let clean = redact_sensitive("api_key = \"supersecretvalue1234\"");
        assert!(!clean.contains("supersecretvalue1234") && clean.contains("[REDACTED_SECRET]"));
    }

    #[test]
    fn redacts_high_confidence_provider_secrets_and_connection_strings() {
        let samples = [
            ("aws", "AKIAIOSFODNN7EXAMPLE", "[REDACTED_TOKEN]"),
            ("gitlab", "glpat-AbCdEf1234567890_xyz", "[REDACTED_TOKEN]"),
            (
                "stripe",
                "sk_live_51AbCdEfGhIjKlMnOpQrStUv",
                "[REDACTED_TOKEN]",
            ),
            (
                "slack_wh",
                "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
                "[REDACTED_WEBHOOK]",
            ),
            (
                "jwt",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                "[REDACTED_JWT]",
            ),
            (
                "pg",
                "postgres://admin:S3cr3tPassWord!@db.internal:5432/prod",
                "postgres://[REDACTED_CREDENTIALS]@db.internal:5432/prod",
            ),
        ];
        for (lbl, raw, expected) in samples {
            let clean = redact_sensitive(raw);
            assert!(
                clean.contains(expected),
                "{lbl}: expected '{expected}' in '{clean}'"
            );
            assert!(
                !clean.contains("S3cr3tPassWord")
                    && !clean.contains("AKIAIOSFODNN7EXAMPLE")
                    && !clean.contains("glpat-")
                    && !clean.contains("sk_live_"),
                "{lbl}: leaked secret in '{clean}'"
            );
        }
    }

    #[test]
    fn redacts_high_entropy_generic_assignments_without_false_positives() {
        let secret_line = "my_custom_token = \"v9$K2mPq8Lx4Rn7Tz1Wb6Yc3Hf5Jd0\"";
        let clean_secret = redact_sensitive(secret_line);
        assert!(
            !clean_secret.contains("v9$K2mPq8Lx4Rn7Tz1Wb6Yc3Hf5Jd0")
                && clean_secret.contains("[REDACTED_SECRET]"),
            "got: {clean_secret}"
        );

        let benign = [
            "request_id = \"550e8400-e29b-41d4-a716-446655440000\"",
            "commit_sha = \"bf8b056651a2c21b8d2565580b8569da283cab23\"",
            "integrity = \"sha256-5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\"",
            "api_key = \"changeme_example_placeholder\"",
        ];
        for line in benign {
            assert_eq!(
                redact_sensitive(line),
                line,
                "false positive on benign line: {line}"
            );
        }
    }

    #[test]
    fn redacts_json_quoted_keys_aws_slash_secrets_pgp_and_unclosed_private() {
        let json_secret = r#"{"api_key": "supersecretvalue1234", "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#;
        let clean = redact_sensitive(json_secret);
        assert!(
            !clean.contains("supersecretvalue1234"),
            "leaked json api_key: {clean}"
        );
        assert!(
            !clean.contains("wJalrXUtnFEMI"),
            "leaked aws secret with slash: {clean}"
        );

        let pgp =
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc123\n-----END PGP PRIVATE KEY BLOCK-----";
        assert_eq!(redact_sensitive(pgp), "[REDACTED_PRIVATE_KEY]");

        let unclosed = "visible <private>secret_never_closed";
        let clean_unclosed = redact_sensitive(unclosed);
        assert!(!clean_unclosed.contains("secret_never_closed"));
        assert!(clean_unclosed.contains("[redacted]"));

        let hf = "token hf_AbCdEfGhIjKlMnOpQrStUvWxYz";
        assert!(redact_sensitive(hf).contains("[REDACTED_TOKEN]"));
    }
}

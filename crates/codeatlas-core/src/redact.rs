use regex::Regex;
use std::sync::OnceLock;

/// Redacts `<private>...</private>` blocks and secret/token patterns before persisting annotations.
pub fn redact_sensitive(input: &str) -> String {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        [
            (r"(?is)<private>.*?</private>", "[redacted]"),
            (r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
            (r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b", "[REDACTED_TOKEN]"),
            (r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}", "${1}[REDACTED_TOKEN]"),
            (r#"(?i)\b((?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|client[_-]?secret)\s*[:=]\s*["']?)[^\s"']{8,}(["']?)"#, "${1}[REDACTED_SECRET]${2}"),
        ]
        .into_iter()
        .map(|(p, r)| (Regex::new(p).expect("valid regex"), r))
        .collect()
    });
    rules.iter().fold(input.to_string(), |acc, (re, rep)| re.replace_all(&acc, *rep).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_private_blocks_and_tokens() {
        let clean = redact_sensitive("Summary <private>my secret note\nline2</private> token ghp_1234567890abcdefghijklmno and AIzaSyDummyKeyValue1234567890abcdef");
        assert!(!clean.contains("my secret note") && !clean.contains("ghp_") && !clean.contains("AIza"));
        assert!(clean.contains("[redacted]") && clean.contains("[REDACTED_TOKEN]"));
    }

    #[test]
    fn redacts_key_value_passwords() {
        let clean = redact_sensitive("api_key = \"supersecretvalue1234\"");
        assert!(!clean.contains("supersecretvalue1234") && clean.contains("[REDACTED_SECRET]"));
    }
}

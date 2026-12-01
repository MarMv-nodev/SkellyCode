use regex::Regex;
use std::sync::OnceLock;

struct SecretRules {
    private_block: Regex,
    pem_key: Regex,
    prefixed_tokens: Regex,
    bearer: Regex,
    key_value_secret: Regex,
}

fn rules() -> &'static SecretRules {
    static RULES: OnceLock<SecretRules> = OnceLock::new();
    RULES.get_or_init(|| SecretRules {
        private_block: Regex::new(r"(?is)<private>.*?</private>").expect("valid regex"),
        pem_key: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid regex"),
        prefixed_tokens: Regex::new(
            r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b",
        )
        .expect("valid regex"),
        bearer: Regex::new(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}").expect("valid regex"),
        key_value_secret: Regex::new(
            r#"(?i)\b((?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|client[_-]?secret)\s*[:=]\s*["']?)[^\s"']{8,}(["']?)"#,
        )
        .expect("valid regex"),
    })
}

/// Redacts `<private>...</private>` blocks and obvious secret/token patterns
/// before persisting annotations to Solo Local, Git Vault, or Team `.codeatlas/`.
pub fn redact_sensitive(input: &str) -> String {
    let r = rules();
    let s = r.private_block.replace_all(input, "[redacted]");
    let s = r.pem_key.replace_all(&s, "[REDACTED_PRIVATE_KEY]");
    let s = r.prefixed_tokens.replace_all(&s, "[REDACTED_TOKEN]");
    let s = r.bearer.replace_all(&s, "${1}[REDACTED_TOKEN]");
    let s = r
        .key_value_secret
        .replace_all(&s, "${1}[REDACTED_SECRET]${2}");
    s.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_private_blocks_and_tokens() {
        let raw = "Summary <private>my secret note\nline2</private> token ghp_1234567890abcdefghijklmno and AIzaSyDummyKeyValue1234567890abcdef";
        let clean = redact_sensitive(raw);
        assert!(!clean.contains("my secret note"));
        assert!(!clean.contains("ghp_"));
        assert!(!clean.contains("AIza"));
        assert!(clean.contains("[redacted]"));
        assert!(clean.contains("[REDACTED_TOKEN]"));
    }

    #[test]
    fn redacts_key_value_passwords() {
        let raw = "api_key = \"supersecretvalue1234\"";
        let clean = redact_sensitive(raw);
        assert!(!clean.contains("supersecretvalue1234"));
        assert!(clean.contains("[REDACTED_SECRET]"));
    }
}

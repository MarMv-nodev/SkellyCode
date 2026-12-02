/// Code-aware identifier tokenizer for SQLite FTS5 indexing and queries.
pub fn tokenize_code(input: &str) -> String {
    let mut out = Vec::new();
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut Vec<String>| {
        if w.is_empty() { return; }
        let lower = w.to_ascii_lowercase();
        out.push(lower.clone());
        let chars: Vec<char> = w.chars().collect();
        let mut start = 0;
        for i in 1..=chars.len() {
            let boundary = i == chars.len() || {
                let (p, c, n) = (chars[i - 1], chars[i], chars.get(i + 1).copied());
                (p.is_lowercase() && c.is_uppercase())
                    || (p.is_uppercase() && c.is_uppercase() && n.is_some_and(char::is_lowercase))
                    || (p.is_alphabetic() != c.is_alphabetic() && (p.is_ascii_digit() || c.is_ascii_digit()))
            };
            if boundary {
                if start > 0 || i < chars.len() {
                    let part: String = chars[start..i].iter().collect::<String>().to_ascii_lowercase();
                    if part.len() >= 2 && part != lower { out.push(part); }
                }
                start = i;
            }
        }
        w.clear();
    };
    for ch in input.chars() {
        if ch.is_alphanumeric() { word.push(ch); } else { flush(&mut word, &mut out); }
    }
    flush(&mut word, &mut out);
    out.join(" ")
}

/// Converts a user search query into a safe FTS5 MATCH expression using prefix matching.
pub fn build_fts_query(query: &str) -> Option<String> {
    let mut terms = Vec::new();
    for raw in tokenize_code(query).split_whitespace() {
        let cleaned: String = raw.chars().filter(|c| c.is_alphanumeric()).collect();
        if cleaned.len() >= 2 && !terms.contains(&cleaned) { terms.push(cleaned); }
    }
    (!terms.is_empty()).then(|| {
        terms.into_iter().take(12).map(|t| format!("\"{t}\"*")).collect::<Vec<_>>().join(" OR ")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_camel_and_snake_case() {
        let t = tokenize_code("m_fVehicleVelocity FoliageBendShader");
        for tok in ["vehicle", "velocity", "foliage", "bend", "shader"] { assert!(t.contains(tok)); }
    }

    #[test]
    fn builds_safe_fts_query() {
        let q = build_fts_query("VehicleVelocity + grass-move!").unwrap();
        assert!(q.contains("\"vehicle\"*") && q.contains("\"grass\"*"));
    }
}

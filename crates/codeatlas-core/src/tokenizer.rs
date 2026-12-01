/// Code-aware identifier tokenizer for SQLite FTS5 indexing and queries.
/// Splits `camelCase`, `PascalCase`, `snake_case`, `kebab-case`, and path separators
/// while preserving the normalized compound token for exact boosts.
pub fn tokenize_code(input: &str) -> String {
    let mut out = Vec::new();
    let mut word = String::new();

    let flush = |w: &mut String, out: &mut Vec<String>| {
        if w.is_empty() {
            return;
        }
        let lower = w.to_ascii_lowercase();
        out.push(lower.clone());

        // Split camelCase / PascalCase / digit boundaries
        let chars: Vec<char> = w.chars().collect();
        let mut start = 0usize;
        for i in 1..chars.len() {
            let prev = chars[i - 1];
            let curr = chars[i];
            let next = chars.get(i + 1).copied();
            let boundary = (prev.is_lowercase() && curr.is_uppercase())
                || (prev.is_uppercase()
                    && curr.is_uppercase()
                    && next.map(|n| n.is_lowercase()).unwrap_or(false))
                || (prev.is_alphabetic() && curr.is_ascii_digit())
                || (prev.is_ascii_digit() && curr.is_alphabetic());
            if boundary {
                let part: String = chars[start..i].iter().collect();
                let part_l = part.to_ascii_lowercase();
                if part_l.len() >= 2 && part_l != lower {
                    out.push(part_l);
                }
                start = i;
            }
        }
        if start > 0 && start < chars.len() {
            let tail: String = chars[start..].iter().collect();
            let tail_l = tail.to_ascii_lowercase();
            if tail_l.len() >= 2 && tail_l != lower {
                out.push(tail_l);
            }
        }
        w.clear();
    };

    for ch in input.chars() {
        if ch.is_alphanumeric() {
            word.push(ch);
        } else {
            flush(&mut word, &mut out);
        }
    }
    flush(&mut word, &mut out);

    out.join(" ")
}

/// Converts a user search query into a safe FTS5 MATCH expression using prefix matching.
pub fn build_fts_query(query: &str) -> Option<String> {
    let tokenized = tokenize_code(query);
    let mut terms: Vec<String> = Vec::new();
    for raw in tokenized.split_whitespace() {
        let cleaned: String = raw.chars().filter(|c| c.is_alphanumeric()).collect();
        if cleaned.len() >= 2 && !terms.contains(&cleaned) {
            terms.push(cleaned);
        }
    }
    if terms.is_empty() {
        return None;
    }
    // Use OR across terms so multi-word conceptual queries recall partial matches;
    // BM25 naturally ranks documents matching more terms much higher.
    let expr = terms
        .into_iter()
        .take(12)
        .map(|t| format!("\"{t}\"*"))
        .collect::<Vec<_>>()
        .join(" OR ");
    Some(expr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_camel_and_snake_case() {
        let t = tokenize_code("m_fVehicleVelocity FoliageBendShader");
        assert!(t.contains("vehicle"));
        assert!(t.contains("velocity"));
        assert!(t.contains("foliage"));
        assert!(t.contains("bend"));
        assert!(t.contains("shader"));
    }

    #[test]
    fn builds_safe_fts_query() {
        let q = build_fts_query("VehicleVelocity + grass-move!").unwrap();
        assert!(q.contains("\"vehicle\"*"));
        assert!(q.contains("\"grass\"*"));
    }
}

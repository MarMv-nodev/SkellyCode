/// Single-allocation code-aware identifier tokenizer for SQLite FTS5 indexing and queries.
pub fn tokenize_code(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len() + input.len() / 2);
    if input.is_ascii() {
        let b = input.as_bytes();
        let mut i = 0;
        while i < b.len() {
            while i < b.len() && !b[i].is_ascii_alphanumeric() {
                i += 1;
            }
            if i >= b.len() {
                break;
            }
            let ws = i;
            while i < b.len() && b[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let word = &b[ws..i];
            if !out.is_empty() {
                out.push(' ');
            }
            for &ch in word {
                out.push(ch.to_ascii_lowercase() as char);
            }
            let mut start = 0;
            for j in 1..=word.len() {
                let boundary = j == word.len() || {
                    let (p, c, n) = (word[j - 1], word[j], word.get(j + 1).copied());
                    (p.is_ascii_lowercase() && c.is_ascii_uppercase())
                        || (p.is_ascii_uppercase()
                            && c.is_ascii_uppercase()
                            && n.is_some_and(|x| x.is_ascii_lowercase()))
                        || (p.is_ascii_alphabetic() != c.is_ascii_alphabetic()
                            && (p.is_ascii_digit() || c.is_ascii_digit()))
                };
                if boundary {
                    if (start > 0 || j < word.len()) && (j - start) >= 2 && (j - start) < word.len()
                    {
                        out.push(' ');
                        for &ch in &word[start..j] {
                            out.push(ch.to_ascii_lowercase() as char);
                        }
                    }
                    start = j;
                }
            }
        }
        return out;
    }

    // Unicode fallback
    let mut word = Vec::new();
    let flush = |w: &mut Vec<char>, out: &mut String| {
        if w.is_empty() {
            return;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        for &ch in w.iter() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        }
        let mut start = 0;
        for i in 1..=w.len() {
            let boundary = i == w.len() || {
                let (p, c, n) = (w[i - 1], w[i], w.get(i + 1).copied());
                (p.is_lowercase() && c.is_uppercase())
                    || (p.is_uppercase() && c.is_uppercase() && n.is_some_and(char::is_lowercase))
                    || (p.is_alphabetic() != c.is_alphabetic()
                        && (p.is_ascii_digit() || c.is_ascii_digit()))
            };
            if boundary {
                if (start > 0 || i < w.len()) && (i - start) >= 2 && (i - start) < w.len() {
                    out.push(' ');
                    for &ch in &w[start..i] {
                        for lc in ch.to_lowercase() {
                            out.push(lc);
                        }
                    }
                }
                start = i;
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
    out
}

/// Converts a user search query into a safe FTS5 MATCH expression using prefix matching.
pub fn build_fts_query(query: &str) -> Option<String> {
    build_fts_query_op(query, " OR ", 1)
}

/// Same as `build_fts_query`, but joins multi-term queries with `AND` for fast exact-intersection first pass.
pub fn build_fts_query_and(query: &str) -> Option<String> {
    build_fts_query_op(query, " AND ", 2)
}

fn build_fts_query_op(query: &str, op: &str, min_terms: usize) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    for raw in tokenize_code(query).split_whitespace() {
        if raw.len() >= 2 && !terms.iter().any(|t| t == raw) {
            terms.push(raw.to_string());
            if terms.len() >= 12 {
                break;
            }
        }
    }
    (terms.len() >= min_terms).then(|| {
        let mut out = String::with_capacity(terms.len() * 13);
        for (i, t) in terms.iter().enumerate() {
            if i > 0 {
                out.push_str(op);
            }
            out.push('"');
            out.push_str(t);
            out.push_str("\"*");
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_camel_and_snake_case() {
        let t = tokenize_code("m_fVehicleVelocity FoliageBendShader");
        for tok in ["vehicle", "velocity", "foliage", "bend", "shader"] {
            assert!(t.contains(tok));
        }
    }

    #[test]
    fn builds_safe_fts_query() {
        let q = build_fts_query("VehicleVelocity + grass-move!").unwrap();
        assert!(q.contains("\"vehicle\"*") && q.contains("\"grass\"*"));
    }
}

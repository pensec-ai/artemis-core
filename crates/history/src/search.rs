//! Translate a user-typed search string into a valid FTS5 MATCH query.
//!
//! FTS5 supports boolean search but its syntax is picky: operators must be
//! uppercase and bare terms like `/login` need quoting (the slash trips the
//! parser). This normalises `and`/`or`/`not` to uppercase operators, passes
//! parens through, and quotes every other token as a literal phrase. A
//! structurally invalid query returns `Err`.

use anyhow::{anyhow, Result};

/// Translate a user-typed query into FTS5 MATCH syntax. Returns `Ok(None)`
/// when the input is empty or entirely whitespace; `Ok(Some(_))` on
/// successful translation; `Err` when the query is structurally invalid
/// (the caller typically wants to treat that as "no filter").
pub fn build_fts_query(input: &str) -> Result<Option<String>> {
    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Ok(None);
    }
    validate(&tokens)?;
    let mut out = String::new();
    for (i, tok) in tokens.iter().enumerate() {
        if i > 0 {
            // No space before a closing paren or after an opening one —
            // cosmetic, keeps the emitted query readable.
            let prev = &tokens[i - 1];
            let skip = matches!(tok, Tok::RParen) || matches!(prev, Tok::LParen);
            if !skip {
                out.push(' ');
            }
        }
        match tok {
            Tok::And => out.push_str("AND"),
            Tok::Or => out.push_str("OR"),
            Tok::Not => out.push_str("NOT"),
            Tok::LParen => out.push('('),
            Tok::RParen => out.push(')'),
            Tok::Phrase(p) => {
                out.push('"');
                // Escape any embedded double-quotes per FTS5 quoting rules
                // (double the quote character).
                for ch in p.chars() {
                    if ch == '"' {
                        out.push('"');
                        out.push('"');
                    } else {
                        out.push(ch);
                    }
                }
                out.push('"');
            }
        }
    }
    Ok(Some(out))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Phrase(String),
}

fn tokenize(input: &str) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '(' {
            chars.next();
            out.push(Tok::LParen);
            continue;
        }
        if c == ')' {
            chars.next();
            out.push(Tok::RParen);
            continue;
        }
        if c == '"' {
            chars.next();
            let mut phrase = String::new();
            let mut closed = false;
            for nc in chars.by_ref() {
                if nc == '"' {
                    closed = true;
                    break;
                }
                phrase.push(nc);
            }
            if !closed {
                return Err(anyhow!("unterminated quoted phrase"));
            }
            if !phrase.is_empty() {
                out.push(Tok::Phrase(phrase));
            }
            continue;
        }
        // Bare word — runs until whitespace or a structural char.
        let mut word = String::new();
        while let Some(&nc) = chars.peek() {
            if nc.is_whitespace() || nc == '(' || nc == ')' || nc == '"' {
                break;
            }
            word.push(nc);
            chars.next();
        }
        match word.to_ascii_lowercase().as_str() {
            "and" => out.push(Tok::And),
            "or" => out.push(Tok::Or),
            "not" => out.push(Tok::Not),
            "" => {}
            _ => out.push(Tok::Phrase(word)),
        }
    }
    Ok(out)
}

/// Catch obvious structural errors so we don't hand FTS5 something that
/// trips an `SqliteError::SqlParseError` in the hot path. We don't build
/// a full AST here — mismatched brackets and dangling binary operators
/// cover ~all of the real-world mistakes.
fn validate(tokens: &[Tok]) -> Result<()> {
    let mut depth: i32 = 0;
    for (i, t) in tokens.iter().enumerate() {
        match t {
            Tok::LParen => depth += 1,
            Tok::RParen => {
                depth -= 1;
                if depth < 0 {
                    return Err(anyhow!("unmatched ')'"));
                }
            }
            _ => {}
        }
        // AND / OR can't start or end the query, and can't sit next to
        // another AND/OR or a paren boundary. NOT is allowed at the
        // start of a sub-expression.
        let is_binary = matches!(t, Tok::And | Tok::Or);
        if is_binary {
            let prev = if i == 0 { None } else { tokens.get(i - 1) };
            let next = tokens.get(i + 1);
            if !prev.is_some_and(|p| matches!(p, Tok::Phrase(_) | Tok::RParen)) {
                return Err(anyhow!("'{:?}' without a preceding term", t));
            }
            if !next.is_some_and(|n| matches!(n, Tok::Phrase(_) | Tok::LParen | Tok::Not)) {
                return Err(anyhow!("'{:?}' without a following term", t));
            }
        }
    }
    if depth != 0 {
        return Err(anyhow!("unmatched '('"));
    }
    // Empty parens? `()` is syntactically fine but useless; FTS5 errors
    // on them so we pre-empt here.
    for pair in tokens.windows(2) {
        if matches!(pair, [Tok::LParen, Tok::RParen]) {
            return Err(anyhow!("empty group '()'"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &str) -> Option<String> {
        build_fts_query(s).unwrap()
    }

    #[test]
    fn empty_input_is_none() {
        assert_eq!(q(""), None);
        assert_eq!(q("   "), None);
    }

    #[test]
    fn bare_word_becomes_quoted_phrase() {
        assert_eq!(q("documentation"), Some("\"documentation\"".into()));
    }

    #[test]
    fn slash_paths_are_quoted() {
        assert_eq!(q("/login"), Some("\"/login\"".into()));
    }

    #[test]
    fn quoted_phrase_preserved() {
        assert_eq!(q("\"hello world\""), Some("\"hello world\"".into()));
    }

    #[test]
    fn explicit_and_or_not_uppercased() {
        assert_eq!(q("/login and 200"), Some("\"/login\" AND \"200\"".into()),);
        assert_eq!(q("html or json"), Some("\"html\" OR \"json\"".into()),);
        assert_eq!(q("200 not html"), Some("\"200\" NOT \"html\"".into()),);
    }

    #[test]
    fn parenthesised_grouping_and_mixed_operators() {
        // The example from the feature request.
        assert_eq!(
            q("(\"/login\" or \"/register\") and \"200\" not \"html\""),
            Some("(\"/login\" OR \"/register\") AND \"200\" NOT \"html\"".into()),
        );
    }

    #[test]
    fn operators_are_case_insensitive() {
        assert_eq!(
            q("/login AND /status Not error"),
            Some("\"/login\" AND \"/status\" NOT \"error\"".into()),
        );
    }

    #[test]
    fn rejects_unterminated_quote() {
        assert!(build_fts_query("\"unfinished").is_err());
    }

    #[test]
    fn rejects_unbalanced_paren() {
        assert!(build_fts_query("(a AND b").is_err());
        assert!(build_fts_query("a AND b)").is_err());
    }

    #[test]
    fn rejects_dangling_operator() {
        assert!(build_fts_query("AND foo").is_err());
        assert!(build_fts_query("foo OR").is_err());
    }

    #[test]
    fn rejects_empty_group() {
        assert!(build_fts_query("()").is_err());
    }
}

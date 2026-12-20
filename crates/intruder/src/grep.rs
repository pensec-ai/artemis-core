//! Per-row grep: one optional `MatchRule` (boolean column) and up to N
//! `ExtractRule`s (one string column each).
//!
//! All matching uses `regex::bytes::Regex` so binary responses (gzipped pages,
//! protobuf, octet streams) don't silently miss. Patterns are compiled once per
//! attack, not per response.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrepConfig {
    #[serde(default)]
    pub match_rule: Option<MatchRule>,
    #[serde(default)]
    pub extract_rules: Vec<ExtractRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchRule {
    pub pattern: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub negate: bool,
    #[serde(default)]
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractRule {
    pub name: String,
    pub pattern: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "default_group")]
    pub group: u32,
    #[serde(default)]
    pub case_insensitive: bool,
}

fn default_group() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Full,
    HeadersOnly,
    BodyOnly,
}

#[derive(Debug, thiserror::Error)]
pub enum GrepError {
    #[error("regex compile in {kind}: {error}")]
    RegexCompile { kind: String, error: String },
    #[error("too many extract rules: max 8, got {0}")]
    TooManyExtracts(usize),
}

/// Compiled rule set, hot-path cheap. Construct once per attack.
pub struct CompiledGrep {
    match_rule: Option<CompiledMatch>,
    extract_rules: Vec<CompiledExtract>,
}

struct CompiledMatch {
    regex: regex::bytes::Regex,
    scope: Scope,
    negate: bool,
}

struct CompiledExtract {
    regex: regex::bytes::Regex,
    scope: Scope,
    group: u32,
    /// Held so the result struct can echo column headers without a separate
    /// list passed through every layer.
    pub name: String,
}

const MAX_EXTRACT_RULES: usize = 8;

impl CompiledGrep {
    pub fn compile(config: &GrepConfig) -> Result<Self, GrepError> {
        if config.extract_rules.len() > MAX_EXTRACT_RULES {
            return Err(GrepError::TooManyExtracts(config.extract_rules.len()));
        }
        let match_rule = config
            .match_rule
            .as_ref()
            .map(|m| -> Result<CompiledMatch, GrepError> {
                Ok(CompiledMatch {
                    regex: build_regex(&m.pattern, m.case_insensitive, "match_rule")?,
                    scope: m.scope,
                    negate: m.negate,
                })
            })
            .transpose()?;
        let mut extract_rules = Vec::with_capacity(config.extract_rules.len());
        for r in &config.extract_rules {
            extract_rules.push(CompiledExtract {
                regex: build_regex(&r.pattern, r.case_insensitive, "extract_rule")?,
                scope: r.scope,
                group: r.group,
                name: r.name.clone(),
            });
        }
        Ok(Self {
            match_rule,
            extract_rules,
        })
    }

    pub fn extract_names(&self) -> Vec<String> {
        self.extract_rules.iter().map(|e| e.name.clone()).collect()
    }

    pub fn run(&self, response: &[u8]) -> GrepOutput {
        let split = split_head_body(response);
        let matched = self
            .match_rule
            .as_ref()
            .map(|m| {
                let bytes = scope_slice(&split, m.scope);
                let hit = m.regex.is_match(bytes);
                hit ^ m.negate
            })
            .unwrap_or(false);

        let extracted: Vec<Option<String>> = self
            .extract_rules
            .iter()
            .map(|e| {
                let bytes = scope_slice(&split, e.scope);
                e.regex.captures(bytes).and_then(|caps| {
                    caps.get(e.group as usize)
                        .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string())
                })
            })
            .collect();

        GrepOutput { matched, extracted }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GrepOutput {
    pub matched: bool,
    pub extracted: Vec<Option<String>>,
}

fn build_regex(
    pattern: &str,
    case_insensitive: bool,
    kind: &str,
) -> Result<regex::bytes::Regex, GrepError> {
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|e| GrepError::RegexCompile {
            kind: kind.into(),
            error: e.to_string(),
        })
}

struct HeadBody<'a> {
    head: &'a [u8],
    body: &'a [u8],
    full: &'a [u8],
}

/// Locate the head/body boundary on either CRLFCRLF or LFLF. If neither
/// terminator exists (truncated response, raw stream), treat the whole
/// payload as the head and leave body empty.
fn split_head_body(response: &[u8]) -> HeadBody<'_> {
    let crlf = response.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = response.windows(2).position(|w| w == b"\n\n");
    let split = match (crlf, lf) {
        (Some(c), Some(l)) if c <= l => Some((c, c + 4)),
        (Some(c), None) => Some((c, c + 4)),
        (_, Some(l)) => Some((l, l + 2)),
        (None, None) => None,
    };
    match split {
        Some((head_end, body_start)) => HeadBody {
            head: &response[..head_end],
            body: &response[body_start..],
            full: response,
        },
        None => HeadBody {
            head: response,
            body: &[],
            full: response,
        },
    }
}

fn scope_slice<'a>(split: &HeadBody<'a>, scope: Scope) -> &'a [u8] {
    match scope {
        Scope::Full => split.full,
        Scope::HeadersOnly => split.head,
        Scope::BodyOnly => split.body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_match(pattern: &str, scope: Scope, negate: bool) -> GrepConfig {
        GrepConfig {
            match_rule: Some(MatchRule {
                pattern: pattern.into(),
                scope,
                negate,
                case_insensitive: false,
            }),
            extract_rules: vec![],
        }
    }

    #[test]
    fn full_scope_match_hits_body() {
        let cg = CompiledGrep::compile(&cfg_match("admin", Scope::Full, false)).unwrap();
        let resp = b"HTTP/1.1 200 OK\r\n\r\n{\"role\":\"admin\"}";
        assert!(cg.run(resp).matched);
    }

    #[test]
    fn negate_flips_result() {
        let cg = CompiledGrep::compile(&cfg_match("admin", Scope::Full, true)).unwrap();
        assert!(!cg.run(b"HTTP/1.1 200 OK\r\n\r\nadmin").matched);
        assert!(cg.run(b"HTTP/1.1 200 OK\r\n\r\nuser").matched);
    }

    #[test]
    fn headers_scope_excludes_body() {
        let cg = CompiledGrep::compile(&cfg_match("admin", Scope::HeadersOnly, false)).unwrap();
        let resp = b"HTTP/1.1 200 OK\r\nX-Role: user\r\n\r\nadmin";
        assert!(!cg.run(resp).matched);
    }

    #[test]
    fn body_scope_excludes_headers() {
        let cg = CompiledGrep::compile(&cfg_match("admin", Scope::BodyOnly, false)).unwrap();
        let resp = b"HTTP/1.1 200 OK\r\nX-Role: admin\r\n\r\nuser";
        assert!(!cg.run(resp).matched);
    }

    #[test]
    fn binary_response_matches_via_bytes_regex() {
        // Arbitrary binary body with embedded NUL — `regex::Regex` would refuse
        // to operate on this, but `regex::bytes::Regex` is fine.
        let cg =
            CompiledGrep::compile(&cfg_match("token=([a-z0-9]+)", Scope::Full, false)).unwrap();
        let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        resp.extend_from_slice(&[0x00, 0x01, 0x02]);
        resp.extend_from_slice(b"token=deadbeef");
        resp.push(0xff);
        assert!(cg.run(&resp).matched);
    }

    #[test]
    fn extract_capture_group_populates_column() {
        let cfg = GrepConfig {
            match_rule: None,
            extract_rules: vec![ExtractRule {
                name: "session".into(),
                pattern: "session=([a-f0-9]+)".into(),
                scope: Scope::Full,
                group: 1,
                case_insensitive: false,
            }],
        };
        let cg = CompiledGrep::compile(&cfg).unwrap();
        let out = cg.run(b"HTTP/1.1 200 OK\r\nSet-Cookie: session=deadbeef\r\n\r\nbody");
        assert_eq!(out.extracted, vec![Some("deadbeef".into())]);
    }

    #[test]
    fn extract_returns_none_when_no_match() {
        let cfg = GrepConfig {
            match_rule: None,
            extract_rules: vec![ExtractRule {
                name: "x".into(),
                pattern: "missing=(\\w+)".into(),
                scope: Scope::Full,
                group: 1,
                case_insensitive: false,
            }],
        };
        let cg = CompiledGrep::compile(&cfg).unwrap();
        let out = cg.run(b"HTTP/1.1 200 OK\r\n\r\nbody");
        assert_eq!(out.extracted, vec![None]);
    }

    #[test]
    fn too_many_extract_rules_rejected() {
        let cfg = GrepConfig {
            match_rule: None,
            extract_rules: (0..9)
                .map(|i| ExtractRule {
                    name: format!("c{i}"),
                    pattern: ".".into(),
                    scope: Scope::Full,
                    group: 0,
                    case_insensitive: false,
                })
                .collect(),
        };
        assert!(matches!(
            CompiledGrep::compile(&cfg),
            Err(GrepError::TooManyExtracts(9))
        ));
    }

    #[test]
    fn split_with_lflf_terminator() {
        let cg = CompiledGrep::compile(&cfg_match("admin", Scope::HeadersOnly, false)).unwrap();
        let resp = b"HTTP/1.1 200 OK\nX-Role: admin\n\nbody";
        assert!(cg.run(resp).matched);
    }
}

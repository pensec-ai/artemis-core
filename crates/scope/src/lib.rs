//! Scope is a *hard gate at the HTTP egress point inside the core engine*,
//! never at the agent or plugin layer. A jailbroken agent cannot route around
//! it because the check runs on every outbound packet.
//!
//! Hot-path matching uses Aho-Corasick over literal host suffixes plus a
//! `RegexSet` for regex rules; the compiled set sits behind `ArcSwap` so rule
//! updates are lock-free.

mod path;

use aho_corasick::AhoCorasick;
use arc_swap::ArcSwap;
use path::{PathForms, PathPrefix};
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("invalid regex: {0}")]
    Regex(#[from] regex::Error),
    #[error("invalid url: {0}")]
    Url(String),
    #[error("aho-corasick build: {0}")]
    Ac(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRule {
    pub include: bool,
    /// Match host by literal suffix (e.g. ".example.com" matches a.b.example.com).
    /// Use empty string for any host.
    #[serde(default)]
    pub host_suffix: Option<String>,
    /// Optional regex over the full host. With a suffix too, both must match.
    #[serde(default)]
    pub host_regex: Option<String>,
    /// Optional path prefix.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Optional protocol restriction.
    #[serde(default)]
    pub https_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeConfig {
    pub rules: Vec<ScopeRule>,
}

struct CompiledRule {
    include: bool,
    suffix_idx: Option<usize>, // index into suffix_ac
    regex_idx: Option<usize>,  // index into host_regex_set
    path_prefix: Option<PathPrefix>,
    https_only: bool,
}

pub struct CompiledScope {
    rules: Vec<CompiledRule>,
    suffix_ac: Option<AhoCorasick>,
    suffixes: Vec<String>,
    host_regex_set: Option<RegexSet>,
}

/// Normalise a host for scope matching: strip a single trailing `.` (the
/// explicit-root FQDN form — `example.com.` is the same host as
/// `example.com`), drop IPv6 literal brackets and lowercase it.
///
/// Without this, an attacker-supplied `admin.example.com.` matches neither an
/// include nor an exclude suffix rule, so under a broad include plus a suffix
/// exclude the excluded host would still be allowed.
fn normalize_host(host: &str) -> String {
    strip_brackets(host.strip_suffix('.').unwrap_or(host)).to_ascii_lowercase()
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// A host matches a (bare, dot-stripped) suffix only on a label boundary:
/// either the whole host equals the suffix, or the host ends with `.suffix`.
/// This prevents `example.com` from matching `evil-example.com`.
fn host_suffix_matches(host: &str, bare_suffix: &str) -> bool {
    if bare_suffix.is_empty() {
        return true;
    }
    if host.len() == bare_suffix.len() {
        host.eq_ignore_ascii_case(bare_suffix)
    } else if host.len() > bare_suffix.len() {
        let (prefix, tail) = host.split_at(host.len() - bare_suffix.len());
        prefix.ends_with('.') && tail.eq_ignore_ascii_case(bare_suffix)
    } else {
        false
    }
}

impl CompiledScope {
    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            suffix_ac: None,
            suffixes: Vec::new(),
            host_regex_set: None,
        }
    }

    pub fn compile(cfg: &ScopeConfig) -> Result<Self, ScopeError> {
        let mut suffixes = Vec::new();
        // Map a bare suffix literal to its single index in `suffixes`, so that
        // multiple rules sharing a byte-identical suffix all point at the *same*
        // Aho-Corasick pattern. Without this de-duplication the automaton holds
        // the literal more than once and the hot-path scan only ever reports one
        // of those pattern ids, silently disarming every later rule keyed on the
        // same suffix (e.g. an include and an exclude both on `example.com`).
        let mut suffix_index: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut regexes = Vec::new();
        let mut rules = Vec::with_capacity(cfg.rules.len());

        for r in &cfg.rules {
            // Normalise the suffix to its bare label form (strip a leading dot).
            // An empty/dot-only suffix is a wildcard — represented as "no host
            // constraint" (suffix_idx = None) rather than an empty Aho-Corasick
            // pattern, so it matches every host explicitly.
            let suffix_idx = r.host_suffix.as_ref().and_then(|s| {
                let bare = strip_brackets(s.trim_matches('.'));
                if bare.is_empty() {
                    None
                } else {
                    let idx = *suffix_index.entry(bare.to_string()).or_insert_with(|| {
                        suffixes.push(bare.to_string());
                        suffixes.len() - 1
                    });
                    Some(idx)
                }
            });
            let regex_idx = r.host_regex.as_ref().map(|re| {
                regexes.push(re.clone());
                regexes.len() - 1
            });
            rules.push(CompiledRule {
                include: r.include,
                suffix_idx,
                regex_idx,
                path_prefix: r.path_prefix.as_deref().map(PathPrefix::new),
                https_only: r.https_only,
            });
        }

        let suffix_ac = if suffixes.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&suffixes)
                    .map_err(|e| ScopeError::Ac(e.to_string()))?,
            )
        };
        let host_regex_set = if regexes.is_empty() {
            None
        } else {
            Some(RegexSet::new(&regexes)?)
        };
        Ok(Self {
            rules,
            suffix_ac,
            suffixes,
            host_regex_set,
        })
    }

    /// Returns `true` if the URL is in scope. `path` is the request target as
    /// sent, in origin or absolute form, with or without a query. Default-deny
    /// when there are no include rules at all, which matches the operator
    /// expectation that "no scope rules" means "I haven't authorised anything".
    pub fn is_in_scope(&self, scheme: &str, host: &str, _port: u16, path: &str) -> bool {
        let forms = PathForms::new(path);
        self.decide(scheme, host, |r| match &r.path_prefix {
            None => true,
            Some(prefix) if r.include => forms.surely_under(prefix),
            Some(prefix) => forms.maybe_under(prefix),
        })
    }

    /// Returns `true` if at least part of the host is in scope: some include
    /// covers it, whatever its path, and no exclude removes all of it. For
    /// connection-level decisions made before a request path is known.
    pub fn is_host_in_scope(&self, scheme: &str, host: &str) -> bool {
        self.decide(scheme, host, |r| {
            r.include || r.path_prefix.as_ref().is_none_or(PathPrefix::is_root)
        })
    }

    /// Returns `true` if every path on the host is in scope. For requests whose
    /// path cannot be determined.
    pub fn is_whole_host_in_scope(&self, scheme: &str, host: &str) -> bool {
        self.decide(scheme, host, |r| {
            !r.include || r.path_prefix.as_ref().is_none_or(PathPrefix::is_root)
        })
    }

    /// Allowed when an include applies and no exclude does.
    fn decide(
        &self,
        scheme: &str,
        host: &str,
        path_matches: impl Fn(&CompiledRule) -> bool,
    ) -> bool {
        let mut allowed = false;

        // Normalise once so a trailing-dot / mixed-case FQDN is matched the
        // same as its canonical form by both include and exclude rules.
        let normalized = normalize_host(host);
        let host = normalized.as_str();

        // Match host suffix candidates once. Aho-Corasick finds substring
        // candidates; we then require a *label-boundary* match so a rule for
        // `example.com` matches `example.com` and `api.example.com` but NOT
        // `evil-example.com`.
        //
        // We iterate with `find_overlapping_iter` (not the non-overlapping
        // `find_iter`): several suffix patterns can match at overlapping
        // positions in the same host (e.g. `example.com` and
        // `admin.example.com` both match `admin.example.com`). The
        // non-overlapping scan reports only one pattern per text position and
        // would drop the others, leaving their rules inert. Overlapping
        // iteration reports every matching pattern id, and the label-boundary
        // filter below discards the ones that are not on a real label edge.
        let suffix_hits: Vec<usize> = if let Some(ac) = &self.suffix_ac {
            ac.find_overlapping_iter(host)
                .filter(|m| {
                    let suf = &self.suffixes[m.pattern().as_usize()];
                    host_suffix_matches(host, suf)
                })
                .map(|m| m.pattern().as_usize())
                .collect()
        } else {
            Vec::new()
        };

        let regex_hits: Vec<usize> = if let Some(rs) = &self.host_regex_set {
            rs.matches(host).into_iter().collect()
        } else {
            Vec::new()
        };

        for r in &self.rules {
            let applies = r.suffix_idx.is_none_or(|i| suffix_hits.contains(&i))
                && r.regex_idx.is_none_or(|i| regex_hits.contains(&i))
                && (!r.https_only || scheme == "https")
                && path_matches(r);
            if !applies {
                continue;
            }
            // Exclude wins over include when both match.
            if !r.include {
                return false;
            }
            allowed = true;
        }
        allowed
    }
}

/// A live scope handle: mutate by swapping the inner Arc with `ArcSwap`.
pub struct ScopeGuard {
    inner: ArcSwap<CompiledScope>,
}

impl ScopeGuard {
    pub fn new(scope: CompiledScope) -> Self {
        Self {
            inner: ArcSwap::from_pointee(scope),
        }
    }

    pub fn replace(&self, scope: CompiledScope) {
        self.inner.store(Arc::new(scope));
    }

    pub fn snapshot(&self) -> Arc<CompiledScope> {
        self.inner.load_full()
    }

    pub fn is_in_scope(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        self.snapshot().is_in_scope(scheme, host, port, path)
    }

    /// See [`CompiledScope::is_host_in_scope`].
    pub fn is_host_in_scope(&self, scheme: &str, host: &str) -> bool {
        self.snapshot().is_host_in_scope(scheme, host)
    }

    /// See [`CompiledScope::is_whole_host_in_scope`].
    pub fn is_whole_host_in_scope(&self, scheme: &str, host: &str) -> bool {
        self.snapshot().is_whole_host_in_scope(scheme, host)
    }
}

impl Default for ScopeGuard {
    fn default() -> Self {
        Self::new(CompiledScope::empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_scope_denies_all() {
        let g = ScopeGuard::default();
        assert!(!g.is_in_scope("https", "example.com", 443, "/"));
    }

    #[test]
    fn suffix_include() {
        let cfg = ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some("example.com".into()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        };
        let scope = CompiledScope::compile(&cfg).unwrap();
        let g = ScopeGuard::new(scope);
        assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
        assert!(!g.is_in_scope("https", "example.org", 443, "/"));
    }

    #[test]
    fn suffix_matches_only_on_label_boundary() {
        let cfg = ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some("example.com".into()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        };
        let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
        // In scope: exact + proper subdomains, case-insensitive.
        assert!(g.is_in_scope("https", "example.com", 443, "/"));
        assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
        assert!(g.is_in_scope("https", "API.Example.Com", 443, "/"));
        // Out of scope: lookalikes that merely end with the string.
        assert!(!g.is_in_scope("https", "evil-example.com", 443, "/"));
        assert!(!g.is_in_scope("https", "notexample.com", 443, "/"));
        assert!(!g.is_in_scope("https", "example.com.evil.net", 443, "/"));
    }

    #[test]
    fn dotted_suffix_normalises_to_bare() {
        let cfg = ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some(".example.com".into()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        };
        let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
        assert!(g.is_in_scope("https", "example.com", 443, "/"));
        assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
        assert!(!g.is_in_scope("https", "evil-example.com", 443, "/"));
    }

    #[test]
    fn empty_suffix_is_wildcard() {
        let cfg = ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some(String::new()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        };
        let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
        assert!(g.is_in_scope("https", "anything.test", 443, "/"));
        assert!(g.is_in_scope("http", "10.0.0.1", 80, "/"));
    }

    #[test]
    fn trailing_dot_fqdn_matches_suffix_include_like_dotless() {
        let cfg = ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some("example.com".into()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        };
        let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
        // Trailing-dot and mixed-case forms match just like the bare host.
        assert!(g.is_in_scope("https", "example.com.", 443, "/"));
        assert!(g.is_in_scope("https", "api.example.com.", 443, "/"));
        assert!(g.is_in_scope("https", "API.Example.Com.", 443, "/"));
        // A lookalike with a trailing dot is still out of scope.
        assert!(!g.is_in_scope("https", "evil-example.com.", 443, "/"));
    }

    #[test]
    fn trailing_dot_fqdn_cannot_bypass_suffix_exclude() {
        // Broad include (wildcard) + a suffix exclude: the excluded host
        // must stay excluded even when presented with a trailing dot.
        let cfg = ScopeConfig {
            rules: vec![
                ScopeRule {
                    include: true,
                    host_suffix: Some(String::new()), // wildcard: allow all
                    host_regex: None,
                    path_prefix: None,
                    https_only: false,
                },
                ScopeRule {
                    include: false,
                    host_suffix: Some("admin.example.com".into()),
                    host_regex: None,
                    path_prefix: None,
                    https_only: false,
                },
            ],
        };
        let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
        // A normal host is allowed.
        assert!(g.is_in_scope("https", "public.example.com", 443, "/"));
        // Both the dotless and trailing-dot forms of the excluded host are
        // refused — previously the trailing-dot form slipped through.
        assert!(!g.is_in_scope("https", "admin.example.com", 443, "/"));
        assert!(!g.is_in_scope("https", "admin.example.com.", 443, "/"));
        assert!(!g.is_in_scope("https", "ADMIN.example.com.", 443, "/"));
    }

    #[test]
    fn exclude_overrides_include() {
        let cfg = ScopeConfig {
            rules: vec![
                ScopeRule {
                    include: true,
                    host_suffix: Some("example.com".into()),
                    host_regex: None,
                    path_prefix: None,
                    https_only: false,
                },
                ScopeRule {
                    include: false,
                    host_suffix: Some("admin.example.com".into()),
                    host_regex: None,
                    path_prefix: None,
                    https_only: false,
                },
            ],
        };
        let scope = CompiledScope::compile(&cfg).unwrap();
        let g = ScopeGuard::new(scope);
        assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
        assert!(!g.is_in_scope("https", "admin.example.com", 443, "/"));
    }

    #[test]
    fn path_excludes_ignore_case_and_includes_do_not() {
        let rule = |include, path: &str| ScopeRule {
            include,
            host_suffix: Some("example.com".into()),
            host_regex: None,
            path_prefix: Some(path.into()),
            https_only: false,
        };
        let cfg = ScopeConfig {
            rules: vec![rule(true, "/app"), rule(false, "/app/admin")],
        };
        let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
        assert!(g.is_in_scope("https", "example.com", 443, "/app/users"));
        assert!(!g.is_in_scope("https", "example.com", 443, "/app/ADMIN/x"));
        assert!(!g.is_in_scope("https", "example.com", 443, "/APP/users"));
    }
}

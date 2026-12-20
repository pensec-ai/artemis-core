//! Integration tests for the scope include/exclude ruleset.
//!
//! These exercise the public API (`ScopeConfig` / `ScopeRule` / `CompiledScope`
//! / `ScopeGuard`) the way a caller wires it, covering the real matching
//! semantics the engine implements: default-deny, host-suffix label-boundary
//! matching, host regex, path-prefix, scheme (`https_only`), exclude-over-include
//! precedence, and the fact that the port argument is intentionally ignored.

use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};

/// Convenience: build a rule with only the fields a test cares about.
fn rule(include: bool) -> ScopeRule {
    ScopeRule {
        include,
        host_suffix: None,
        host_regex: None,
        path_prefix: None,
        https_only: false,
    }
}

fn guard(rules: Vec<ScopeRule>) -> ScopeGuard {
    ScopeGuard::new(CompiledScope::compile(&ScopeConfig { rules }).unwrap())
}

// ---------------------------------------------------------------------------
// Default-deny
// ---------------------------------------------------------------------------

#[test]
fn empty_config_denies_everything() {
    let g = guard(vec![]);
    assert!(!g.is_in_scope("https", "example.com", 443, "/"));
    assert!(!g.is_in_scope("http", "10.0.0.1", 80, "/"));
    assert!(!g.is_in_scope("https", "", 443, "/"));
}

#[test]
fn exclude_only_config_denies_everything() {
    // Rules that contain no include at all can never put anything in scope:
    // `any_include` stays false.
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(false)
    }]);
    assert!(!g.is_in_scope("https", "example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "other.net", 443, "/"));
}

#[test]
fn include_present_but_host_unmatched_is_denied() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(true)
    }]);
    assert!(!g.is_in_scope("https", "example.org", 443, "/"));
}

// ---------------------------------------------------------------------------
// Host-suffix matching (label boundary)
// ---------------------------------------------------------------------------

#[test]
fn suffix_include_exact_and_subdomain() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
    assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
    assert!(g.is_in_scope("https", "a.b.c.example.com", 443, "/"));
    // Case-insensitive.
    assert!(g.is_in_scope("https", "API.Example.COM", 443, "/"));
}

#[test]
fn suffix_rejects_lookalike_hosts() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(true)
    }]);
    // Merely ending with the string is not enough; it must be on a label edge.
    assert!(!g.is_in_scope("https", "evil-example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "notexample.com", 443, "/"));
    // Suffix appearing mid-host does not count.
    assert!(!g.is_in_scope("https", "example.com.evil.net", 443, "/"));
}

#[test]
fn leading_dot_suffix_is_normalised_to_bare_label() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some(".example.com".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
    assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "evil-example.com", 443, "/"));
}

#[test]
fn empty_and_dot_only_suffix_are_wildcards() {
    for s in ["", "."] {
        let g = guard(vec![ScopeRule {
            host_suffix: Some(s.into()),
            ..rule(true)
        }]);
        assert!(
            g.is_in_scope("https", "anything.test", 443, "/"),
            "suffix {s:?} should be a wildcard",
        );
        assert!(g.is_in_scope("http", "192.168.1.1", 80, "/x"));
    }
}

#[test]
fn trailing_dot_fqdn_matches_like_bare_host() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "example.com.", 443, "/"));
    assert!(g.is_in_scope("https", "api.example.com.", 443, "/"));
    assert!(!g.is_in_scope("https", "evil-example.com.", 443, "/"));
}

// ---------------------------------------------------------------------------
// Host regex
// ---------------------------------------------------------------------------

#[test]
fn host_regex_include_matches() {
    let g = guard(vec![ScopeRule {
        host_regex: Some(r"^(dev|stage)\.corp\.internal$".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "dev.corp.internal", 443, "/"));
    assert!(g.is_in_scope("https", "stage.corp.internal", 443, "/"));
    assert!(!g.is_in_scope("https", "prod.corp.internal", 443, "/"));
}

#[test]
fn host_regex_is_unanchored_by_default() {
    // The engine runs the regex as a search (RegexSet), so an un-anchored
    // pattern matches as a substring. Document that real behaviour.
    let g = guard(vec![ScopeRule {
        host_regex: Some(r"example".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "myexample.org", 443, "/"));
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "sample.com", 443, "/"));
}

#[test]
fn host_regex_matches_against_normalised_lowercased_host() {
    // The host is lowercased and trailing-dot-stripped before the regex runs,
    // so a lowercase-only anchored pattern still matches a mixed-case FQDN.
    let g = guard(vec![ScopeRule {
        host_regex: Some(r"^host\.example\.com$".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "HOST.Example.Com.", 443, "/"));
}

#[test]
fn suffix_and_regex_on_one_rule_must_both_match() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        host_regex: Some(r"^api\.".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "www.example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "api.other.net", 443, "/"));
}

#[test]
fn ipv6_literals_match_with_or_without_brackets() {
    for suffix in ["::1", "[::1]"] {
        let g = guard(vec![ScopeRule {
            host_suffix: Some(suffix.into()),
            ..rule(true)
        }]);
        assert!(g.is_in_scope("http", "::1", 80, "/"));
        assert!(g.is_in_scope("http", "[::1]", 80, "/"));
        assert!(!g.is_in_scope("http", "[::2]", 80, "/"));
    }
}

#[test]
fn empty_suffix_falls_through_to_regex_on_same_rule() {
    // An empty suffix compiles to "no host constraint from the suffix", so the
    // regex is what actually gates the rule.
    let g = guard(vec![ScopeRule {
        host_suffix: Some(String::new()),
        host_regex: Some(r"^only\.this$".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "only.this", 443, "/"));
    assert!(!g.is_in_scope("https", "not.this", 443, "/"));
}

// ---------------------------------------------------------------------------
// Path prefix
// ---------------------------------------------------------------------------

#[test]
fn include_with_path_prefix_gates_on_path() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        path_prefix: Some("/api/".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "example.com", 443, "/api/users"));
    assert!(g.is_in_scope("https", "example.com", 443, "/api/"));
    // Outside the prefix the include does not apply -> default-deny.
    assert!(!g.is_in_scope("https", "example.com", 443, "/admin"));
    assert!(!g.is_in_scope("https", "example.com", 443, "/"));
}

#[test]
fn exclude_path_prefix_only_removes_that_subtree() {
    // Wildcard include so the exclude carries the only literal suffix. The
    // duplicate-suffix case (an exclude that reuses the include's suffix
    // string) is covered by `exclude_with_duplicate_host_suffix_string_is_honored`.
    let g = guard(vec![
        ScopeRule {
            host_suffix: Some(String::new()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            path_prefix: Some("/admin".into()),
            ..rule(false)
        },
    ]);
    assert!(g.is_in_scope("https", "example.com", 443, "/public"));
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
    // The excluded subtree (and anything prefixed by it) is out of scope.
    assert!(!g.is_in_scope("https", "example.com", 443, "/admin"));
    assert!(!g.is_in_scope("https", "example.com", 443, "/admin/users"));
}

/// `example.com` with `path_prefix` on an include or exclude rule.
fn with_path(include: bool, path_prefix: &str) -> ScopeRule {
    ScopeRule {
        host_suffix: Some("example.com".into()),
        path_prefix: Some(path_prefix.into()),
        ..rule(include)
    }
}

#[test]
fn path_exclude_covers_every_spelling_of_the_path() {
    for prefix in ["/admin", "admin", "/%61dmin", "//admin"] {
        let g = guard(vec![with_path(true, "/"), with_path(false, prefix)]);
        for target in [
            "/admin",
            "//admin",
            "///admin/users",
            "/%61dmin",
            "/%2561dmin",
            "/%2fadmin",
            "/x/../admin",
            "/x/%2e%2e/admin",
            "/x/..%2fadmin",
            "/x/..;/admin",
            "/;a=b/admin",
            "/./admin",
            "/../admin",
            "/x\\..\\admin",
            "/x#/../admin",
            "/admin#/../x",
            "/admin/../x",
            "admin",
            "http://example.com/admin",
            "HTTP://user@example.com:80//admin?x=1",
            "http:/admin",
        ] {
            assert!(
                !g.is_in_scope("https", "example.com", 443, target),
                "{target} under {prefix}"
            );
        }
        for target in [
            "/",
            "*",
            "/public",
            "/x/admin",
            "/?next=/admin",
            "/?next=/../admin",
            "/go/http://example.com/admin",
            "http://example.com",
            "http://example.com/public",
            "http://example.com?x=/admin",
        ] {
            assert!(
                g.is_in_scope("https", "example.com", 443, target),
                "{target} outside {prefix}"
            );
        }
    }
}

#[test]
fn path_include_cannot_be_climbed_out_of() {
    let g = guard(vec![with_path(true, "/api/")]);
    for target in [
        "/api/../admin",
        "/api/..%2fadmin",
        "/api/%252e%252e/admin",
        "/api/..;/admin",
        "/api/../admin#/../api/x",
        "/api/..",
    ] {
        assert!(
            !g.is_in_scope("https", "example.com", 443, target),
            "{target}"
        );
    }
    for target in [
        "/api/x",
        "//api/x",
        "/%61pi/x",
        "/api/a/../b",
        "/api/.",
        "/api/q?file=../../etc/passwd",
        "http://example.com/api/x",
    ] {
        assert!(
            g.is_in_scope("https", "example.com", 443, target),
            "{target}"
        );
    }
}

#[test]
fn query_prefixes_still_match() {
    let g = guard(vec![
        with_path(true, "/"),
        with_path(false, "/index.php?action=delete"),
    ]);
    for (target, allowed) in [
        ("/index.php?action=delete&id=1", false),
        ("//index.php?action=%64elete", false),
        ("/index.php?action=view", true),
    ] {
        assert_eq!(
            g.is_in_scope("https", "example.com", 443, target),
            allowed,
            "{target}"
        );
    }
}

#[test]
fn host_level_checks_ignore_or_require_paths() {
    let cases = [
        (vec![with_path(true, "/api/")], true, false),
        (
            vec![with_path(true, "/"), with_path(false, "/admin")],
            true,
            false,
        ),
        (vec![with_path(true, "/")], true, true),
        (
            vec![with_path(true, "/api/"), with_path(false, "/")],
            false,
            false,
        ),
        (vec![], false, false),
    ];
    for (i, (rules, any, whole)) in cases.into_iter().enumerate() {
        let g = guard(rules);
        assert_eq!(g.is_host_in_scope("https", "example.com"), any, "{i}");
        assert_eq!(
            g.is_whole_host_in_scope("https", "example.com"),
            whole,
            "{i}"
        );
        assert!(!g.is_host_in_scope("https", "other.net"));
    }
}

#[test]
fn exclude_with_duplicate_host_suffix_string_is_honored() {
    // Regression test for a fixed scope-enforcement gap:
    //
    // When two rules carry the *identical* `host_suffix` string, the compiled
    // Aho-Corasick suffix set used to hold that literal twice while the
    // non-overlapping `find_iter` scan reported only the first (lowest-index)
    // pattern per text position. The later rule's `suffix_idx` never landed in
    // `suffix_hits`, so an exclude that duplicated the include's suffix was
    // silently inert and the excluded target stayed IN scope.
    //
    // The fix de-duplicates suffix literals (every rule sharing a suffix points
    // at one pattern id) and scans with `find_overlapping_iter`, so an exclude
    // keyed on the same literal as an include now fires.
    let whole = guard(vec![
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(false)
        },
    ]);
    // The exclude removes the whole host — exclude wins over include.
    assert!(!whole.is_in_scope("https", "example.com", 443, "/"));
    assert!(!whole.is_in_scope("https", "api.example.com", 443, "/"));

    let subtree = guard(vec![
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            path_prefix: Some("/admin".into()),
            ..rule(false)
        },
    ]);
    // The /admin subtree is excluded, but the rest of the host stays included.
    assert!(!subtree.is_in_scope("https", "example.com", 443, "/admin"));
    assert!(!subtree.is_in_scope("https", "example.com", 443, "/admin/users"));
    assert!(subtree.is_in_scope("https", "example.com", 443, "/"));
    assert!(subtree.is_in_scope("https", "example.com", 443, "/public"));
}

#[test]
fn include_host_then_exclude_same_whole_suffix_excludes() {
    // The canonical "include a host, then take it back out" config, keyed on the
    // exact same suffix literal on both rules.
    let g = guard(vec![
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(false)
        },
    ]);
    assert!(!g.is_in_scope("https", "example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "deep.sub.example.com", 443, "/anything"));
    // A host outside the suffix was never in scope to begin with.
    assert!(!g.is_in_scope("https", "example.org", 443, "/"));
}

#[test]
fn three_rules_sharing_one_suffix_are_all_active() {
    // Three rules keyed on the identical suffix literal must all be live: two
    // path-scoped excludes plus the broad include. De-duplication collapses the
    // literal to one pattern id that every rule references.
    let g = guard(vec![
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            path_prefix: Some("/admin".into()),
            ..rule(false)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            path_prefix: Some("/internal".into()),
            ..rule(false)
        },
    ]);
    // Both path-scoped excludes fire.
    assert!(!g.is_in_scope("https", "example.com", 443, "/admin"));
    assert!(!g.is_in_scope("https", "example.com", 443, "/internal/metrics"));
    // Everything else under the included suffix stays in scope.
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
    assert!(g.is_in_scope("https", "api.example.com", 443, "/public"));
}

// ---------------------------------------------------------------------------
// Scheme / https_only
// ---------------------------------------------------------------------------

#[test]
fn https_only_include_rejects_http() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        https_only: true,
        ..rule(true)
    }]);
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
    assert!(!g.is_in_scope("http", "example.com", 80, "/"));
    // A scheme that is neither http nor https is also not "https".
    assert!(!g.is_in_scope("ws", "example.com", 80, "/"));
}

#[test]
fn non_https_only_include_allows_any_scheme() {
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(true)
    }]);
    assert!(g.is_in_scope("http", "example.com", 80, "/"));
    assert!(g.is_in_scope("https", "example.com", 443, "/"));
}

#[test]
fn https_only_on_exclude_narrows_the_exclusion_to_https() {
    // Wildcard include, then an https-only exclude of admin: the http form of
    // the excluded host is NOT caught by the exclude (its https_only guard
    // skips it), so it remains in scope via the wildcard include.
    let g = guard(vec![
        ScopeRule {
            host_suffix: Some(String::new()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("admin.example.com".into()),
            https_only: true,
            ..rule(false)
        },
    ]);
    assert!(!g.is_in_scope("https", "admin.example.com", 443, "/"));
    assert!(g.is_in_scope("http", "admin.example.com", 80, "/"));
}

// ---------------------------------------------------------------------------
// Exclude-over-include precedence and ordering
// ---------------------------------------------------------------------------

#[test]
fn exclude_overrides_include_regardless_of_order() {
    // Exclude listed AFTER the include.
    let after = guard(vec![
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("admin.example.com".into()),
            ..rule(false)
        },
    ]);
    // Exclude listed BEFORE the include.
    let before = guard(vec![
        ScopeRule {
            host_suffix: Some("admin.example.com".into()),
            ..rule(false)
        },
        ScopeRule {
            host_suffix: Some("example.com".into()),
            ..rule(true)
        },
    ]);
    for g in [&after, &before] {
        assert!(g.is_in_scope("https", "api.example.com", 443, "/"));
        assert!(!g.is_in_scope("https", "admin.example.com", 443, "/"));
    }
}

#[test]
fn wildcard_include_with_suffix_exclude() {
    let g = guard(vec![
        ScopeRule {
            host_suffix: Some(String::new()),
            ..rule(true)
        },
        ScopeRule {
            host_suffix: Some("internal.corp".into()),
            ..rule(false)
        },
    ]);
    assert!(g.is_in_scope("https", "public.example.com", 443, "/"));
    assert!(!g.is_in_scope("https", "db.internal.corp", 443, "/"));
    assert!(!g.is_in_scope("https", "internal.corp", 443, "/"));
    // Trailing-dot form of the excluded host must still be excluded.
    assert!(!g.is_in_scope("https", "db.internal.corp.", 443, "/"));
}

#[test]
fn wildcard_include_with_regex_exclude() {
    let g = guard(vec![
        ScopeRule {
            host_suffix: Some(String::new()),
            ..rule(true)
        },
        ScopeRule {
            host_regex: Some(r"^(10\.|192\.168\.)".into()),
            ..rule(false)
        },
    ]);
    assert!(g.is_in_scope("https", "public.example.com", 443, "/"));
    assert!(!g.is_in_scope("http", "10.0.0.5", 80, "/"));
    assert!(!g.is_in_scope("http", "192.168.1.1", 80, "/"));
}

// ---------------------------------------------------------------------------
// Port is intentionally ignored
// ---------------------------------------------------------------------------

#[test]
fn port_argument_does_not_affect_decision() {
    // The matcher ignores the port entirely (`let _ = port`); the decision is
    // the same across every port value.
    let g = guard(vec![ScopeRule {
        host_suffix: Some("example.com".into()),
        ..rule(true)
    }]);
    for port in [80u16, 443, 8080, 0, 65535] {
        assert!(g.is_in_scope("https", "example.com", port, "/"));
    }
}

// ---------------------------------------------------------------------------
// Combined constraints on a single rule (all must hold)
// ---------------------------------------------------------------------------

#[test]
fn all_constraints_on_one_rule_must_match_together() {
    let g = guard(vec![ScopeRule {
        include: true,
        host_suffix: Some("example.com".into()),
        host_regex: None,
        path_prefix: Some("/v1/".into()),
        https_only: true,
    }]);
    assert!(g.is_in_scope("https", "api.example.com", 443, "/v1/ping"));
    // Each single mismatch drops it out of scope.
    assert!(!g.is_in_scope("http", "api.example.com", 80, "/v1/ping")); // scheme
    assert!(!g.is_in_scope("https", "api.example.org", 443, "/v1/ping")); // host
    assert!(!g.is_in_scope("https", "api.example.com", 443, "/v2/ping")); // path
}

// ---------------------------------------------------------------------------
// Live swap via ScopeGuard
// ---------------------------------------------------------------------------

#[test]
fn guard_replace_swaps_the_ruleset_live() {
    let g = ScopeGuard::default();
    assert!(!g.is_in_scope("https", "example.com", 443, "/"));

    g.replace(
        CompiledScope::compile(&ScopeConfig {
            rules: vec![ScopeRule {
                host_suffix: Some("example.com".into()),
                ..rule(true)
            }],
        })
        .unwrap(),
    );
    assert!(g.is_in_scope("https", "example.com", 443, "/"));

    // Swapping back to an empty scope restores default-deny.
    g.replace(CompiledScope::empty());
    assert!(!g.is_in_scope("https", "example.com", 443, "/"));
}

// ---------------------------------------------------------------------------
// Config (de)serialisation
// ---------------------------------------------------------------------------

#[test]
fn config_json_roundtrip_preserves_matching() {
    let cfg = ScopeConfig {
        rules: vec![
            ScopeRule {
                include: true,
                host_suffix: Some("example.com".into()),
                host_regex: None,
                path_prefix: Some("/api/".into()),
                https_only: true,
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
    let json = serde_json::to_string(&cfg).unwrap();
    let back: ScopeConfig = serde_json::from_str(&json).unwrap();
    let g = ScopeGuard::new(CompiledScope::compile(&back).unwrap());
    assert!(g.is_in_scope("https", "api.example.com", 443, "/api/x"));
    assert!(!g.is_in_scope("http", "api.example.com", 80, "/api/x"));
    assert!(!g.is_in_scope("https", "admin.example.com", 443, "/api/x"));
}

#[test]
fn config_deserializes_with_omitted_optional_fields() {
    // All of host_suffix/host_regex/path_prefix/https_only have serde defaults,
    // so a minimal rule object just needs `include`. A rule with no host
    // constraint matches every host (acts as a wildcard include).
    let json = r#"{ "rules": [ { "include": true } ] }"#;
    let cfg: ScopeConfig = serde_json::from_str(json).unwrap();
    let g = ScopeGuard::new(CompiledScope::compile(&cfg).unwrap());
    assert!(g.is_in_scope("https", "whatever.test", 443, "/"));
}

#[test]
fn compile_rejects_invalid_regex() {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            host_regex: Some(r"(".into()), // unbalanced group
            ..rule(true)
        }],
    };
    assert!(CompiledScope::compile(&cfg).is_err());
}

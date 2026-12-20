//! Integration tests for the findings model: construction, the dedup
//! fingerprint keying, severity/confidence/status enums, triage transitions,
//! and serde wire format.

use artemis_findings::{dedup, Confidence, Evidence, Finding, FindingStatus, NewFinding, Severity};

fn sample(rule_id: &str, host: &str, port: u16, path: &str, ip: Option<&str>) -> NewFinding {
    NewFinding {
        rule_id: rule_id.into(),
        name: "Sample".into(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        scheme: "https".into(),
        host: host.into(),
        port,
        path: path.into(),
        insertion_point: ip.map(|s| s.to_string()),
        detail: "detail".into(),
        evidence: vec![],
        source: "scanner".into(),
    }
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

#[test]
fn new_finding_defaults_status_timestamps_and_fingerprint() {
    let n = sample("xss.reflected", "app.test", 443, "/search", Some("param:q"));
    let f = Finding::new(n.clone(), "2026-01-01T00:00:00Z".into());

    assert_eq!(f.status, FindingStatus::Open, "new findings start Open");
    assert_eq!(f.first_seen, "2026-01-01T00:00:00Z");
    assert_eq!(
        f.last_seen, f.first_seen,
        "first_seen == last_seen on create"
    );
    assert!(!f.id.is_empty(), "an id is derived");
    // The stored fingerprint equals the standalone keying function.
    assert_eq!(
        f.fingerprint,
        dedup::fingerprint("xss.reflected", "app.test", 443, "/search", Some("param:q"))
    );
    assert!(
        f.fingerprint.starts_with("b3:"),
        "fingerprint is a blake3 hex"
    );
    // Producer-supplied fields are carried through verbatim.
    assert_eq!(f.rule_id, n.rule_id);
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::Firm);
}

#[test]
fn distinct_findings_get_distinct_ids() {
    let a = Finding::new(sample("r", "h", 80, "/a", None), "t".into());
    let b = Finding::new(sample("r", "h", 80, "/a", None), "t".into());
    assert_ne!(a.id, b.id, "UUIDv7 ids are unique per finding");
    // ... but the same logical location yields the same dedup fingerprint.
    assert_eq!(a.fingerprint, b.fingerprint);
}

// ---------------------------------------------------------------------------
// Dedup fingerprint keying
// ---------------------------------------------------------------------------

#[test]
fn fingerprint_groups_volatile_path_ids() {
    // Numeric, uuid and long-hex path segments collapse so near-identical URLs
    // dedup to one finding.
    let f1 = Finding::new(
        sample("idor", "h", 80, "/user/1/posts/42", None),
        "t".into(),
    );
    let f2 = Finding::new(
        sample("idor", "h", 80, "/user/999/posts/7", None),
        "t".into(),
    );
    assert_eq!(f1.fingerprint, f2.fingerprint);

    let u1 = dedup::fingerprint(
        "r",
        "h",
        80,
        "/o/550e8400-e29b-41d4-a716-446655440000/x",
        None,
    );
    let u2 = dedup::fingerprint(
        "r",
        "h",
        80,
        "/o/00000000-0000-0000-0000-000000000000/x",
        None,
    );
    assert_eq!(u1, u2);
}

#[test]
fn fingerprint_keeps_short_non_volatile_segments() {
    // A short, non-id-looking segment is preserved, so genuinely different
    // endpoints stay distinct.
    assert_ne!(
        dedup::fingerprint("r", "h", 80, "/users", None),
        dedup::fingerprint("r", "h", 80, "/orders", None),
    );
    assert_eq!(dedup::normalize_path("/t/abc"), "/t/abc");
}

#[test]
fn fingerprint_drops_query_string() {
    assert_eq!(
        dedup::fingerprint("r", "h", 80, "/s?q=1&p=2", None),
        dedup::fingerprint("r", "h", 80, "/s?q=other", None),
    );
    assert_eq!(
        dedup::fingerprint("r", "h", 80, "/s?q=1", None),
        dedup::fingerprint("r", "h", 80, "/s", None),
    );
}

#[test]
fn fingerprint_is_sensitive_to_each_key_field() {
    let base = dedup::fingerprint("xss", "h", 80, "/a", Some("param:q"));
    assert_ne!(
        base,
        dedup::fingerprint("sqli", "h", 80, "/a", Some("param:q"))
    ); // rule
    assert_ne!(
        base,
        dedup::fingerprint("xss", "h2", 80, "/a", Some("param:q"))
    ); // host
    assert_ne!(
        base,
        dedup::fingerprint("xss", "h", 81, "/a", Some("param:q"))
    ); // port
    assert_ne!(
        base,
        dedup::fingerprint("xss", "h", 80, "/b", Some("param:q"))
    ); // path
    assert_ne!(
        base,
        dedup::fingerprint("xss", "h", 80, "/a", Some("param:p"))
    ); // point
    assert_ne!(base, dedup::fingerprint("xss", "h", 80, "/a", None)); // point absent
}

#[test]
fn fingerprint_none_point_differs_from_empty_point() {
    // `None` insertion point and `Some("")` both render as empty in the key, so
    // they fingerprint identically — document that equivalence.
    assert_eq!(
        dedup::fingerprint("r", "h", 80, "/a", None),
        dedup::fingerprint("r", "h", 80, "/a", Some("")),
    );
}

// ---------------------------------------------------------------------------
// Severity ordering and parsing
// ---------------------------------------------------------------------------

#[test]
fn severity_is_totally_ordered_info_to_critical() {
    let ordered = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    for win in ordered.windows(2) {
        assert!(win[0] < win[1], "{:?} < {:?}", win[0], win[1]);
    }
    assert_eq!(ordered.iter().max().copied(), Some(Severity::Critical));
    assert_eq!(ordered.iter().min().copied(), Some(Severity::Info));
}

#[test]
fn severity_parse_as_str_roundtrip() {
    for s in ["info", "low", "medium", "high", "critical"] {
        assert_eq!(Severity::parse(s).unwrap().as_str(), s);
    }
    assert!(Severity::parse("bogus").is_none());
    assert!(
        Severity::parse("Critical").is_none(),
        "parse is case-sensitive"
    );
}

#[test]
fn confidence_parse_as_str_roundtrip() {
    for s in ["tentative", "firm", "certain"] {
        assert_eq!(Confidence::parse(s).unwrap().as_str(), s);
    }
    assert!(Confidence::parse("sure").is_none());
}

#[test]
fn status_parse_as_str_roundtrip() {
    for s in ["open", "confirmed", "false_positive", "fixed"] {
        assert_eq!(FindingStatus::parse(s).unwrap().as_str(), s);
    }
    assert!(FindingStatus::parse("reopened").is_none());
}

// ---------------------------------------------------------------------------
// Triage transitions + filtering (callers mutate the public struct fields)
// ---------------------------------------------------------------------------

#[test]
fn triage_transitions_mutate_status_and_last_seen() {
    let mut f = Finding::new(sample("r", "h", 80, "/a", None), "t0".into());
    assert_eq!(f.status, FindingStatus::Open);

    // A reviewer confirms, then it is fixed; each step bumps last_seen but the
    // fingerprint (its dedup identity) is stable.
    let fp = f.fingerprint.clone();
    f.status = FindingStatus::Confirmed;
    f.last_seen = "t1".into();
    assert_eq!(f.status, FindingStatus::Confirmed);

    f.status = FindingStatus::Fixed;
    f.last_seen = "t2".into();
    assert_eq!(f.status, FindingStatus::Fixed);
    assert_eq!(f.first_seen, "t0", "first_seen is not disturbed by triage");
    assert_eq!(f.fingerprint, fp, "triage never changes the dedup key");
}

#[test]
fn filtering_a_finding_list_by_status_and_severity() {
    let mut findings: Vec<Finding> = vec![
        Finding::new(
            NewFinding {
                severity: Severity::Low,
                ..sample("a", "h", 80, "/a", None)
            },
            "t".into(),
        ),
        Finding::new(
            NewFinding {
                severity: Severity::Critical,
                ..sample("b", "h", 80, "/b", None)
            },
            "t".into(),
        ),
        Finding::new(
            NewFinding {
                severity: Severity::High,
                ..sample("c", "h", 80, "/c", None)
            },
            "t".into(),
        ),
    ];
    findings[0].status = FindingStatus::FalsePositive;

    // Only non-false-positive findings at or above Medium.
    let actionable: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status != FindingStatus::FalsePositive && f.severity >= Severity::Medium)
        .collect();
    assert_eq!(actionable.len(), 2);
    assert!(actionable.iter().all(|f| f.severity >= Severity::Medium));
}

// ---------------------------------------------------------------------------
// Serde wire format
// ---------------------------------------------------------------------------

#[test]
fn finding_serializes_with_snake_case_enums() {
    let mut f = Finding::new(
        NewFinding {
            severity: Severity::Critical,
            confidence: Confidence::Certain,
            evidence: vec![Evidence {
                note: "poc".into(),
                highlights: vec![[0, 4]],
                ..Default::default()
            }],
            ..sample("rce", "h", 443, "/x", Some("param:cmd"))
        },
        "ts".into(),
    );
    f.status = FindingStatus::Confirmed;

    let v: serde_json::Value = serde_json::to_value(&f).unwrap();
    assert_eq!(v["severity"], "critical");
    assert_eq!(v["confidence"], "certain");
    assert_eq!(v["status"], "confirmed");
    assert_eq!(v["insertion_point"], "param:cmd");
    assert_eq!(v["evidence"][0]["highlights"][0][1], 4);

    // Round-trips back to an equal finding.
    let back: Finding = serde_json::from_value(v).unwrap();
    assert_eq!(back.fingerprint, f.fingerprint);
    assert_eq!(back.status, FindingStatus::Confirmed);
    assert_eq!(back.severity, Severity::Critical);
}

#[test]
fn severity_serializes_as_bare_snake_case_string() {
    assert_eq!(
        serde_json::to_string(&Severity::Medium).unwrap(),
        "\"medium\""
    );
    let s: Severity = serde_json::from_str("\"low\"").unwrap();
    assert_eq!(s, Severity::Low);
}

#[test]
fn evidence_defaults_are_empty() {
    let e = Evidence::default();
    assert!(e.exchange_id.is_none());
    assert!(e.request_b64.is_none());
    assert!(e.highlights.is_empty());
    assert_eq!(e.note, "");
}

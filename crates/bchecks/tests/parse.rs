//! Parser unit tests over representative `.bcheck` grammar.
//!
//! Each input exercises a real-world construct from the definition reference —
//! `run for each` + `given host` + a named request, a passive `given response`
//! regex `matches`, a collaborator check with `define`d interpolated payloads
//! and `not(... interactions)`, and an insertion-point `send payload`. The
//! three shipped example files are also parsed to prove they are well-formed.

use artemis_bchecks::ast::*;
use artemis_bchecks::parse;

#[test]
fn parses_run_for_each_host_level_with_named_request() {
    let src = r#"
metadata:
    language: v1-beta
    name: "Exposed config"
    description: "Tests for an exposed config file"
    author: "Artemis"

run for each:
    # a couple of candidate paths
    candidate = "/.aws/config", "/.aws/config~"

given host then
    send request called probe:
        method: "GET"
        path: {candidate}

    if "[default]" in {probe.response.body} then
        report issue:
            severity: info
            confidence: certain
            detail: `Config file found at {candidate}.`
            remediation: "Do not expose credential files."
    end if
"#;
    let check = parse(src).expect("should parse");
    assert_eq!(check.metadata.name, "Exposed config");
    assert_eq!(check.metadata.language, "v1-beta");

    let rfe = check.run_for_each.expect("run for each present");
    assert_eq!(rfe.var, "candidate");
    assert_eq!(rfe.values.len(), 2);

    assert_eq!(check.given.target, GivenTarget::Host);
    // send request called probe + an if
    assert_eq!(check.given.body.len(), 2);
    match &check.given.body[0] {
        Stmt::SendRequest(sr) => {
            assert_eq!(sr.name.as_deref(), Some("probe"));
            assert!(sr.raw.is_none());
            // method + path directives
            assert_eq!(sr.directives.len(), 2);
            assert!(sr
                .directives
                .iter()
                .any(|d| d.section == Section::Method && d.op == OpKind::Replace));
            assert!(sr.directives.iter().any(|d| d.section == Section::Path));
        }
        other => panic!("expected send request, got {other:?}"),
    }
    match &check.given.body[1] {
        Stmt::If(if_stmt) => {
            assert_eq!(if_stmt.branches.len(), 1);
            assert!(matches!(if_stmt.branches[0].0, Cond::In(..)));
            assert!(if_stmt.else_body.is_none());
        }
        other => panic!("expected if, got {other:?}"),
    }
}

#[test]
fn parses_passive_response_regex_match() {
    // The regex contains `{16}`, which must survive because double-quoted
    // strings do not interpolate.
    let src = r#"
metadata:
    language: v1-beta
    name: "Leaked key"
    tags: "passive"

given response then
    if {latest.response} matches "AKIA[0-9A-Z]{16}" then
        report issue:
            severity: high
            confidence: firm
            detail: "Leaked access key."
    end if
"#;
    let check = parse(src).expect("should parse");
    assert_eq!(check.metadata.tags, vec!["passive".to_string()]);
    assert_eq!(check.given.target, GivenTarget::Response);
    let Stmt::If(if_stmt) = &check.given.body[0] else {
        panic!("expected if");
    };
    match &if_stmt.branches[0].0 {
        Cond::Matches(lhs, rhs) => {
            assert_eq!(
                lhs,
                &Template(vec![Seg::Expr(Expr::Var(vec![
                    "latest".into(),
                    "response".into()
                ]))])
            );
            // The pattern is a single literal with the brace quantifier intact.
            assert_eq!(rhs, &Template::lit("AKIA[0-9A-Z]{16}"));
        }
        other => panic!("expected matches, got {other:?}"),
    }
}

#[test]
fn parses_collaborator_check_with_defines_and_not() {
    let src = r#"
metadata:
    language: v1-beta
    name: "OOB probe"

define:
    payload = `http://{generate_collaborator_address()}/x`
    control = `http://example.invalid/x`

given request then
    send request:
        appending queries: `u={payload}`
        replacing headers:
            "Referer": {payload},
            "Origin": {payload}

    if dns interactions then
        send request:
            appending queries: `u={control}`

        if not(dns interactions) then
            report issue:
                severity: high
                confidence: firm
                detail: "Out-of-band interaction observed."
        end if
    end if
"#;
    let check = parse(src).expect("should parse");
    assert_eq!(check.defines.len(), 2);
    assert_eq!(check.defines[0].0, "payload");
    assert_eq!(check.given.target, GivenTarget::Request);

    let Stmt::SendRequest(sr) = &check.given.body[0] else {
        panic!("expected send request");
    };
    // appending queries + replacing headers
    let queries = sr
        .directives
        .iter()
        .find(|d| d.section == Section::Queries)
        .expect("queries directive");
    assert_eq!(queries.op, OpKind::Append);
    assert_eq!(queries.items.len(), 1);

    let headers = sr
        .directives
        .iter()
        .find(|d| d.section == Section::Headers)
        .expect("headers directive");
    assert_eq!(headers.op, OpKind::Replace);
    assert_eq!(headers.pairs.len(), 2);

    // The outer `if dns interactions` wraps a nested send + `not(...)`.
    let Stmt::If(outer) = &check.given.body[1] else {
        panic!("expected if");
    };
    assert!(matches!(
        outer.branches[0].0,
        Cond::Interactions(InteractionFilter::Dns)
    ));
    let nested = &outer.branches[0].1;
    assert_eq!(nested.len(), 2); // send request + inner if
    let Stmt::If(inner) = &nested[1] else {
        panic!("expected nested if");
    };
    assert!(matches!(inner.branches[0].0, Cond::Not(_)));
}

#[test]
fn parses_insertion_point_send_payload() {
    let src = r#"
metadata:
    language: v1-beta
    name: "Transform probe"

define:
    calculation = "{{1337*1337}}"
    answer = "1787569"

given insertion point then
    if not({answer} in {base.response}) then
        send payload:
            appending: {calculation}

        if {answer} in {latest.response} then
            report issue:
                severity: high
                confidence: tentative
                detail: "Suspicious input transformation."
        end if
    end if
"#;
    let check = parse(src).expect("should parse");
    assert_eq!(
        check.given.target,
        GivenTarget::InsertionPoint(vec![PointFilter::Any])
    );
    // The double-quoted calculation keeps its literal `{{...}}`.
    assert_eq!(check.defines[0].1, Template::lit("{{1337*1337}}"));

    let Stmt::If(outer) = &check.given.body[0] else {
        panic!("expected if");
    };
    let Stmt::SendPayload(sp) = &outer.branches[0].1[0] else {
        panic!("expected send payload");
    };
    assert!(sp.append.is_some());
    assert!(sp.replace.is_none());
}

#[test]
fn parses_combined_insertion_point_filters() {
    let src = r#"
metadata:
    language: v2-beta
    name: "x"

given query or body insertion point then
    report issue:
        severity: info
        confidence: tentative
        detail: "x"
"#;
    let check = parse(src).expect("should parse");
    assert_eq!(
        check.given.target,
        GivenTarget::InsertionPoint(vec![PointFilter::Query, PointFilter::Body])
    );
}

#[test]
fn rejects_missing_metadata_and_given() {
    assert!(parse("given response then\n    report issue:\n        severity: info\n        confidence: firm\n").is_err());
    assert!(parse("metadata:\n    language: v1-beta\n    name: \"x\"\n").is_err());
}

#[test]
fn shipped_examples_parse() {
    for src in [
        include_str!("../examples/reflected-value.bcheck"),
        include_str!("../examples/missing-security-headers.bcheck"),
        include_str!("../examples/base64-decode-oracle.bcheck"),
    ] {
        let check = parse(src).expect("shipped example should parse");
        assert!(!check.metadata.name.is_empty());
    }
}

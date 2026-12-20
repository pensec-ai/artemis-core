//! Dispatch tests for the `findings.*` bus tools over a real `FindingStore`
//! (temp SQLite). Covers create → list → get → update, plus the dedup
//! consolidation path and the severity/status filters.

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use serde_json::json;

mod common;

async fn registry(h: &common::Harness) -> ToolRegistry<AppDeps> {
    let _ = h.deps;
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

async fn create(
    reg: &ToolRegistry<AppDeps>,
    h: &common::Harness,
    body: serde_json::Value,
) -> String {
    let out = reg
        .dispatch(
            "findings.create",
            body,
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("findings.create");
    out["id"].as_str().expect("id").to_string()
}

#[tokio::test]
async fn create_list_get_update_round_trip() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;

    let id = create(
        &reg,
        &h,
        json!({
            "rule_id": "xss.reflected",
            "name": "Reflected XSS",
            "severity": "high",
            "confidence": "firm",
            "scheme": "https",
            "host": "shop.example.com",
            "port": 443,
            "path": "/search",
            "insertion_point": "param:q",
            "detail": "The `q` parameter is reflected unescaped.",
            "evidence": [{ "note": "payload <script> reflected" }],
            "source": "scanner"
        }),
    )
    .await;
    assert!(!id.is_empty(), "create returns a stored id");

    // list sees it
    let out = reg
        .dispatch(
            "findings.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("list");
    let rows = out["findings"].as_array().expect("array");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["rule_id"], "xss.reflected");
    assert_eq!(rows[0]["severity"], "high");
    assert_eq!(rows[0]["status"], "open");

    // get returns full finding with evidence
    let out = reg
        .dispatch(
            "findings.get",
            json!({ "id": id }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("get");
    let f = &out["finding"];
    assert_eq!(f["name"], "Reflected XSS");
    assert_eq!(f["evidence"].as_array().unwrap().len(), 1);

    // update status → confirmed
    let out = reg
        .dispatch(
            "findings.update",
            json!({ "id": id, "status": "confirmed" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("update");
    assert_eq!(out["updated"], true);

    let out = reg
        .dispatch(
            "findings.get",
            json!({ "id": id }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("get2");
    assert_eq!(out["finding"]["status"], "confirmed");
}

#[tokio::test]
async fn duplicate_fingerprint_consolidates() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;

    let base = json!({
        "rule_id": "header.missing_hsts",
        "name": "Missing HSTS",
        "severity": "low",
        "confidence": "tentative",
        "scheme": "https",
        "host": "api.example.com",
        "port": 443,
        "path": "/v1/users/12345",
        "detail": "No Strict-Transport-Security header.",
        "source": "scanner"
    });

    let id1 = create(&reg, &h, base.clone()).await;

    // Same rule + host + port, numeric path segment differs → normalizes to
    // the same fingerprint, so this consolidates onto id1. Also a stronger
    // confidence, which should win.
    let mut second = base.clone();
    second["path"] = json!("/v1/users/67890");
    second["confidence"] = json!("firm");
    let id2 = create(&reg, &h, second).await;
    assert_eq!(id1, id2, "duplicate should consolidate onto the first id");

    let out = reg
        .dispatch(
            "findings.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("list");
    let rows = out["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "consolidated into a single finding");
    assert_eq!(rows[0]["confidence"], "firm", "strongest confidence kept");
}

#[tokio::test]
async fn severity_and_status_filters() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;

    for (rule, sev) in [
        ("a.low", "low"),
        ("b.medium", "medium"),
        ("c.critical", "critical"),
    ] {
        create(
            &reg,
            &h,
            json!({
                "rule_id": rule,
                "name": rule,
                "severity": sev,
                "confidence": "firm",
                "scheme": "https",
                "host": "h.example.com",
                "port": 443,
                "path": "/",
                "detail": "",
                "source": "scanner"
            }),
        )
        .await;
    }

    // min_severity = medium → drops the low one.
    let out = reg
        .dispatch(
            "findings.list",
            json!({ "min_severity": "medium" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("list filtered");
    let rows = out["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    // ordered by severity desc
    assert_eq!(rows[0]["severity"], "critical");
    assert_eq!(rows[1]["severity"], "medium");

    // host filter miss → empty.
    let out = reg
        .dispatch(
            "findings.list",
            json!({ "host_contains": "nope" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("list host");
    assert!(out["findings"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn bad_severity_is_rejected() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let err = reg
        .dispatch(
            "findings.create",
            json!({
                "rule_id": "x", "name": "x", "severity": "spicy", "confidence": "firm",
                "scheme": "https", "host": "h", "port": 443, "path": "/", "source": "scanner"
            }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await;
    assert!(err.is_err(), "invalid severity must be rejected");
}

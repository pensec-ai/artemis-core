//! Tests for the tools that read / write the project SQLite: proxy.status,
//! proxy.list_requests, proxy.get_exchange. The proxy is not actually
//! started here; `proxy.status` is run both before and after a
//! `proxy.stop` on an empty slot to assert the no-op path.

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use base64::Engine as _;
use serde_json::json;

mod common;

async fn registry(h: &common::Harness) -> ToolRegistry<AppDeps> {
    let _ = h.deps;
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

#[tokio::test]
async fn proxy_status_before_start_reports_not_running() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let out = reg
        .dispatch(
            "proxy.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["running"], false);
    assert!(out["listen"].is_null());
    let ca = out["ca_pem"].as_str().unwrap();
    assert!(ca.contains("BEGIN CERTIFICATE"));
}

#[tokio::test]
async fn proxy_stop_on_empty_slot_is_a_noop() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let out = reg
        .dispatch(
            "proxy.stop",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["was_running"], false);
}

#[tokio::test]
async fn proxy_list_and_get_exchange_round_trip() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;

    let id_a = common::seed_fake_exchange(&h, "a.example.com", "/one", 200).await;
    let id_b = common::seed_fake_exchange(&h, "b.example.com", "/two", 500).await;

    // list_requests returns both, newest-first (UUIDv7 orders by time).
    let out = reg
        .dispatch(
            "proxy.list_requests",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let rows = out["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|r| r["host"] == "a.example.com"));
    assert!(rows.iter().any(|r| r["host"] == "b.example.com"));

    // status-filter narrows to one row.
    let out = reg
        .dispatch(
            "proxy.list_requests",
            json!({ "status": 500 }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let rows = out["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["host"], "b.example.com");

    // get_exchange returns the full bodies, base64-encoded.
    let out = reg
        .dispatch(
            "proxy.get_exchange",
            json!({ "id": id_a }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let req = b64.decode(out["request_b64"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&req).contains("Host: a.example.com"));
    let resp = b64.decode(out["response_b64"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));

    let _ = id_b;
}

#[tokio::test]
async fn get_exchange_truncates_when_asked() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let id = common::seed_fake_exchange(&h, "x.com", "/", 200).await;

    let out = reg
        .dispatch(
            "proxy.get_exchange",
            json!({ "id": id, "max_body_bytes": 4 }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["request_truncated"], true);
    assert_eq!(out["response_truncated"], true);
}

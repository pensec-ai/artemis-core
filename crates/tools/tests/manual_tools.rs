//! Dispatch tests for the "manual tools" bus handlers:
//! `csrf.generate_poc`, `clickbandit.generate`, `target.analyze`, and
//! `organizer.add` / `organizer.list`.
//!
//! These handlers are registered by the orchestrator in `register_all`; here
//! we register them directly on a fresh registry so the tests are independent
//! of that wiring, then dispatch through the registry exactly as production
//! does.

use artemis_capability_bus::{AutoAllowGateway, Tier, ToolRegistry};
use artemis_tools::{clickbandit, csrf, organizer, target, AppDeps};
use serde_json::json;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    reg.register(csrf::CsrfGeneratePoc);
    reg.register(clickbandit::ClickbanditGenerate);
    reg.register(target::TargetAnalyze);
    reg.register(organizer::OrganizerAdd);
    reg.register(organizer::OrganizerList);
    reg
}

#[tokio::test]
async fn tiers_are_all_low() {
    let reg = registry();
    let infos = reg.list();
    for name in [
        "csrf.generate_poc",
        "clickbandit.generate",
        "target.analyze",
        "organizer.add",
        "organizer.list",
    ] {
        let info = infos
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(info.tier, Tier::Low, "{name} must be Low tier");
        assert!(!info.description.is_empty(), "{name} needs a description");
    }
}

#[tokio::test]
async fn csrf_form_encoded_body_becomes_autosubmit_form() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // base64("user=root&role=admin")
    let out = reg
        .dispatch(
            "csrf.generate_poc",
            json!({
                "method": "POST",
                "url": "https://t.example/change",
                "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                "body_b64": "dXNlcj1yb290JnJvbGU9YWRtaW4="
            }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("csrf.generate_poc");

    assert_eq!(out["strategy"], "form");
    let html = out["html"].as_str().expect("html");
    assert!(
        html.contains("document.forms[0].submit()"),
        "expected an auto-submitting form, got: {html}"
    );
    assert!(html.contains(r#"name="user" value="root""#));
    assert!(html.contains(r#"name="role" value="admin""#));
    assert!(html.contains(r#"action="https://t.example/change""#));
}

#[tokio::test]
async fn csrf_json_body_becomes_fetch_with_note() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // base64("{\"new\":\"pw\"}")
    let out = reg
        .dispatch(
            "csrf.generate_poc",
            json!({
                "method": "POST",
                "url": "https://t.example/password",
                "headers": [["Content-Type", "application/json"]],
                "body_b64": "eyJuZXciOiJwdyJ9"
            }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("csrf.generate_poc json");

    assert_eq!(out["strategy"], "fetch");
    let html = out["html"].as_str().unwrap();
    assert!(html.contains("fetch("));
    assert!(
        !out["note"].as_str().unwrap().is_empty(),
        "fetch PoC carries a CORS caveat"
    );
}

#[tokio::test]
async fn clickbandit_frames_the_target() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let out = reg
        .dispatch(
            "clickbandit.generate",
            json!({ "target_url": "https://victim.example/account" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("clickbandit.generate");

    let html = out["html"].as_str().expect("html");
    assert!(
        html.contains(r#"<iframe src="https://victim.example/account">"#),
        "target must be framed in an iframe, got: {html}"
    );
    assert!(
        !html.to_lowercase().contains("<script"),
        "PoC is self-contained"
    );
}

#[tokio::test]
async fn clickbandit_honours_custom_bait_and_opacity() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let out = reg
        .dispatch(
            "clickbandit.generate",
            json!({ "target_url": "https://x.example/", "bait_text": "Free!", "opacity": 5.0 }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("clickbandit.generate");
    let html = out["html"].as_str().unwrap();
    assert!(html.contains("Free!"));
    assert!(html.contains("opacity:1"), "opacity clamped to 1.0");
}

#[tokio::test]
async fn organizer_add_then_list_round_trips_newest_first() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Empty to start.
    let out = reg
        .dispatch(
            "organizer.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("organizer.list empty");
    assert!(out["items"].as_array().unwrap().is_empty());

    let id1 = reg
        .dispatch(
            "organizer.add",
            json!({
                "kind": "exchange",
                "ref_id": "ex-1",
                "title": "Interesting login",
                "note": "revisit the token flow",
                "label": "high"
            }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("organizer.add 1")["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!id1.is_empty());

    // The store orders by `created_at` at millisecond resolution; space the
    // two adds apart so "newest-first" is deterministic rather than a
    // same-millisecond tie.
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let id2 = reg
        .dispatch(
            "organizer.add",
            json!({ "kind": "finding", "ref_id": "f-9", "title": "Missing XFO" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("organizer.add 2")["id"]
        .as_str()
        .unwrap()
        .to_string();

    let out = reg
        .dispatch(
            "organizer.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("organizer.list");
    let items = out["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    // Newest-first: id2 (added last) comes first.
    assert_eq!(items[0]["id"], id2);
    assert_eq!(items[0]["kind"], "finding");
    assert_eq!(items[0]["title"], "Missing XFO");
    assert_eq!(items[0]["status"], "todo");
    assert_eq!(items[1]["id"], id1);
    assert_eq!(items[1]["kind"], "exchange");
    assert_eq!(items[1]["note"], "revisit the token flow");
    assert_eq!(items[1]["label"], "high");
}

#[tokio::test]
async fn organizer_add_rejects_bad_kind() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "organizer.add",
            json!({ "kind": "bogus", "ref_id": "x", "title": "y" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await;
    assert!(err.is_err(), "invalid kind must be rejected");
}

#[tokio::test]
async fn target_analyze_empty_history_is_empty_report() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let out = reg
        .dispatch(
            "target.analyze",
            json!({ "host": "nothing.example" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("target.analyze");

    assert_eq!(out["host"], "nothing.example");
    assert!(out["paths"].as_array().unwrap().is_empty());
    assert!(out["params"].as_array().unwrap().is_empty());
    assert!(out["auth_surfaces"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn target_analyze_summarises_seeded_history() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Seed a couple of exchanges for one host; one with a query param so the
    // endpoint classifies as dynamic and the param aggregates.
    common::seed_fake_exchange(&h, "app.example", "/login", 200).await;
    common::seed_fake_exchange(&h, "app.example", "/search?q=cats", 200).await;
    common::seed_fake_exchange(&h, "app.example", "/search?q=dogs", 200).await;

    let out = reg
        .dispatch(
            "target.analyze",
            json!({ "host": "app.example" }),
            &h.deps,
            &AutoAllowGateway,
            "t",
            "u",
        )
        .await
        .expect("target.analyze");

    assert_eq!(out["host"], "app.example");
    let paths = out["paths"].as_array().unwrap();
    assert!(
        paths.iter().any(|p| p["path"] == "/login"),
        "login endpoint present: {paths:?}"
    );
    let search = paths
        .iter()
        .find(|p| p["path"] == "/search")
        .expect("search endpoint");
    assert_eq!(
        search["dynamic"], true,
        "two distinct query strings => dynamic"
    );

    let params = out["params"].as_array().unwrap();
    assert!(
        params.iter().any(|p| p["name"] == "q"),
        "query param q aggregated: {params:?}"
    );

    let auth = out["auth_surfaces"].as_array().unwrap();
    assert!(
        auth.iter().any(|a| a.as_str().unwrap().contains("login")),
        "login detected as an auth surface: {auth:?}"
    );
}

#[tokio::test]
async fn csrf_poc_rejects_a_misnamed_body() {
    let h = common::harness(common::allow_all()).await;
    let err = registry()
        .dispatch(
            "csrf.generate_poc",
            json!({ "method": "POST", "url": "https://example.com/x", "body": "a=1" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("`body` is not an argument")
        .to_string();
    assert!(
        err.contains("`body`") && err.contains("`body_b64`"),
        "{err}"
    );
}

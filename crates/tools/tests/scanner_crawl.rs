//! Behavioral tests for the network-facing bus tools that previously had only
//! registration coverage: `repeater.send`, the `scanner.*` family
//! (`list_checks`, `status`, `passive_enable`, `active_scan`, `schedules`),
//! `crawler.start` / `crawler.status`, `discovery.run`, and `proxy.start`
//! (with `proxy.status` / `proxy.stop`).
//!
//! Everything is driven through the registry exactly as production does. Tools
//! that need a live peer talk to a tiny in-process HTTP/1.1 server bound on
//! loopback (the harness allows private targets); the rest assert the stable
//! shape of their payload (and the correct error on bad input).

use std::time::Duration;

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

/// A loopback HTTP/1.1 server that routes on the request path:
///   `/`        -> 200, an HTML page linking to `/next`
///   `/admin`   -> 200, a short body (so content-discovery flags it)
///   anything else (incl. the discovery baseline's random path) -> 404
///
/// Returns the bound port. Every connection is answered once and closed
/// (`Connection: close`), which keeps the http crawler/discovery loops simple.
async fn spawn_router() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                // Request line: "GET /path HTTP/1.1"
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body): (&str, String) = match path.as_str() {
                    "/" => (
                        "200 OK",
                        "<html><body><a href=\"/next\">next</a></body></html>".to_string(),
                    ),
                    "/admin" => ("200 OK", "secret admin console".to_string()),
                    "/next" => ("200 OK", "<html><body>leaf</body></html>".to_string()),
                    _ => ("404 Not Found", "nope".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

// ---------------------------------------------------------------------------
// repeater.send
// ---------------------------------------------------------------------------

#[tokio::test]
async fn repeater_send_replays_and_captures_the_response() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let port = spawn_router().await;
    let b64 = base64::engine::general_purpose::STANDARD;

    let raw = format!("GET /admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let out = reg
        .dispatch(
            "repeater.send",
            json!({
                "scheme": "http",
                "host": "127.0.0.1",
                "port": port,
                "raw_b64": b64.encode(raw.as_bytes()),
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("repeater.send");

    assert_eq!(out["status"], 200, "server answered /admin with 200");
    assert!(out["latency_ms"].is_u64(), "latency captured");
    // The captured raw response round-trips through base64 and contains the body.
    let resp_raw = b64
        .decode(out["raw_b64"].as_str().expect("raw_b64").as_bytes())
        .expect("decode response");
    let resp = String::from_utf8_lossy(&resp_raw);
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "status line present: {resp:?}"
    );
    assert!(
        resp.contains("secret admin console"),
        "body captured: {resp:?}"
    );
}

#[tokio::test]
async fn repeater_send_is_scope_gated() {
    // Scope admits only example.com; a loopback target must be refused by the
    // egress point and surfaced as a Denied error ("out of scope …").
    let h = common::harness(common::only_host("example.com")).await;
    let reg = registry();
    let b64 = base64::engine::general_purpose::STANDARD;

    let raw = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let err = reg
        .dispatch(
            "repeater.send",
            json!({
                "scheme": "http",
                "host": "127.0.0.1",
                "port": 9,
                "raw_b64": b64.encode(raw.as_bytes()),
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("out-of-scope target must be refused");
    assert!(
        err.to_string().to_lowercase().contains("scope"),
        "scope denial surfaced: {err}"
    );
}

#[tokio::test]
async fn repeater_send_rejects_bad_base64() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "repeater.send",
            json!({ "scheme": "http", "host": "127.0.0.1", "port": 80, "raw_b64": "!!not base64!!" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("undecodable raw_b64");
    assert!(
        err.to_string().contains("raw_b64"),
        "decode error surfaced: {err}"
    );
}

// ---------------------------------------------------------------------------
// scanner.list_checks / scanner.status / scanner.passive_enable
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scanner_list_checks_returns_passive_and_active_arrays() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let out = reg
        .dispatch(
            "scanner.list_checks",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.list_checks");
    // The harness wires empty check registries (checks are tested in
    // artemis-scanner-checks); assert the shape rather than a count.
    assert!(out["passive"].is_array(), "passive is an array");
    assert!(out["active"].is_array(), "active is an array");
}

#[tokio::test]
async fn scanner_passive_enable_toggles_and_status_reflects_it() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Default-off passive scanning; flip it on.
    let out = reg
        .dispatch(
            "scanner.passive_enable",
            json!({ "enabled": true }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.passive_enable on");
    assert_eq!(out["enabled"], true);

    let status = reg
        .dispatch(
            "scanner.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.status");
    assert_eq!(status["passive_enabled"], true, "status mirrors the toggle");
    assert!(status["passive_checks"].is_u64());
    assert!(status["active_checks"].is_u64());
    assert!(
        status["findings_by_severity"].is_array(),
        "severity tally present (empty on a fresh project)"
    );

    // Flip back off.
    let out = reg
        .dispatch(
            "scanner.passive_enable",
            json!({ "enabled": false }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.passive_enable off");
    assert_eq!(out["enabled"], false);
}

// ---------------------------------------------------------------------------
// scanner.active_scan
// ---------------------------------------------------------------------------

#[tokio::test]
async fn active_scan_on_seeded_exchange_returns_a_report() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Seed an exchange to scan. The harness's active registry is empty, so the
    // scan enumerates insertion points but runs no check jobs — a well-formed,
    // deterministic empty report (jobs=0, no findings) with no egress.
    let ex = common::seed_fake_exchange(&h, "scan.example", "/item?id=1", 200).await;
    let out = reg
        .dispatch(
            "scanner.active_scan",
            json!({ "exchange_id": ex }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.active_scan");
    assert_eq!(out["jobs"], 0, "no active checks registered => no jobs");
    assert!(
        out["finding_ids"].as_array().unwrap().is_empty(),
        "nothing to file"
    );
}

/// Sends one request per insertion point and never finds anything.
struct Probe;

#[async_trait::async_trait]
impl artemis_scanner::ActiveCheck for Probe {
    fn id(&self) -> &'static str {
        "test.probe"
    }
    fn severity(&self) -> artemis_scanner::Severity {
        artemis_scanner::Severity::Info
    }
    async fn run(
        &self,
        ctx: &artemis_scanner::ActiveCtx,
        point: &artemis_scanner::InsertionPoint,
    ) -> Vec<artemis_scanner::NewFinding> {
        let _ = ctx.send_mutated(point, "x").await;
        Vec::new()
    }
}

#[tokio::test]
async fn active_scan_reports_requests_that_got_no_response() {
    let mut h = common::harness(common::allow_all()).await;
    let deps = std::sync::Arc::get_mut(&mut h.deps).expect("sole owner");
    let mut active = artemis_scanner::ActiveRegistry::new();
    active.register(Probe);
    deps.scanner = std::sync::Arc::new(artemis_scanner::Scanner::new(
        deps.history.clone(),
        deps.findings.clone(),
        deps.send_engine.clone(),
        artemis_scanner::PassiveRegistry::new(),
        active,
    ));
    // Nothing listens on a port that was just released.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    for path in ["/a?id=1", "/b?id=1"] {
        common::seed_exchange_at(&h, "GET", "http", "127.0.0.1", port, path).await;
    }

    let out = registry()
        .dispatch(
            "scanner.active_scan",
            json!({ "url_prefix": format!("http://127.0.0.1:{port}/") }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.active_scan");
    let jobs = out["jobs"].as_u64().unwrap();
    assert!(jobs >= 2, "both requests scanned: {out}");
    assert_eq!(out["failed_requests"], jobs, "{out}");
    assert!(out["last_error"].is_string(), "{out}");
}

#[tokio::test]
async fn active_scan_by_url_prefix_covers_captured_requests() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    common::seed_fake_exchange(&h, "scan.example", "/app/item?id=1", 200).await;
    let scan = |args: serde_json::Value| {
        reg.dispatch(
            "scanner.active_scan",
            args,
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
    };
    let seeded = h.deps.history.list(&Default::default()).unwrap();
    let origin = format!(
        "{}://{}:{}",
        seeded[0].scheme, seeded[0].host, seeded[0].port
    );
    scan(json!({ "url_prefix": format!("{origin}/app/") }))
        .await
        .expect("captured request under the prefix");
    let err = scan(json!({ "url_prefix": format!("{origin}/other/") }))
        .await
        .expect_err("nothing captured there");
    assert!(err.to_string().contains("no captured requests"), "{err}");
    scan(json!({})).await.expect_err("no seed given");
}

#[tokio::test]
async fn active_scan_errors_on_unknown_exchange() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "scanner.active_scan",
            json!({ "exchange_id": uuid::Uuid::now_v7().to_string() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown exchange id");
    assert!(err.to_string().contains("scanner.active_scan"), "{err}");
}

// ---------------------------------------------------------------------------
// scanner.schedules  (list side of the scheduler; creation is scanner.schedule)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scanner_schedule_create_then_list_round_trips() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Empty to start.
    let out = reg
        .dispatch(
            "scanner.schedules",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.schedules empty");
    assert!(out["schedules"].as_array().unwrap().is_empty());

    let created = reg
        .dispatch(
            "scanner.schedule",
            json!({
                "name": "nightly",
                "cron": "0 0 * * *",
                "kind": "crawl",
                "target": "http://scan.example/"
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.schedule");
    assert!(!created["id"].as_str().unwrap().is_empty());

    let out = reg
        .dispatch(
            "scanner.schedules",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scanner.schedules");
    let schedules = out["schedules"].as_array().unwrap();
    assert_eq!(schedules.len(), 1);
    assert_eq!(schedules[0]["name"], "nightly");
    assert_eq!(schedules[0]["kind"], "crawl");
    assert_eq!(schedules[0]["cron"], "0 0 * * *");
}

// ---------------------------------------------------------------------------
// crawler.start / crawler.status
// ---------------------------------------------------------------------------

#[tokio::test]
async fn crawler_start_discovers_from_seed_and_status_matches() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let port = spawn_router().await;

    let out = reg
        .dispatch(
            "crawler.start",
            json!({
                "seeds": [format!("http://127.0.0.1:{port}/")],
                "mode": "http",
                "max_requests": 10,
                "max_pages": 10,
                "max_depth": 2,
                "max_seconds": 20
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("crawler.start");

    let crawl_id = out["crawl_id"].as_str().expect("crawl_id").to_string();
    assert!(!crawl_id.is_empty());
    assert!(
        out["requests_sent"].as_u64().unwrap() >= 1,
        "fetched at least the seed: {out}"
    );
    assert!(out["nodes"].is_array(), "discovered nodes list present");
    // The seed page links to /next; the crawler should surface it as a node.
    let found_next = out["nodes"].as_array().unwrap().iter().any(|n| {
        n["url"]
            .as_str()
            .map(|u| u.contains("/next"))
            .unwrap_or(false)
    });
    assert!(found_next, "crawler followed the link to /next: {out}");

    // crawler.status should read the same persisted crawl back by id.
    let status = reg
        .dispatch(
            "crawler.status",
            json!({ "crawl_id": crawl_id }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("crawler.status");
    assert_eq!(status["crawl_id"], out["crawl_id"]);
    assert!(!status["status"].as_str().unwrap().is_empty());
    assert!(status["requests_sent"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn crawler_status_errors_on_unknown_id() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "crawler.status",
            json!({ "crawl_id": "does-not-exist" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown crawl id");
    assert!(err.to_string().contains("no crawl"), "{err}");
}

#[tokio::test]
async fn crawler_start_rejects_bad_mode() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "crawler.start",
            json!({ "seeds": ["http://127.0.0.1/"], "mode": "telepathy" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("invalid mode");
    assert!(err.to_string().contains("invalid crawl mode"), "{err}");
}

// ---------------------------------------------------------------------------
// discovery.run
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discovery_run_finds_the_live_path() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let port = spawn_router().await;

    // Baseline (random path) 404s; /admin 200s and differs => a hit. /missing
    // 404s like the baseline => not a hit.
    let out = reg
        .dispatch(
            "discovery.run",
            json!({
                "base": format!("http://127.0.0.1:{port}/"),
                "words": ["admin", "missing"],
                "mode": "path"
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("discovery.run");

    let hits = out["hits"].as_array().expect("hits array");
    assert!(
        hits.iter().any(|hhit| hhit["url"]
            .as_str()
            .map(|u| u.ends_with("/admin"))
            .unwrap_or(false)),
        "live /admin surfaced as a hit: {out}"
    );
    assert!(
        !hits.iter().any(|hhit| hhit["url"]
            .as_str()
            .map(|u| u.ends_with("/missing"))
            .unwrap_or(false)),
        "the 404 word is filtered out: {out}"
    );
}

#[tokio::test]
async fn discovery_run_rejects_bad_mode() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "discovery.run",
            json!({ "base": "http://127.0.0.1/", "words": ["x"], "mode": "psychic" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("invalid discovery mode");
    assert!(err.to_string().contains("invalid discovery mode"), "{err}");
}

// ---------------------------------------------------------------------------
// proxy.start  (+ proxy.status / proxy.stop lifecycle)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_start_status_stop_lifecycle() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Not running yet.
    let status = reg
        .dispatch(
            "proxy.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("proxy.status");
    assert_eq!(status["running"], false);
    assert!(
        status["ca_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"),
        "CA PEM always returned"
    );

    // Start on an ephemeral port.
    let started = reg
        .dispatch(
            "proxy.start",
            json!({ "listen": "127.0.0.1:0" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("proxy.start");
    let listen = started["listen"].as_str().expect("listen").to_string();
    assert!(
        listen.starts_with("127.0.0.1:"),
        "bound on loopback: {listen}"
    );
    assert_ne!(listen, "127.0.0.1:0", "an actual port was chosen");

    // Now running, and the bound addr is reported.
    let status = reg
        .dispatch(
            "proxy.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("proxy.status running");
    assert_eq!(status["running"], true);
    assert_eq!(status["listen"], serde_json::json!(listen));

    // Starting a second one is refused.
    let err = reg
        .dispatch(
            "proxy.start",
            json!({ "listen": "127.0.0.1:0" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("second proxy refused");
    assert!(err.to_string().contains("already running"), "{err}");

    // Stop it.
    let stopped = reg
        .dispatch(
            "proxy.stop",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("proxy.stop");
    assert_eq!(stopped["was_running"], true);

    // Give the listener a moment to wind down, then confirm it's gone.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let status = reg
        .dispatch(
            "proxy.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("proxy.status stopped");
    assert_eq!(status["running"], false);
}

#[tokio::test]
async fn proxy_start_rejects_bad_listen_addr() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "proxy.start",
            json!({ "listen": "not-an-address" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("bad listen addr");
    assert!(err.to_string().contains("bad listen address"), "{err}");
}

#[tokio::test]
async fn proxy_start_refuses_to_listen_beyond_loopback() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    for listen in ["0.0.0.0:0", "[::]:0", "192.0.2.1:8080"] {
        let err = reg
            .dispatch(
                "proxy.start",
                json!({ "listen": listen }),
                &h.deps,
                &AutoAllowGateway,
                "test",
                "unit",
            )
            .await
            .expect_err(listen);
        assert!(err.to_string().contains("loopback"), "{listen}: {err}");
        assert!(h.deps.proxy.lock().is_none());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_proxy_starts_leave_one_listener() {
    let h = common::harness(common::allow_all()).await;
    let mut started = Vec::new();
    for _ in 0..16 {
        let deps = h.deps.clone();
        started.push(tokio::spawn(async move {
            registry()
                .dispatch(
                    "proxy.start",
                    json!({ "listen": "127.0.0.1:0" }),
                    &deps,
                    &AutoAllowGateway,
                    "test",
                    "unit",
                )
                .await
                .is_ok()
        }));
    }
    let mut ok = 0;
    for task in started {
        ok += usize::from(task.await.unwrap());
    }
    assert_eq!(ok, 1);
}

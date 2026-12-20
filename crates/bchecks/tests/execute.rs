//! End-to-end execution tests.
//!
//! Each check is proven twice — it must FIRE against a deliberately vulnerable
//! endpoint and stay SILENT against a safe one — mirroring the fixture style of
//! `artemis-scanner-checks/tests/active_checks.rs`. The target is a hermetic
//! in-process hyper server on `127.0.0.1:0`, and the BCheck runs through the
//! real scope-gated [`SendEngine`], so these exercise the whole path: parse →
//! insertion-point enumeration → mutate → send → predicate → finding.
//!
//! A separate test drives the collaborator path with a mock [`CollabClient`]
//! that mints a payload and reports back a matching interaction, proving the
//! `generate_collaborator_address` + `… interactions` wiring without needing
//! real OAST infrastructure.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use artemis_bchecks::{BCheckEngine, BCheckSet};
use artemis_collaborator::{
    CollabClient, CollabHealth, CollabMode, FindingHint, Interaction, InteractionKind, Payload,
};
use artemis_scanner::ScanTarget;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};

// ---------------------------------------------------------------------------
// Fixture server
// ---------------------------------------------------------------------------

async fn start_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let io = hyper_util::rt::TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, hyper::service::service_fn(handle))
                    .await;
            });
        }
    });
    addr
}

async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_string();
    let raw_q = req.uri().query().unwrap_or("").to_string();
    let q = query_param(&raw_q, "q");
    Ok(match path.as_str() {
        // Reflects the `q` value verbatim.
        "/reflect" => html(&format!("<p>you said: {q}</p>")),
        // Never reflects input.
        "/safe" => html_with_xfo("<p>nothing to see</p>"),
        // Base64-decodes `q` and echoes the plaintext.
        "/decode" => {
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(q.as_bytes())
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            html(&format!("<p>decoded: {decoded}</p>"))
        }
        // No X-Frame-Options header.
        "/noheaders" => html("<p>home</p>"),
        // With X-Frame-Options header.
        "/withheaders" => html_with_xfo("<p>home</p>"),
        _ => Response::builder()
            .status(404)
            .body(Full::new(Bytes::from_static(b"not found\n")))
            .unwrap(),
    })
}

fn html(body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

fn html_with_xfo(body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .header("x-frame-options", "DENY")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

fn query_param(query: &str, name: &str) -> String {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return pct_decode(v);
            }
        }
    }
    String::new()
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn allow_all_scope() -> Arc<ScopeGuard> {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            include: true,
            host_suffix: Some(String::new()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }],
    };
    Arc::new(ScopeGuard::new(CompiledScope::compile(&cfg).unwrap()))
}

fn engine() -> BCheckEngine {
    let send = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    BCheckEngine::new(send)
}

fn target(addr: SocketAddr, path: &str) -> ScanTarget {
    ScanTarget {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        method: "GET".into(),
        target: path.into(),
        headers: vec![("Host".into(), format!("127.0.0.1:{}", addr.port()))],
        body: Bytes::new(),
    }
}

async fn run_example(file_src: &str, addr: SocketAddr, path: &str) -> usize {
    let set = BCheckSet::from_str_named("test.bcheck", file_src).expect("parse");
    set.run(&engine(), &target(addr, path)).await.len()
}

// ---------------------------------------------------------------------------
// Response-based checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reflected_value_fires_and_is_silent() {
    let addr = start_server().await;
    let src = include_str!("../examples/reflected-value.bcheck");

    let fired = run_example(src, addr, "/reflect?q=hello").await;
    assert!(fired >= 1, "reflected-value should fire on /reflect");

    let silent = run_example(src, addr, "/safe?q=hello").await;
    assert_eq!(silent, 0, "reflected-value should stay silent on /safe");
}

#[tokio::test]
async fn base64_decode_oracle_fires_and_is_silent() {
    let addr = start_server().await;
    let src = include_str!("../examples/base64-decode-oracle.bcheck");

    let fired = run_example(src, addr, "/decode?q=hello").await;
    assert!(fired >= 1, "base64 oracle should fire on /decode");

    let silent = run_example(src, addr, "/reflect?q=hello").await;
    // /reflect echoes the base64 text, not the decoded marker, so no finding.
    assert_eq!(silent, 0, "base64 oracle should stay silent on /reflect");
}

#[tokio::test]
async fn missing_security_header_fires_and_is_silent() {
    let addr = start_server().await;
    let src = include_str!("../examples/missing-security-headers.bcheck");

    let fired = run_example(src, addr, "/noheaders").await;
    assert_eq!(fired, 1, "should fire when X-Frame-Options is absent");

    let silent = run_example(src, addr, "/withheaders").await;
    assert_eq!(silent, 0, "should stay silent when the header is present");
}

#[tokio::test]
async fn finding_fields_are_populated() {
    let addr = start_server().await;
    let src = include_str!("../examples/missing-security-headers.bcheck");
    let set = BCheckSet::from_str_named("x.bcheck", src).unwrap();
    let findings = set.run(&engine(), &target(addr, "/noheaders")).await;
    let f = &findings[0];
    assert_eq!(f.rule_id, "bcheck.missing_x_frame_options_header");
    assert_eq!(f.name, "Missing X-Frame-Options header");
    assert_eq!(f.source, "bcheck");
    assert_eq!(f.host, "127.0.0.1");
    assert_eq!(f.path, "/noheaders");
    assert!(f.detail.contains("Remediation:"));
    let ev = &f.evidence[0];
    assert!(decode(&ev.request_b64).starts_with("GET /noheaders HTTP/1.1"));
    assert!(decode(&ev.response_b64).starts_with("HTTP/1.1 200"));
}

fn decode(b64: &Option<String>) -> String {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_deref().expect("evidence is stored"))
        .unwrap();
    String::from_utf8(bytes).unwrap()
}

// ---------------------------------------------------------------------------
// Collaborator / OAST path (mock client)
// ---------------------------------------------------------------------------

/// A mock OAST client: mints a fixed-cid payload and, when `report_back` is set,
/// returns one interaction of `kind` bound to that cid on `poll`.
struct MockCollab {
    mode: CollabMode,
    report_back: bool,
    kind: InteractionKind,
}

#[async_trait]
impl CollabClient for MockCollab {
    fn mode(&self) -> &CollabMode {
        &self.mode
    }

    fn generate(&self, _hint: FindingHint) -> Payload {
        Payload {
            cid: "mockcid123".into(),
            host: "mockcid123.oast.test".into(),
            http_url: "http://mockcid123.oast.test/mockcid123".into(),
            smtp_addr: "mockcid123@oast.test".into(),
            issued_at: "0.000".into(),
        }
    }

    async fn poll(&self) -> anyhow::Result<Vec<Interaction>> {
        if !self.report_back {
            return Ok(vec![]);
        }
        Ok(vec![Interaction {
            id: "1".into(),
            cid: "mockcid123".into(),
            kind: self.kind,
            remote_addr: "203.0.113.9".into(),
            received_at: "0.000".into(),
            query: Some("mockcid123.oast.test".into()),
            raw_request_b64: None,
        }])
    }

    async fn health(&self) -> CollabHealth {
        CollabHealth::Ok
    }
}

const OOB_CHECK: &str = r#"
metadata:
    language: v1-beta
    name: "Blind SSRF via Referer"

given request then
    send request:
        replacing headers:
            "Referer": {generate_collaborator_address()}

    if http interactions then
        report issue:
            severity: high
            confidence: firm
            detail: "The server fetched a collaborator URL from the Referer header."
    end if
"#;

async fn run_oob(addr: SocketAddr, report_back: bool) -> usize {
    let send = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let collab = Arc::new(MockCollab {
        mode: CollabMode::LocalOnly,
        report_back,
        kind: InteractionKind::Http,
    });
    let engine = BCheckEngine::new(send).with_collaborator(collab);
    let set = BCheckSet::from_str_named("oob.bcheck", OOB_CHECK).unwrap();
    set.run(&engine, &target(addr, "/noheaders")).await.len()
}

#[tokio::test]
async fn collaborator_check_fires_on_interaction_and_silent_without() {
    let addr = start_server().await;
    assert_eq!(
        run_oob(addr, true).await,
        1,
        "should fire when an interaction is reported"
    );
    assert_eq!(
        run_oob(addr, false).await,
        0,
        "should stay silent with no interaction"
    );
}

#[tokio::test]
async fn load_dir_reads_shipped_examples() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples");
    let set = BCheckSet::load_dir(dir).expect("load examples dir");
    assert!(set.len() >= 3, "should load the shipped example checks");
}

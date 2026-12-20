//! Plugin gallery conformance: example plugins load into the real host.
//!
//! `fixtures/gallery/` holds example plugins exported exactly as a user would
//! save them: Tier A `plugin.js`, plus Tier B `plugin.mjs` variants of a tool,
//! a passive check, and an active check. The test proves that an exported
//! plugin loads into the real host, passes its capability gate, runs under its
//! runtimes, and files findings the host accepts: tools through the registry,
//! checks through `run_*_checks`.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_plugins_api::{ActiveTarget, InspectExchangeParams};
use artemis_plugins_host::{HostServices, PluginHost, SUBPROCESS_CONSENT_ACK};
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{json, Value};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Records every host callback and answers `send` like a small web server.
#[derive(Default)]
struct Recorder {
    findings: Mutex<Vec<artemis_findings::Finding>>,
    sends: Mutex<Vec<Value>>,
    tool_calls: Mutex<Vec<(String, Value)>>,
}

#[async_trait]
impl HostServices for Recorder {
    async fn send(&self, req: Value) -> anyhow::Result<Value> {
        // The real host (`ipc::AppHostServices`) requires exactly these fields.
        let raw = B64.decode(
            req["raw_b64"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("send: missing raw_b64"))?,
        )?;
        req["host"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("send: missing host"))?;
        let raw = String::from_utf8(raw)?;
        assert!(
            raw.contains("\r\n\r\n"),
            "request must be CRLF-framed: {raw:?}"
        );
        self.sends.lock().unwrap().push(req.clone());
        let response = if raw.starts_with("GET /robots.txt ") {
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nUser-agent: *\nDisallow: /admin\n"
        } else {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
        };
        let status: u16 = response[9..12].parse()?;
        Ok(json!({ "status": status, "raw_b64": B64.encode(response), "latency_ms": 3 }))
    }

    async fn call_tool(&self, name: &str, args: Value) -> anyhow::Result<Value> {
        self.tool_calls
            .lock()
            .unwrap()
            .push((name.to_string(), args.clone()));
        match name {
            // Mirrors the real `decoder.smart` contract: `{ input_b64 }` in.
            "decoder.smart" => {
                let input = args["input_b64"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("invalid args: missing field `input_b64`"))?;
                let bytes = B64.decode(input)?;
                Ok(json!({ "result": { "input": String::from_utf8_lossy(&bytes) } }))
            }
            other => anyhow::bail!("unexpected tool {other}"),
        }
    }

    fn add_finding(&self, f: artemis_findings::Finding) -> anyhow::Result<()> {
        self.findings.lock().unwrap().push(f);
        Ok(())
    }
}

fn gallery_fixtures() -> PathBuf {
    common::fixtures_dir().join("gallery")
}

/// Stage every example plugin into a fresh plugin dir and return a host over it
/// (Tier B enabled, since the Tier B variants are part of the set).
fn host() -> (
    common::TempDir,
    Arc<ToolRegistry<()>>,
    PluginHost<()>,
    Arc<Recorder>,
) {
    let tmp = common::TempDir::new();
    for entry in std::fs::read_dir(gallery_fixtures()).expect("fixtures/gallery exists") {
        let entry = entry.unwrap();
        common::copy_dir(&entry.path(), &tmp.path().join(entry.file_name()));
    }
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let rec = Arc::new(Recorder::default());
    let host = PluginHost::new(registry.clone(), rec.clone(), tmp.path());
    host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
        .expect("enable tier b");
    (tmp, registry, host, rec)
}

async fn call(registry: &ToolRegistry<()>, tool: &str, args: Value) -> Value {
    registry
        .dispatch(
            tool,
            args,
            &(),
            &AutoAllowGateway,
            "test",
            "gallery-conformance",
        )
        .await
        .unwrap_or_else(|e| panic!("{tool} failed: {e}"))
}

fn exchange(response: &str) -> InspectExchangeParams {
    let request = "GET /account HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: t\r\n\r\n";
    InspectExchangeParams {
        exchange_id: "ex-1".into(),
        request_b64: Some(B64.encode(request)),
        response_b64: Some(B64.encode(response)),
        scheme: Some("http".into()),
        host: Some("shop.test".into()),
        port: Some(8080),
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn take_findings(rec: &Recorder) -> Vec<artemis_findings::Finding> {
    std::mem::take(&mut *rec.findings.lock().unwrap())
}

#[tokio::test]
async fn every_gallery_plugin_loads_into_the_real_host() {
    let (tmp, _registry, host, _rec) = host();
    let dirs = names(tmp.path());
    assert!(
        dirs.len() >= 14,
        "expected the full plugin gallery, got {dirs:?}"
    );
    for d in &dirs {
        if d.starts_with('.') {
            continue; // the subprocess opt-in marker
        }
        host.load(d)
            .await
            .unwrap_or_else(|e| panic!("plugin `{d}` failed to load: {e:#}"));
    }
}

#[tokio::test]
async fn gallery_tools_dispatch_through_the_registry() {
    let (_tmp, registry, host, rec) = host();
    for d in [
        "reverse-echo",
        "reverse-echo-tierb",
        "base64-decoder",
        "smart-decode",
        "cvss-severity-band",
        "variables-greeting",
    ] {
        host.load(d).await.unwrap_or_else(|e| panic!("{d}: {e:#}"));
    }

    assert_eq!(
        call(&registry, "demo.reverse", json!({ "input": "abc" })).await,
        json!("cba")
    );
    // The Tier B build of the same graph behaves identically over stdio.
    assert_eq!(
        call(&registry, "demo.reverse_tierb", json!({ "input": "arrow" })).await,
        json!("worra")
    );
    assert_eq!(
        call(
            &registry,
            "demo.base64_decode",
            json!({ "input": "aGVsbG8gd29ybGQ=" })
        )
        .await,
        json!("hello world")
    );
    assert_eq!(
        call(&registry, "demo.cvss_band", json!({ "score": 9.8 })).await,
        json!("critical")
    );
    assert_eq!(
        call(&registry, "demo.cvss_band", json!({ "score": 5 })).await,
        json!("medium")
    );
    assert_eq!(
        call(&registry, "demo.greet", json!({ "name": "Ada" })).await,
        json!("Hello, @ada!")
    );

    // Smart decode forwards to decoder.smart with the real argument contract.
    let out = call(&registry, "demo.smart_decode", json!({ "input": "%41B" })).await;
    assert_eq!(out["result"]["input"], json!("%41B"));
    let calls = rec.tool_calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "decoder.smart");
}

#[tokio::test]
async fn gallery_tool_schemas_reach_the_registry_description() {
    let (_tmp, registry, host, _rec) = host();
    host.load("cvss-severity-band").await.unwrap();
    let info = registry
        .list()
        .into_iter()
        .find(|t| t.name == "demo.cvss_band")
        .expect("registered");
    assert!(
        info.description.contains("\"score\""),
        "MCP clients must see the argument schema: {}",
        info.description
    );
}

#[tokio::test]
async fn gallery_passive_checks_file_findings_on_matching_traffic() {
    let (_tmp, _registry, host, rec) = host();
    for d in [
        "server-version-disclosure",
        "server-version-disclosure-tierb",
        "missing-clickjacking-protection",
        "verbose-error-leak",
        "insecure-set-cookie-flags",
        "high-entropy-content",
    ] {
        host.load(d).await.unwrap_or_else(|e| panic!("{d}: {e:#}"));
    }

    // A response that trips every check.
    let secret: String = (0..512)
        .map(|i| {
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            alphabet[(i * 37 + i / 7) % alphabet.len()] as char
        })
        .collect();
    let bad = format!(
        "HTTP/1.1 500 Internal Server Error\r\nServer: nginx/1.21.0\r\nSet-Cookie: session=abc; Path=/\r\n\r\nUnhandled Exception at line 3 {secret}"
    );
    let outcomes = host.run_passive_checks(&exchange(&bad)).await;
    for o in &outcomes {
        assert!(
            o.result.is_ok(),
            "{} / {} failed: {:?}",
            o.plugin,
            o.check,
            o.result
        );
    }
    let found = take_findings(&rec);
    let mut rules: Vec<&str> = found.iter().map(|f| f.rule_id.as_str()).collect();
    rules.sort();
    assert_eq!(
        rules,
        vec![
            "demo.entropy_scan",
            "demo.error_leak",
            "demo.insecure_cookie",
            "demo.missing_xfo",
            "demo.server_version",
            "demo.server_version",
        ],
        "one finding per check (the Tier B server-version build too)"
    );
    for f in &found {
        assert_eq!(
            f.host, "shop.test",
            "{} must point at the exchange host",
            f.rule_id
        );
        assert_eq!(f.port, 8080, "{}", f.rule_id);
        assert_eq!(f.path, "/account", "{}", f.rule_id);
        assert!(f.source.starts_with("plugin:"), "{}", f.source);
    }

    // A clean response trips none of them.
    let good = "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Frame-Options: DENY\r\nSet-Cookie: s=1; HttpOnly\r\n\r\nhello";
    host.run_passive_checks(&exchange(good)).await;
    assert!(take_findings(&rec).is_empty());
}

#[tokio::test]
async fn gallery_active_checks_probe_the_scanned_target() {
    let (_tmp, _registry, host, rec) = host();
    host.load("exposed-path-probe").await.unwrap();
    host.load("exposed-path-probe-tierb").await.unwrap();

    let target = ActiveTarget::new("http", "lab.test", 4000, "/");
    let outcomes = host.run_active_checks(&target, None).await;
    assert_eq!(outcomes.len(), 2);
    for o in &outcomes {
        assert!(o.result.is_ok(), "{} failed: {:?}", o.check, o.result);
    }

    // Both builds sent to the target's real scheme/host/port ("in-scope" egress).
    let sends = rec.sends.lock().unwrap().clone();
    assert_eq!(sends.len(), 2);
    for s in &sends {
        assert_eq!(s["scheme"], json!("http"));
        assert_eq!(s["host"], json!("lab.test"));
        assert_eq!(s["port"], json!(4000));
    }
    let found = take_findings(&rec);
    assert_eq!(found.len(), 2);
    for f in &found {
        assert_eq!(f.rule_id, "demo.robots_probe");
        assert_eq!(
            (f.scheme.as_str(), f.host.as_str(), f.port),
            ("http", "lab.test", 4000)
        );
    }

    // `only` narrows the run to the named checks.
    let only = vec!["demo.robots_probe".to_string()];
    assert_eq!(host.run_active_checks(&target, Some(&only)).await.len(), 1);
}

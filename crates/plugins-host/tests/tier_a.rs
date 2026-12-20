//! Tier A (in-process JS / QuickJS) end-to-end: load the `echo-js` fixture
//! through a real `ToolRegistry`, prove its tools dispatch, that the wall-clock
//! watchdog interrupts a runaway handler, and that host callbacks are
//! capability-gated.

use std::path::PathBuf;
use std::sync::Arc;

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_plugins_host::{HostServices, PluginHost, PluginId};
use async_trait::async_trait;

struct MockServices;

#[async_trait]
impl HostServices for MockServices {
    async fn send(&self, _req: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        // Should never be reached: echo-js declares no egress/observe, so the
        // capability gate must deny before we get here.
        anyhow::bail!("send unexpectedly reached the host")
    }
    async fn call_tool(
        &self,
        _n: &str,
        _a: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("call_tool not expected")
    }
    fn add_finding(&self, _f: artemis_findings::Finding) -> anyhow::Result<()> {
        anyhow::bail!("add_finding not expected")
    }
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

async fn load_echo_js() -> (Arc<ToolRegistry<()>>, PluginHost<()>, PluginId) {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let host = PluginHost::new(registry.clone(), Arc::new(MockServices), fixtures_dir());
    let id = host.load("echo-js").await.expect("echo-js should load");
    (registry, host, id)
}

#[tokio::test]
async fn load_register_dispatch() {
    let (registry, host, id) = load_echo_js().await;
    assert_eq!(id, PluginId("artemis.echo-js".into()));
    assert!(registry.contains("echo.reverse"));
    assert!(registry.contains("echo.sum"));

    let out = registry
        .dispatch(
            "echo.reverse",
            serde_json::json!({ "input": "abc" }),
            &(),
            &AutoAllowGateway,
            "test",
            "test-client",
        )
        .await
        .expect("dispatch echo.reverse");
    assert_eq!(out["reversed"], "cba");

    let out = registry
        .dispatch(
            "echo.sum",
            serde_json::json!({ "nums": [1, 2, 3, 4] }),
            &(),
            &AutoAllowGateway,
            "test",
            "test-client",
        )
        .await
        .expect("dispatch echo.sum");
    assert_eq!(out["total"], 10);

    // The fixture registered three usable tools (+ echo.trysend).
    let listed = host.list().await;
    assert_eq!(listed.len(), 1);
    assert!(listed[0].tools.contains(&"echo.reverse".to_string()));

    // Unload removes exactly this plugin's tools.
    assert!(host.unload(&id).await.expect("unload"));
    assert!(!registry.contains("echo.reverse"));
    assert!(host.list().await.is_empty());
}

#[tokio::test]
async fn watchdog_interrupts_runaway_handler() {
    let (registry, _host, _id) = load_echo_js().await;
    // echo.spin loops forever; the 1s wall-clock deadline must interrupt it
    // and surface an error rather than hanging the test.
    let started = std::time::Instant::now();
    let res = registry
        .dispatch(
            "echo.spin",
            serde_json::json!({}),
            &(),
            &AutoAllowGateway,
            "test",
            "c",
        )
        .await;
    assert!(res.is_err(), "runaway handler must error, got {res:?}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "watchdog should fire ~1s"
    );
}

/// `HostServices` whose `call_tool` blocks forever — it stands in for a host
/// operation that wedges the interpreter thread inside a native callback, which
/// the in-interpreter watchdog cannot interrupt.
struct BlockingServices;

#[async_trait]
impl HostServices for BlockingServices {
    async fn send(&self, _req: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("send not expected")
    }
    async fn call_tool(
        &self,
        _n: &str,
        _a: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        // Never returns: the test relies on the independent host-side call
        // timeout, not on this ever completing.
        std::future::pending::<()>().await;
        unreachable!()
    }
    fn add_finding(&self, _f: artemis_findings::Finding) -> anyhow::Result<()> {
        anyhow::bail!("add_finding not expected")
    }
}

#[tokio::test]
async fn independent_host_timeout_unblocks_a_wedged_interpreter() {
    // hang.callslow calls a host tool that never returns, blocking the
    // interpreter thread in a native callback so the interrupt-handler watchdog
    // can't fire. The independent host-side timeout around call_guest_tool must
    // still return an error (and tear the plugin down) rather than hang forever.
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let host = PluginHost::new(registry.clone(), Arc::new(BlockingServices), fixtures_dir());
    let _id = host.load("hang-js").await.expect("hang-js loads");

    let started = std::time::Instant::now();
    let res = registry
        .dispatch(
            "hang.callslow",
            serde_json::json!({}),
            &(),
            &AutoAllowGateway,
            "test",
            "c",
        )
        .await;
    let elapsed = started.elapsed();
    assert!(res.is_err(), "a wedged call must error, got {res:?}");
    assert!(
        res.as_ref().unwrap_err().to_string().contains("timed out"),
        "error should name the timeout: {res:?}"
    );
    // wall_ms=300 + ~2s grace; well under 10s, and definitely not a hang.
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "host timeout must fire, took {elapsed:?}"
    );
    // Do NOT unload here: the interpreter thread is intentionally wedged, so
    // joining it would block. The leaked thread dies with the process.
}

#[tokio::test]
async fn host_callback_is_capability_gated() {
    let (registry, _host, _id) = load_echo_js().await;
    // echo.trysend calls artemis.send, but the manifest declares neither
    // observe nor egress hosts — the bridge must deny it (and MockServices.send
    // must never be reached).
    let res = registry
        .dispatch(
            "echo.trysend",
            serde_json::json!({}),
            &(),
            &AutoAllowGateway,
            "test",
            "c",
        )
        .await;
    let err = format!("{:?}", res.expect_err("send should be capability-denied"));
    assert!(
        err.contains("observe") || err.contains("egress"),
        "expected a capability denial, got: {err}"
    );
}

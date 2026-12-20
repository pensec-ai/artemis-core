//! Tier B (subprocess) self-protection: the host must survive a hostile child
//! that (a) writes an unbounded no-newline line to stdout, and (b) fires a
//! burst of concurrent guest->host requests — without OOMing or spawning
//! unbounded work.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use artemis_capability_bus::ToolRegistry;
use artemis_plugins_host::tier_b::MAX_INFLIGHT_GUEST_REQUESTS;
use artemis_plugins_host::{HostServices, PluginHost, SUBPROCESS_CONSENT_ACK};
use async_trait::async_trait;

/// A no-op services impl for tests that never reach the host.
struct Inert;

#[async_trait]
impl HostServices for Inert {
    async fn send(&self, _req: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("send not expected")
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

/// Regression: the Tier-B consent marker must CONTAIN the exact acknowledgement
/// token, not merely exist. A bare/garbage file (as any arbitrary-write path
/// could plant) must not silently enable unsandboxed native plugins on startup.
#[test]
fn planted_consent_marker_without_the_ack_token_is_rejected() {
    use std::fs;
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let (_tmp, plugin_dir) = common::stage_fixture("longline-plugin");
    let marker = plugin_dir.join(".allow_subprocess_plugins");

    // A garbage/empty marker must NOT count as consent.
    fs::write(&marker, b"enabled\n").unwrap();
    let host = PluginHost::new(registry.clone(), Arc::new(Inert), plugin_dir.clone());
    assert!(
        !host.subprocess_plugins_allowed(),
        "a marker without the ack token must not enable Tier B"
    );

    // Only the real acknowledgement token (what enable_subprocess_plugins writes)
    // counts.
    fs::write(&marker, SUBPROCESS_CONSENT_ACK.as_bytes()).unwrap();
    let host2 = PluginHost::new(registry, Arc::new(Inert), plugin_dir);
    assert!(
        host2.subprocess_plugins_allowed(),
        "the valid ack token must enable Tier B"
    );
}

#[tokio::test]
async fn overlong_stdout_line_tears_down_plugin_without_oom() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let (_tmp, plugin_dir) = common::stage_fixture("longline-plugin");
    let host = PluginHost::new(registry, Arc::new(Inert), plugin_dir);
    host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
        .expect("enable subprocess");

    // The child floods stdout with a multi-megabyte line that never ends in a
    // newline. The host's capped reader must trip, reap the child, and surface
    // a load error quickly — not buffer the whole thing and OOM, nor hang.
    let load = tokio::time::timeout(Duration::from_secs(15), host.load("longline-plugin")).await;
    let result = load.expect("load must not hang");
    assert!(
        result.is_err(),
        "a child that violates the line cap must fail to load, got {result:?}"
    );
}

/// Counts concurrent in-flight `call_tool` calls and remembers the peak.
struct CountingServices {
    current: AtomicUsize,
    peak: AtomicUsize,
}

#[async_trait]
impl HostServices for CountingServices {
    async fn send(&self, _req: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("send not expected")
    }
    async fn call_tool(
        &self,
        _n: &str,
        _a: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let now = self.current.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.current.fetch_sub(1, Ordering::SeqCst);
        Ok(serde_json::json!({ "ok": true }))
    }
    fn add_finding(&self, _f: artemis_findings::Finding) -> anyhow::Result<()> {
        anyhow::bail!("add_finding not expected")
    }
}

#[tokio::test]
async fn concurrent_guest_requests_are_capped() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let services = Arc::new(CountingServices {
        current: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
    });
    let (_tmp, plugin_dir) = common::stage_fixture("flood-plugin");
    let host = PluginHost::new(registry, services.clone(), plugin_dir);
    host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
        .expect("enable subprocess");

    // On activate the child fires 96 concurrent call_tool requests (>> the cap).
    let id = host.load("flood-plugin").await.expect("flood plugin loads");

    // Let the in-flight burst reach its peak.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let peak = services.peak.load(Ordering::SeqCst);
    assert!(peak > 0, "the burst should have reached the host at all");
    assert!(
        peak <= MAX_INFLIGHT_GUEST_REQUESTS,
        "peak concurrency {peak} must stay at or below the cap {MAX_INFLIGHT_GUEST_REQUESTS}"
    );

    host.unload(&id).await.expect("cleanup");
}

//! End-to-end: load the echo fixture through a real `ToolRegistry<()>`, prove
//! its tool is dispatchable across the subprocess boundary, and that unload
//! removes exactly that plugin's tools.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use artemis_capability_bus::{
    AutoAllowGateway, Tier, ToolCtx, ToolError, ToolHandler, ToolRegistry,
};
use artemis_plugins_host::{HostServices, PluginHost, PluginId, SUBPROCESS_CONSENT_ACK};
use async_trait::async_trait;

// --- A mock HostServices: the echo plugin never calls these. ---------------

struct MockServices;

#[async_trait]
impl HostServices for MockServices {
    async fn send(&self, _req: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("send not expected in this test")
    }
    async fn call_tool(
        &self,
        _name: &str,
        _args: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("call_tool not expected in this test")
    }
    fn add_finding(&self, _finding: artemis_findings::Finding) -> anyhow::Result<()> {
        anyhow::bail!("add_finding not expected in this test")
    }
}

// --- A native tool, to prove unload touches only the plugin's tools. --------

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct PingArgs {}

#[derive(serde::Serialize, schemars::JsonSchema)]
struct PingOut {
    pong: bool,
}

struct Ping;

#[async_trait]
impl ToolHandler<()> for Ping {
    fn name(&self) -> &'static str {
        "native.ping"
    }
    fn description(&self) -> &'static str {
        "a native tool"
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = PingArgs;
    type Output = PingOut;
    async fn call(&self, _ctx: &ToolCtx<'_, ()>, _args: PingArgs) -> Result<PingOut, ToolError> {
        Ok(PingOut { pong: true })
    }
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

#[tokio::test]
async fn load_register_dispatch_unload_roundtrip() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    // A pre-existing native tool that must survive the plugin's lifecycle.
    registry.register(Ping);
    assert!(registry.contains("native.ping"));

    let (_tmp, plugin_dir) = common::stage_fixture("echo-plugin");
    let host = PluginHost::new(registry.clone(), Arc::new(MockServices), plugin_dir);
    // echo-plugin is Tier B (subprocess) — default-off, so opt in first.
    host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
        .expect("enable subprocess plugins");

    // Load the echo fixture (resolved relative to the host's plugin dir).
    let id = host
        .load("echo-plugin")
        .await
        .expect("echo plugin should load");
    assert_eq!(id, PluginId("artemis.echo".into()));

    // The plugin tool is now a first-class registry entry.
    assert!(registry.contains("echo.reverse"), "echo.reverse registered");

    // Dispatch it through the real registry — proving load → register →
    // dispatch across the subprocess boundary.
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
        .expect("dispatch succeeds");
    assert_eq!(out["output"], "cba");

    // list() reports the contributed tool.
    let listed = host.list().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);
    assert_eq!(listed[0].tools, vec!["echo.reverse".to_string()]);

    // Unload removes exactly the plugin's tool, leaving the native one.
    let removed = host.unload(&id).await.expect("unload");
    assert!(removed);
    assert!(!registry.contains("echo.reverse"), "plugin tool removed");
    assert!(registry.contains("native.ping"), "native tool untouched");
    assert!(host.list().await.is_empty());

    // Unloading again is a no-op.
    assert!(!host.unload(&id).await.expect("second unload"));
}

#[tokio::test]
async fn double_load_is_rejected() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let (_tmp, plugin_dir) = common::stage_fixture("echo-plugin");
    let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir);
    host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
        .expect("enable subprocess plugins");

    let id = host.load("echo-plugin").await.expect("first load");
    let err = host
        .load("echo-plugin")
        .await
        .expect_err("second load must fail");
    assert!(err.to_string().contains("already loaded"), "{err}");

    host.unload(&id).await.expect("cleanup");
}

#[tokio::test]
async fn rejects_absolute_plugin_path() {
    let registry = Arc::new(ToolRegistry::<()>::new());
    let host = PluginHost::new(registry, Arc::new(MockServices), fixtures_dir());
    // An absolute path to the fixture must be refused — loading is confined
    // to the managed plugin directory (RCE guard).
    let abs = fixtures_dir().join("echo-plugin");
    assert!(abs.is_absolute());
    let err = host
        .load(&abs)
        .await
        .expect_err("absolute path must be rejected");
    assert!(
        err.to_string().contains("absolute") || err.to_string().contains("relative"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn names_the_path_of_a_missing_plugin() {
    let registry = Arc::new(ToolRegistry::<()>::new());
    let host = PluginHost::new(registry, Arc::new(MockServices), fixtures_dir());
    let err = host.load("no-such-plugin").await.unwrap_err().to_string();
    assert!(err.starts_with("no plugin found at "), "{err}");
    assert!(err.ends_with("no-such-plugin"), "{err}");
}

#[tokio::test]
async fn rejects_parent_dir_traversal() {
    let registry = Arc::new(ToolRegistry::<()>::new());
    let host = PluginHost::new(registry, Arc::new(MockServices), fixtures_dir());
    let err = host
        .load("../fixtures/echo-plugin")
        .await
        .expect_err("`..` traversal must be rejected");
    assert!(err.to_string().contains(".."), "unexpected error: {err}");
}

// --- Fix 1: Tier B default-off + explicit consent --------------------------

#[tokio::test]
async fn subprocess_plugin_refused_while_default_off() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let (_tmp, plugin_dir) = common::stage_fixture("echo-plugin");
    let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir);

    // Default is OFF: a fresh install has not opted in.
    assert!(!host.subprocess_plugins_allowed());
    let err = host
        .load("echo-plugin")
        .await
        .expect_err("subprocess plugin must be refused while disabled");
    let msg = err.to_string();
    assert!(
        msg.contains("subprocess") && (msg.contains("disabled") || msg.contains("default")),
        "error must explain subprocess plugins are disabled by default: {msg}"
    );
}

#[tokio::test]
async fn enabling_subprocess_requires_exact_acknowledgement() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let (_tmp, plugin_dir) = common::stage_fixture("echo-plugin");
    let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir);

    // A bare / wrong acknowledgement is refused and does not flip the flag.
    assert!(host.enable_subprocess_plugins("yes please").is_err());
    assert!(host.enable_subprocess_plugins("").is_err());
    assert!(!host.subprocess_plugins_allowed());

    // The exact phrase enables it, and the choice persists on disk.
    host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
        .expect("exact acknowledgement enables");
    assert!(host.subprocess_plugins_allowed());
    assert!(
        plugin_dir_marker_exists(host.plugin_dir()),
        "opt-in must be persisted per-install"
    );
}

#[tokio::test]
async fn subprocess_opt_in_persists_across_host_rebuild() {
    let (_tmp, plugin_dir) = common::stage_fixture("echo-plugin");
    {
        let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
        let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir.clone());
        host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)
            .expect("enable");
    }
    // A brand-new host over the same plugin dir reads the persisted opt-in and
    // loads the subprocess plugin without re-consenting.
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir);
    assert!(
        host.subprocess_plugins_allowed(),
        "opt-in survived a rebuild"
    );
    let id = host
        .load("echo-plugin")
        .await
        .expect("load after persisted opt-in");
    host.unload(&id).await.expect("cleanup");

    // Disabling clears the persisted marker.
    host.disable_subprocess_plugins().expect("disable");
    assert!(!host.subprocess_plugins_allowed());
}

#[tokio::test]
async fn tier_a_loads_while_subprocess_disabled() {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let (_tmp, plugin_dir) = common::stage_fixture("echo-js");
    let host = PluginHost::new(registry.clone(), Arc::new(MockServices), plugin_dir);
    // No opt-in: Tier A (sandboxed) must still load.
    assert!(!host.subprocess_plugins_allowed());
    let id = host.load("echo-js").await.expect("tier A loads regardless");
    assert!(registry.contains("echo.reverse"));
    host.unload(&id).await.expect("cleanup");
}

fn plugin_dir_marker_exists(dir: &std::path::Path) -> bool {
    dir.join(".allow_subprocess_plugins").exists()
}

// --- Fix 2: entry confinement (applies to both tiers) ----------------------

async fn load_err_for_entry(entry_line: &str) -> String {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let tmp = common::TempDir::new();
    let plugin_dir = tmp.path().to_path_buf();
    // Tier A so the subprocess gate never short-circuits the entry check.
    let manifest = format!(
        "id = \"evil.entry\"\nname = \"Evil\"\nversion = \"0.1.0\"\n\
         tier = \"tier_a\"\napi = \"1\"\n{entry_line}\n"
    );
    common::write_manifest(&plugin_dir, "evil", &manifest);
    let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir);
    host.load("evil")
        .await
        .expect_err("malicious entry must be rejected")
        .to_string()
}

#[tokio::test]
async fn rejects_absolute_entry() {
    let err = load_err_for_entry("entry = \"/usr/bin/x\"").await;
    assert!(
        err.contains("entry") && err.contains("absolute"),
        "absolute entry must be rejected: {err}"
    );
}

#[tokio::test]
async fn rejects_parent_traversal_entry() {
    let err = load_err_for_entry("entry = \"../../etc/passwd\"").await;
    assert!(
        err.contains("entry") && err.contains(".."),
        "`..` entry must be rejected: {err}"
    );
}

#[tokio::test]
#[cfg(unix)]
async fn rejects_symlink_escape_entry() {
    use std::os::unix::fs::symlink;

    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let tmp = common::TempDir::new();
    let plugin_dir = tmp.path().to_path_buf();
    let manifest = "id = \"evil.link\"\nname = \"Evil\"\nversion = \"0.1.0\"\n\
                    tier = \"tier_a\"\napi = \"1\"\nentry = \"plugin.js\"\n";
    common::write_manifest(&plugin_dir, "evil", manifest);
    // entry is an in-dir name, but it is a symlink pointing OUTSIDE the plugin
    // directory — canonicalization must catch the escape.
    let outside = tmp.path().join("outside-secret");
    std::fs::write(&outside, "secret").expect("write outside file");
    symlink(&outside, plugin_dir.join("evil").join("plugin.js")).expect("make symlink");

    let host = PluginHost::new(registry, Arc::new(MockServices), plugin_dir);
    let err = host
        .load("evil")
        .await
        .expect_err("symlink escape must be rejected")
        .to_string();
    assert!(
        err.contains("escape"),
        "symlink escape must be rejected: {err}"
    );
}

//! Every tier's registrations pass the manifest capability gate: a Tier A
//! plugin cannot register a tool without `register_tools`, nor a check kind its
//! manifest does not list. (Tier B gates each `register_*` message as it
//! arrives; Tiers A and C collect in-process and are gated at commit.)

mod common;

use std::sync::Arc;

use artemis_capability_bus::ToolRegistry;
use artemis_plugins_host::{HostServices, PluginHost};
use async_trait::async_trait;

struct NoServices;

#[async_trait]
impl HostServices for NoServices {
    async fn send(&self, _r: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("unused")
    }
    async fn call_tool(
        &self,
        _n: &str,
        _a: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("unused")
    }
    fn add_finding(&self, _f: artemis_findings::Finding) -> anyhow::Result<()> {
        anyhow::bail!("unused")
    }
}

const TOOL_JS: &str = "artemis.registerTool({ name: 'gate.tool', handler: () => 1 });";
const CHECK_JS: &str =
    "artemis.registerCheck({ name: 'gate.check', kind: 'active', handler: () => null });";

async fn load(caps: &str, js: &str) -> anyhow::Result<()> {
    let tmp = common::TempDir::new();
    let manifest = format!(
        "id = \"test.gate\"\nname = \"Gate\"\nversion = \"0.1.0\"\ntier = \"tier_a\"\napi = \"1\"\nentry = \"plugin.js\"\n\n[capabilities]\n{caps}\n"
    );
    common::write_manifest(tmp.path(), "gate", &manifest);
    std::fs::write(tmp.path().join("gate").join("plugin.js"), js).unwrap();
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let host = PluginHost::new(registry.clone(), Arc::new(NoServices), tmp.path());
    let r = host.load("gate").await.map(|_| ());
    if r.is_err() {
        assert!(
            !registry.contains("gate.tool"),
            "a rejected load registers nothing"
        );
    }
    r
}

#[tokio::test]
async fn tier_a_tool_requires_register_tools() {
    let err = load("", TOOL_JS)
        .await
        .expect_err("undeclared tool must be rejected");
    assert!(err.to_string().contains("register_tools"), "{err}");
    load("register_tools = true", TOOL_JS)
        .await
        .expect("declared tool loads");
}

#[tokio::test]
async fn tier_a_check_kind_must_be_declared() {
    let err = load("register_checks = [\"passive\"]", CHECK_JS)
        .await
        .expect_err("an active check under a passive-only manifest must be rejected");
    assert!(err.to_string().contains("active"), "{err}");
    load("register_checks = [\"active\"]", CHECK_JS)
        .await
        .expect("declared kind loads");
}

#[tokio::test]
async fn installed_lists_plugin_folders_with_their_manifests() {
    let tmp = common::TempDir::new();
    let ok = "id = \"test.ok\"\nname = \"Ok\"\nversion = \"1.0.0\"\ntier = \"tier_a\"\napi = \"1\"\nentry = \"plugin.js\"\n\n[capabilities]\nregister_tools = true\n";
    common::write_manifest(tmp.path(), "b-ok", ok);
    std::fs::write(tmp.path().join("b-ok").join("plugin.js"), TOOL_JS).unwrap();
    common::write_manifest(tmp.path(), "a-bad", "id = \"x\"\napi = \"99\"\n");
    std::fs::create_dir_all(tmp.path().join("not-a-plugin")).unwrap();
    std::fs::create_dir_all(tmp.path().join(".hidden")).unwrap();

    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let host = PluginHost::new(registry, Arc::new(NoServices), tmp.path());
    let before = host.installed().await;
    let folders: Vec<&str> = before.iter().map(|p| p.folder.as_str()).collect();
    assert_eq!(folders, vec!["a-bad", "b-ok"]);
    assert!(before[0].manifest.is_err());
    assert!(!before[1].loaded);
    assert_eq!(before[1].manifest.as_ref().unwrap().id, "test.ok");

    host.load("b-ok").await.unwrap();
    assert!(host.installed().await[1].loaded);
}

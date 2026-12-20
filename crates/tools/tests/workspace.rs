//! Behavioral tests for `workspace.export` / `workspace.manifest` /
//! `workspace.import`: export the live (seeded) workspace to a bundle, read
//! its manifest back, and import it into a fresh directory.

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use serde_json::json;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

#[tokio::test]
async fn export_manifest_import_round_trip() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    common::seed_fake_exchange(&h, "a.example.com", "/one", 200).await;

    let scratch = tempfile::TempDir::new().unwrap();
    let bundle = scratch.path().join("ws.artemis");

    // export
    let out = reg
        .dispatch(
            "workspace.export",
            json!({
                "out_path": bundle.to_string_lossy(),
                "include_audit": false,
                "label": "test-bundle",
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("export");
    assert_eq!(out["label"], "test-bundle");
    assert_eq!(out["encrypted"], false);
    assert!(out["db_bytes"].as_u64().unwrap() > 0);
    assert!(bundle.exists(), "bundle file written");

    // manifest (read-only inspect)
    let out = reg
        .dispatch(
            "workspace.manifest",
            json!({ "bundle_path": bundle.to_string_lossy() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("manifest");
    assert_eq!(out["label"], "test-bundle");
    assert_eq!(out["included_audit"], false);

    // import into a fresh empty dir
    let dest = tempfile::TempDir::new().unwrap();
    let dest_dir = dest.path().join("imported");
    let out = reg
        .dispatch(
            "workspace.import",
            json!({
                "bundle_path": bundle.to_string_lossy(),
                "dest_dir": dest_dir.to_string_lossy(),
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("import");
    assert_eq!(out["label"], "test-bundle");
    assert!(dest_dir.join("project.sqlite").exists(), "db restored");
}

#[tokio::test]
async fn manifest_errors_on_missing_bundle() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "workspace.manifest",
            json!({ "bundle_path": "/nonexistent/no.artemis" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("missing bundle");
    assert!(err.to_string().contains("workspace.manifest"));
}

//! Manifest parsing + validation.

use artemis_plugins_host::manifest::{self, PluginTier};

const GOOD: &str = r#"
id = "acme.graphql-scanner"
name = "GraphQL Scanner"
version = "1.2.0"
tier = "wasm"
api = "1"
entry = "plugin.wasm"

[capabilities]
register_tools = true
register_checks = ["active", "passive"]
intercept = false
observe = true
add_findings = true
call_tools = ["findings.list"]
ui_panel = true

[egress]
hosts = ["in-scope"]

[limits]
mem_mb = 128
wall_ms = 5000
"#;

#[test]
fn parses_and_validates_a_good_manifest() {
    let m = artemis_plugins_api::Manifest::from_toml(GOOD).expect("parse");
    assert_eq!(m.id, "acme.graphql-scanner");
    assert_eq!(m.tier, PluginTier::Wasm);
    assert!(m.capabilities.register_tools);
    assert_eq!(m.capabilities.call_tools, vec!["findings.list"]);
    assert_eq!(m.egress.hosts, vec!["in-scope"]);
    assert_eq!(m.limits.and_then(|l| l.wall_ms), Some(5000));
    manifest::validate(&m).expect("good manifest should validate");
}

#[test]
fn rejects_api_major_mismatch() {
    let src = GOOD.replace("api = \"1\"", "api = \"2\"");
    let m = artemis_plugins_api::Manifest::from_toml(&src).expect("parse");
    let err = manifest::validate(&m).expect_err("api 2 must be rejected");
    assert!(
        matches!(err, manifest::ManifestError::ApiMismatch { .. }),
        "expected ApiMismatch, got {err:?}"
    );
}

#[test]
fn rejects_undeclared_capability_unknown_check_kind() {
    let src = GOOD.replace(
        "register_checks = [\"active\", \"passive\"]",
        "register_checks = [\"interactive\"]",
    );
    let m = artemis_plugins_api::Manifest::from_toml(&src).expect("parse");
    let err = manifest::validate(&m).expect_err("unknown check kind must be rejected");
    assert!(
        matches!(err, manifest::ManifestError::UndeclaredCapability(_)),
        "expected UndeclaredCapability, got {err:?}"
    );
}

#[test]
fn rejects_empty_identity_fields() {
    let src = GOOD.replace("id = \"acme.graphql-scanner\"", "id = \"\"");
    let m = artemis_plugins_api::Manifest::from_toml(&src).expect("parse");
    assert!(matches!(
        manifest::validate(&m),
        Err(manifest::ManifestError::EmptyField("id"))
    ));
}

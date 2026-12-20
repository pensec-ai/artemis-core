//! Spawn the real `quiver` binary as a subprocess and drive it
//! through its actual stdin/stdout. This is the closest in-container
//! approximation of a harness like Cursor or Claude Desktop pointing at
//! Artemis — same binary, same transport, same catalogue.

use std::sync::Arc;
use std::time::Duration;

use rmcp::model::CallToolRequestParams;
use rmcp::transport::child_process::TokioChildProcess;
use rmcp::{ClientHandler, ServiceExt};
use tempfile::tempdir;
use tokio::process::Command;

#[derive(Debug, Clone, Default)]
struct NullClient;

impl ClientHandler for NullClient {}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subprocess_lists_the_full_mvp_catalogue() {
    // Build + locate the binary. In the normal workspace layout cargo
    // publishes a per-package env var pointing at the built artifact.
    let bin = env!("CARGO_BIN_EXE_quiver");

    let dir = tempdir().unwrap();
    let mut cmd = Command::new(bin);
    cmd.arg("--data-dir").arg(dir.path());
    cmd.arg("--log-level").arg("warn");

    let child = TokioChildProcess::new(cmd).expect("spawn child");
    let client = NullClient.serve(child).await.expect("handshake");

    // Give the server a brief moment after handshake to finish any post-
    // init bookkeeping before we query it. list_all_tools is otherwise
    // deterministic — this is belt-and-braces insurance against flake.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let tools = client.list_all_tools().await.expect("list_all_tools");
    let names: Vec<_> = tools.iter().map(|t| t.name.as_ref()).collect();

    // Spot-check: one tool from each category, plus the full count.
    for expected in [
        "proxy.status",
        "proxy.list_requests",
        "scope.get",
        "repeater.send",
        "decoder.transform",
        "comparer.diff",
        "intruder.launch",
        "intruder.get_results",
        "findings.list",
        "findings.get",
        "findings.create",
        "findings.update",
        "scanner.list_checks",
        "scanner.status",
        "scanner.passive_enable",
        "scanner.active_scan",
        "crawler.start",
        "crawler.status",
        "discovery.run",
        "collaborator.status",
        "collaborator.generate_payload",
        "collaborator.poll",
        "collaborator.configure",
        "csrf.generate_poc",
        "clickbandit.generate",
        "target.analyze",
        "organizer.add",
        "organizer.list",
        "plugins.list",
        "macros.record",
        "macros.list",
        "macros.replay",
        "session_rules.set",
        "session_rules.list",
        "ratelimit.set",
        "scanner.schedule",
        "scanner.schedules",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected} in {names:?}"
        );
    }

    // Security hardening: the stdio surface is driven by an untrusted client
    // with every tier auto-approved, so the scope-mutating tool, the plugin
    // loader/unloader, and the unconfined workspace bundle-IO tools (arbitrary
    // host-path read/write) must NOT be exposed. Scope over stdio is set only
    // via --scope / ARTEMIS_SCOPE_SUFFIXES. (See STDIO_DENIED_TOOLS in the
    // binary.)
    const DENIED: [&str; 6] = [
        "scope.set",
        "plugins.load",
        "plugins.unload",
        "workspace.export",
        "workspace.import",
        "workspace.manifest",
    ];
    for denied in DENIED {
        assert!(
            !names.contains(&denied),
            "withheld tool {denied} must be absent from stdio catalogue: {names:?}"
        );
    }
    assert_eq!(
        names.len(),
        artemis_tools::TOOL_COUNT - DENIED.len(),
        "expected {} tools (full catalogue minus {} withheld), got {}: {names:?}",
        artemis_tools::TOOL_COUNT - DENIED.len(),
        DENIED.len(),
        names.len()
    );

    // Round-trip a Low-tier tool to prove dispatch works end-to-end.
    // The decoder.transform contract: `input_b64` is the raw byte buffer
    // base64-encoded for transport. Here we pass the raw bytes "artemis"
    // (base64 "YXJ0ZW1pcw==") and ask the op to base64-encode them, so
    // the output_text comes back as "YXJ0ZW1pcw==".
    let call = client
        .call_tool(
            CallToolRequestParams::new("decoder.transform").with_arguments(
                serde_json::json!({
                    "input_b64": "YXJ0ZW1pcw==",
                    "op": "base64",
                    "direction": "encode",
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .expect("decoder call");
    assert_eq!(call.is_error, Some(false));
    let structured = call.structured_content.as_ref().expect("structured");
    assert_eq!(structured["output_text"], "YXJ0ZW1pcw==");

    client.cancel().await.ok();
    let _ = Arc::new(dir); // keep tempdir alive until here
}

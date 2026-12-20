//! Tier C (sandboxed WASM / `wasmi`) end-to-end. Tier C is always compiled in,
//! so this runs on a plain `cargo test` — no feature flag.
//!
//! The guest is a tiny hand-written `.wat`, compiled to `.wasm` at test time
//! via the `wat` crate (no external toolchain), staged into a temp plugin dir
//! with a `tier = "wasm"` manifest, and loaded through a real `ToolRegistry`.
//! It proves:
//!   (a) a guest tool call round-trips through the JSON-RPC bridge and returns
//!       a result (args in, result out, exact bytes both ways);
//!   (b) a guest `add_finding` reaches `HostServices`;
//!   (c) the sandbox DENIES an ungranted capability (an un-declared `send`);
//!   (d) fuel metering traps a runaway compute loop rather than hanging.

mod common;

use std::sync::Arc;
use std::sync::Mutex;

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_findings::Finding;
use artemis_plugins_host::{HostServices, PluginHost, PluginId};
use async_trait::async_trait;

/// Records findings the guest files; denies `send`/`call_tool` so reaching
/// either is a test failure (the capability gate must stop `send` first).
#[derive(Default)]
struct RecordingServices {
    findings: Mutex<Vec<Finding>>,
}

#[async_trait]
impl HostServices for RecordingServices {
    async fn send(&self, _req: serde_json::Value) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("send unexpectedly reached the host (should be capability-denied)")
    }
    async fn call_tool(
        &self,
        _n: &str,
        _a: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::bail!("call_tool not expected")
    }
    fn add_finding(&self, f: Finding) -> anyhow::Result<()> {
        self.findings.lock().unwrap().push(f);
        Ok(())
    }
}

const MANIFEST: &str = r#"
id = "artemis.wasm-echo"
name = "WASM Echo Plugin"
version = "0.1.0"
tier = "wasm"
api = "1"
entry = "plugin.wasm"

[capabilities]
register_tools = true
add_findings = true

[egress]
hosts = []

[limits]
wall_ms = 2000
mem_mb = 16
"#;

/// Escape a string for a WAT data literal.
fn wat_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Build the guest `.wat`. Data segments hold NUL-terminated JSON payloads so
/// the guest never hardcodes lengths (it `strlen`s them); the guest dispatches
/// `call_tool` on the byte at offset 14, which is the character right after
/// `wasm.` in the serialized `{"name":"wasm.X...}` — distinct per tool
/// (e/f/t/s), so no in-guest JSON parsing is needed.
fn guest_wat() -> String {
    let reg_echo = r#"{"method":"register_tool","params":{"name":"wasm.echo"}}"#;
    let reg_finding = r#"{"method":"register_tool","params":{"name":"wasm.finding"}}"#;
    let reg_trysend = r#"{"method":"register_tool","params":{"name":"wasm.trysend"}}"#;
    let reg_spin = r#"{"method":"register_tool","params":{"name":"wasm.spin"}}"#;
    // A full Finding (all required fields) so host-side deserialization succeeds.
    let add_finding = r#"{"method":"add_finding","params":{"finding":{"id":"00000000-0000-7000-8000-000000000001","rule_id":"wasm.test","name":"WASM finding","severity":"low","confidence":"firm","scheme":"http","host":"example.com","port":80,"path":"/","insertion_point":null,"detail":"filed from a wasm guest","evidence":[],"fingerprint":"wasm-fp-1","status":"open","first_seen":"2026-01-01T00:00:00Z","last_seen":"2026-01-01T00:00:00Z","source":"plugin:artemis.wasm-echo"}}}"#;
    let send = r#"{"method":"send","params":{"request":{"scheme":"http","host":"example.com","port":80,"raw":""}}}"#;
    let filed_result = r#"{"value":{"filed":true}}"#;
    let value_prefix = r#"{"value":"#; // 9 bytes

    let seg =
        |off: u32, json: &str| format!("  (data (i32.const {off}) \"{}\\00\")\n", wat_escape(json));
    let mut data = String::new();
    data.push_str(&seg(1024, reg_echo));
    data.push_str(&seg(1280, reg_finding));
    data.push_str(&seg(1536, reg_trysend));
    data.push_str(&seg(1792, reg_spin));
    data.push_str(&seg(2048, add_finding));
    data.push_str(&seg(2816, send));
    data.push_str(&seg(3072, filed_result));
    // value_prefix: exactly 9 bytes, no terminator (length is hardcoded in do_echo).
    data.push_str(&format!(
        "  (data (i32.const 3200) \"{}\")\n",
        wat_escape(value_prefix)
    ));

    format!(
        r#"(module
  (import "env" "host_call" (func $host_call (param i32 i32) (result i64)))
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 8192))
{data}
  (func $alloc (export "alloc") (param $size i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap
      (i32.and
        (i32.add (i32.add (global.get $heap) (local.get $size)) (i32.const 7))
        (i32.const -8)))
    (local.get $p))

  (func $strlen (param $ptr i32) (result i32)
    (local $i i32)
    (block $done (loop $l
      (br_if $done (i32.eqz (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.get $i))

  (func $memcpy (param $dst i32) (param $src i32) (param $len i32)
    (local $i i32)
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
      (i32.store8 (i32.add (local.get $dst) (local.get $i))
                  (i32.load8_u (i32.add (local.get $src) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l))))

  (func $pack (param $ptr i32) (param $len i32) (result i64)
    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $ptr)) (i64.const 32))
      (i64.extend_i32_u (local.get $len))))

  ;; activate: emit the register_tool calls, then return 0.
  (func $activate (export "activate") (param $ptr i32) (param $len i32) (result i64)
    (drop (call $host_call (i32.const 1024) (call $strlen (i32.const 1024))))
    (drop (call $host_call (i32.const 1280) (call $strlen (i32.const 1280))))
    (drop (call $host_call (i32.const 1536) (call $strlen (i32.const 1536))))
    (drop (call $host_call (i32.const 1792) (call $strlen (i32.const 1792))))
    (i64.const 0))

  ;; echo: result value is the whole input payload: {{"value": <input>}}.
  (func $do_echo (param $ptr i32) (param $len i32) (result i64)
    (local $out i32) (local $total i32)
    (local.set $total (i32.add (local.get $len) (i32.const 10)))
    (local.set $out (call $alloc (local.get $total)))
    (call $memcpy (local.get $out) (i32.const 3200) (i32.const 9))
    (call $memcpy (i32.add (local.get $out) (i32.const 9)) (local.get $ptr) (local.get $len))
    (i32.store8 (i32.add (local.get $out) (i32.add (local.get $len) (i32.const 9))) (i32.const 125))
    (call $pack (local.get $out) (local.get $total)))

  ;; finding: file a finding via the host, then return a constant result.
  (func $do_finding (result i64)
    (drop (call $host_call (i32.const 2048) (call $strlen (i32.const 2048))))
    (call $pack (i32.const 3072) (call $strlen (i32.const 3072))))

  ;; trysend: attempt an un-declared egress; forward the host's (denied)
  ;; envelope straight back as this tool's result envelope.
  (func $do_trysend (result i64)
    (call $host_call (i32.const 2816) (call $strlen (i32.const 2816))))

  ;; spin: a runaway loop; fuel metering must trap it.
  (func $do_spin (result i64)
    (loop $l (br $l))
    (i64.const 0))

  (func $call_tool (export "call_tool") (param $ptr i32) (param $len i32) (result i64)
    (local $disc i32)
    (local.set $disc (i32.load8_u (i32.add (local.get $ptr) (i32.const 14))))
    (if (i32.eq (local.get $disc) (i32.const 101))
      (then (return (call $do_echo (local.get $ptr) (local.get $len)))))
    (if (i32.eq (local.get $disc) (i32.const 102))
      (then (return (call $do_finding))))
    (if (i32.eq (local.get $disc) (i32.const 116))
      (then (return (call $do_trysend))))
    (if (i32.eq (local.get $disc) (i32.const 115))
      (then (return (call $do_spin))))
    (i64.const 0))
)"#,
        data = data
    )
}

/// Compile the guest WAT and stage it + a manifest into a fresh temp plugin
/// directory. Returns the temp-dir guard and the plugin-dir path.
fn stage_wasm_plugin() -> (common::TempDir, std::path::PathBuf) {
    let wasm = wat::parse_str(guest_wat()).expect("compile guest wat");
    let tmp = common::TempDir::new();
    let plugin_dir = tmp.path().to_path_buf();
    let dir = plugin_dir.join("wasm-echo");
    std::fs::create_dir_all(&dir).expect("create plugin subdir");
    std::fs::write(dir.join("manifest.toml"), MANIFEST).expect("write manifest");
    std::fs::write(dir.join("plugin.wasm"), &wasm).expect("write wasm");
    (tmp, plugin_dir)
}

async fn load_plugin() -> (
    Arc<ToolRegistry<()>>,
    Arc<RecordingServices>,
    PluginHost<()>,
    PluginId,
) {
    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let services = Arc::new(RecordingServices::default());
    // The host reads the `.wasm` fully into memory during `load`, so the staged
    // dir only needs to outlive that call; the guard drops when this returns.
    let (_tmp, plugin_dir) = stage_wasm_plugin();
    let host = PluginHost::new(registry.clone(), services.clone(), &plugin_dir);
    let id = host.load("wasm-echo").await.expect("wasm-echo should load");
    (registry, services, host, id)
}

#[tokio::test]
async fn load_and_round_trip_a_guest_tool() {
    let (registry, _services, host, id) = load_plugin().await;
    assert_eq!(id, PluginId("artemis.wasm-echo".into()));
    // activate registered all four tools through the bridge.
    for t in ["wasm.echo", "wasm.finding", "wasm.trysend", "wasm.spin"] {
        assert!(registry.contains(t), "tool `{t}` should be registered");
    }

    // (a) round-trip: args in, exact payload back out through the JSON-RPC bridge.
    let out = registry
        .dispatch(
            "wasm.echo",
            serde_json::json!({ "x": 42 }),
            &(),
            &AutoAllowGateway,
            "test",
            "c",
        )
        .await
        .expect("dispatch wasm.echo");
    assert_eq!(out["name"], "wasm.echo", "the guest saw the tool name");
    assert_eq!(out["args"]["x"], 42, "the guest saw the args, bytes intact");

    // Unload removes exactly this plugin's tools.
    assert!(host.unload(&id).await.expect("unload"));
    assert!(!registry.contains("wasm.echo"));
}

#[tokio::test]
async fn guest_add_finding_reaches_host_services() {
    let (registry, services, _host, _id) = load_plugin().await;
    // (b) the guest calls back into HostServices.add_finding over the bridge.
    let out = registry
        .dispatch(
            "wasm.finding",
            serde_json::json!({}),
            &(),
            &AutoAllowGateway,
            "test",
            "c",
        )
        .await
        .expect("dispatch wasm.finding");
    assert_eq!(out["filed"], true);

    let findings = services.findings.lock().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "exactly one finding should have been filed"
    );
    assert_eq!(findings[0].rule_id, "wasm.test");
    assert_eq!(findings[0].host, "example.com");
}

#[tokio::test]
async fn sandbox_denies_ungranted_capability() {
    let (registry, _services, _host, _id) = load_plugin().await;
    // (c) wasm.trysend attempts `send`, which the manifest never granted
    // (no observe, no egress). The capability gate must deny it, and the mock
    // HostServices.send (which bails) must never be reached.
    let res = registry
        .dispatch(
            "wasm.trysend",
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
        "expected a capability denial naming observe/egress, got: {err}"
    );
}

#[tokio::test]
async fn fuel_traps_a_runaway_loop() {
    let (registry, _services, _host, _id) = load_plugin().await;
    // (d) a runaway compute loop must trap on fuel exhaustion, not hang.
    let started = std::time::Instant::now();
    let res = registry
        .dispatch(
            "wasm.spin",
            serde_json::json!({}),
            &(),
            &AutoAllowGateway,
            "test",
            "c",
        )
        .await;
    let err = format!("{:?}", res.expect_err("runaway loop must error"));
    assert!(
        err.to_lowercase().contains("fuel"),
        "error should name fuel exhaustion, got: {err}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "fuel trap should fire well before the wall-clock timeout"
    );
}

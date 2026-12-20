//! Tier C — the sandboxed WASM plugin runtime.
//!
//! A `.wasm` guest module is loaded into [`wasmi`] (a pure-Rust interpreter, no
//! JIT) and driven over the **same** `plugins-api` JSON-RPC protocol as Tiers
//! A/B — it registers tools/checks during `activate` and may call back into
//! [`HostServices`](crate::api::HostServices) (`send`, `call_tool`,
//! `add_finding`), each re-checked against the manifest by
//! [`crate::capability`]. See [`wasm_rt`] for the ABI and sandbox details.
//!
//! Tier C is always compiled in — `wasmi` is a non-optional dependency and WASM
//! plugins are a first-class shipping capability. There is no feature gate and
//! no refusing stub: every build (standalone, quiver, and the desktop app)
//! loads `tier = "wasm"` plugins. See [`wasm_rt`] for the ABI and sandbox.

use std::path::Path;
use std::sync::Arc;

use artemis_plugins_api::Manifest;

use crate::api::HostServices;
use crate::registration::{GuestTransport, PluginRegistrations};

mod wasm_rt;

/// Load a Tier C (WASM) plugin: instantiate the guest module in a locked-down
/// `wasmi` sandbox and run the `activate` handshake.
pub async fn load(
    entry: &Path,
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
) -> anyhow::Result<(Arc<dyn GuestTransport>, PluginRegistrations)> {
    wasm_rt::load(entry, manifest, services).await
}

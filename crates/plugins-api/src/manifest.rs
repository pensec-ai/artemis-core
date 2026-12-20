//! The plugin manifest — a plugin's declared contract with the host.
//!
//! These are pure serde data types shared verbatim with guest SDKs; all
//! validation lives host-side in `artemis-plugins-host`. A manifest ships as
//! `manifest.toml` next to the plugin's entry point.

use serde::{Deserialize, Serialize};

/// Which execution tier the host must load this plugin under. The tier is a
/// packaging / isolation choice; all three present the same guest API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginTier {
    /// In-process JS via rquickjs (sandboxed; memory and wall-clock bounded).
    #[serde(rename = "tier_a")]
    TierA,
    /// Out-of-process native binary speaking JSON-RPC 2.0 over stdio.
    Subprocess,
    /// WASM via wasmi (sandboxed; fuel and memory bounded). Requires the host
    /// to be built with the `wasm` feature.
    Wasm,
}

/// The capability bundle the operator approves at load time. The host grants
/// nothing beyond what is declared here; every field defaults to the least
/// privilege so an omitted entry means "not allowed".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// May register bus tools.
    #[serde(default)]
    pub register_tools: bool,
    /// Scanner check kinds the plugin may register: `"passive"` / `"active"`.
    #[serde(default)]
    pub register_checks: Vec<String>,
    /// May rewrite in-flight traffic (High-tier grant).
    #[serde(default)]
    pub intercept: bool,
    /// May observe traffic read-only via `on_exchange`.
    #[serde(default)]
    pub observe: bool,
    /// May file findings.
    #[serde(default)]
    pub add_findings: bool,
    /// Explicit allowlist of other bus tools this plugin may call. Never `*`.
    #[serde(default)]
    pub call_tools: Vec<String>,
    /// May contribute a UI panel.
    #[serde(default)]
    pub ui_panel: bool,
}

/// Hosts the plugin may reach. Still enforced downstream by the `ScopeGuard`
/// at `SendEngine`; this only narrows further and is shown to the operator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Egress {
    /// `["in-scope"]` or an explicit host list. Empty means no egress.
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// Optional resource-bound overrides. Each field is a *request* that the host
/// clamps to a hard host maximum (`min(requested, HOST_MAX)`); it can only
/// lower a bound, never raise it past the host ceiling. See
/// `artemis-plugins-host::limits`.
///
/// There is no `cpu_ms`: CPU-time accounting is not enforceable on the runtimes
/// the host actually runs (an in-process QuickJS thread, a bare subprocess),
/// and a limit the host silently ignores is worse than none. Wall-clock time
/// (`wall_ms`) is the enforced time bound. Unknown fields (including a
/// `cpu_ms` left over from an old manifest) are ignored on parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Memory ceiling in megabytes (requested; clamped to the host maximum).
    pub mem_mb: Option<u64>,
    /// Wall-clock deadline in milliseconds (requested; clamped to the host
    /// maximum). Bounds the activate handshake and each guest-tool call.
    pub wall_ms: Option<u64>,
}

/// A plugin's full declared contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Stable, reverse-DNS-ish identifier, e.g. `"acme.graphql-scanner"`.
    pub id: String,
    /// Human-readable name shown to the operator.
    pub name: String,
    /// Plugin version (informational).
    pub version: String,
    /// Execution tier the host loads this under.
    pub tier: PluginTier,
    /// `plugins-api` major version the plugin was built against, e.g. `"1"`.
    pub api: String,
    /// Entry point: an executable (tier B), `main.js` (tier A), or
    /// `plugin.wasm` (tier C), resolved relative to the manifest directory.
    pub entry: String,
    /// Declared capability bundle.
    #[serde(default)]
    pub capabilities: Capabilities,
    /// Declared egress.
    #[serde(default)]
    pub egress: Egress,
    /// Optional resource-bound overrides.
    #[serde(default)]
    pub limits: Option<Limits>,
}

impl Manifest {
    /// Parse a manifest from its `manifest.toml` text. This is pure
    /// deserialisation; semantic validation lives in the host's
    /// `manifest::validate`.
    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }

    /// Parse a manifest from JSON (used by SDK tooling and tests).
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

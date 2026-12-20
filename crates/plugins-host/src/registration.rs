//! Turning a guest's registrations into real bus entries.
//!
//! A plugin tool's arguments and output are dynamic JSON, so it cannot be a
//! statically-typed tool. Each registered tool is wrapped host-side in a
//! [`PluginToolShim`] whose handler marshals the call across the tier
//! transport. The registry then treats it exactly like a native tool: it is
//! tier-gated and dispatched through the same pipeline.
//!
//! ## Why a `ToolHandler`, not a hand-written `DynTool`
//!
//! The registry stores [`DynTool`] trait objects, and it would read cleanest to
//! implement `DynTool<Ctx>` on the shim directly. Rust's coherence rules
//! forbid it: `capability_bus` has a blanket `impl<Ctx, T: ToolHandler<Ctx>>
//! DynTool<Ctx> for T`, and a downstream crate could legally add
//! `impl ToolHandler<TheirCtx> for PluginToolShim` (a local type as the trait's
//! parameter satisfies the orphan rule), so a direct context-generic `DynTool`
//! impl would be a potential overlap. Instead the shim implements
//! [`ToolHandler`] with `Args = Output = serde_json::Value`; the blanket impl
//! auto-erases it into the `DynTool` the registry stores, and
//! `register_dyn(Arc::new(shim))` works unchanged. The tool's name,
//! description, and tier flow through verbatim; the published JSON Schema is
//! permissive (the per-plugin schema is retained on [`RegisteredTool`] for the
//! Extensions UI).

use std::sync::Arc;

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_plugins_api::{CheckKind, RunCheckParams, ToolTier};
use async_trait::async_trait;
use serde_json::Value;

/// How the host reaches into a running guest. Implemented by each tier runtime
/// (Tier A QuickJS, Tier B subprocess, Tier C WASM); the shim holds one to
/// invoke guest tools, the host uses it to run guest scanner checks and to tear
/// a plugin down.
#[async_trait]
pub trait GuestTransport: Send + Sync {
    /// Invoke a guest-registered tool (a host → guest `call_tool`) and return
    /// its JSON result.
    async fn call_guest_tool(&self, name: &str, args: Value) -> anyhow::Result<Value>;

    /// Run a guest-registered scanner check (a host -> guest `run_check`). The
    /// check reports by filing findings through `add_finding`; the returned
    /// value is informational.
    async fn run_check(&self, params: RunCheckParams) -> anyhow::Result<Value>;

    /// Stop the runtime and release its resources (reap the child process).
    async fn shutdown(&self);
}

/// Map a guest-requested tool tier onto the bus's own tier.
pub fn map_tier(t: ToolTier) -> Tier {
    match t {
        ToolTier::Low => Tier::Low,
        ToolTier::Medium => Tier::Medium,
        ToolTier::High => Tier::High,
    }
}

/// A bus tool backed by a guest plugin. Context-generic — it forwards every
/// call to the transport and ignores `ctx.state`, so the host never needs to
/// name the concrete `AppDeps`.
pub struct PluginToolShim {
    name: &'static str,
    description: &'static str,
    tier: Tier,
    transport: Arc<dyn GuestTransport>,
}

impl PluginToolShim {
    /// Build a shim. `name` and `description` are leaked to `'static` because
    /// the registry keys on `&'static str` (see
    /// `capability_bus::ToolRegistry::register_dyn`). The leak is bounded by
    /// the number of plugin tools ever loaded.
    pub fn new(
        name: &str,
        description: &str,
        tier: Tier,
        transport: Arc<dyn GuestTransport>,
    ) -> Self {
        PluginToolShim {
            name: Box::leak(name.to_owned().into_boxed_str()),
            description: Box::leak(description.to_owned().into_boxed_str()),
            tier,
            transport,
        }
    }
}

#[async_trait]
impl<Ctx: Send + Sync + 'static> ToolHandler<Ctx> for PluginToolShim {
    fn name(&self) -> &'static str {
        self.name
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn tier(&self) -> Tier {
        self.tier
    }

    type Args = Value;
    type Output = Value;

    async fn call(&self, _ctx: &ToolCtx<'_, Ctx>, args: Value) -> Result<Value, ToolError> {
        self.transport
            .call_guest_tool(self.name, args)
            .await
            .map_err(|e| ToolError::internal(format!("plugin tool `{}` failed: {e}", self.name)))
    }
}

/// A scanner check a guest registered. Exposed via [`crate::PluginInfo`] and
/// run by [`crate::PluginHost::run_passive_checks`] /
/// [`crate::PluginHost::run_active_checks`], which the orchestrator drives from
/// proxy traffic and active scans.
#[derive(Debug, Clone)]
pub struct RegisteredCheck {
    pub name: String,
    pub kind: CheckKind,
    pub description: String,
}

/// A tool a guest registered, captured during `activate`.
#[derive(Debug, Clone)]
pub struct RegisteredTool {
    pub name: String,
    pub description: String,
    pub schema: Value,
    pub tier: ToolTier,
}

/// Everything a guest contributed during `activate`, accumulated until the
/// handshake completes and then committed all-or-nothing.
#[derive(Debug, Default)]
pub struct PluginRegistrations {
    pub tools: Vec<RegisteredTool>,
    pub checks: Vec<RegisteredCheck>,
}

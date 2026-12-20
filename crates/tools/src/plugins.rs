//! `plugins.*` management tools: list, load, unload.
//!
//! Thin bus wrappers over the [`PluginHost`] held (via a `OnceLock`) on
//! [`AppDeps`]. `plugins.load` is **High** tier (it confirms the plugin's whole
//! capability bundle); `plugins.unload` is Medium; `plugins.list` is Low.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_plugins_api::manifest::{Capabilities, PluginTier};
use artemis_plugins_host::{PluginHost, PluginId, PluginInfo, PluginState};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::deps::AppDeps;

fn host(ctx: &ToolCtx<'_, AppDeps>) -> Result<Arc<PluginHost<AppDeps>>, ToolError> {
    ctx.state
        .plugin_host
        .get()
        .cloned()
        .ok_or_else(|| ToolError::internal("plugin host is not initialized in this runtime"))
}

fn tier_str(t: &PluginTier) -> &'static str {
    match t {
        PluginTier::TierA => "tier_a",
        PluginTier::Subprocess => "subprocess",
        PluginTier::Wasm => "wasm",
    }
}

fn state_str(s: &PluginState) -> &'static str {
    match s {
        PluginState::Loaded => "loaded",
        PluginState::Quarantined => "quarantined",
    }
}

/// Flatten the declared capability bundle into a display list.
fn cap_list(c: &Capabilities) -> Vec<String> {
    let mut v = Vec::new();
    if c.register_tools {
        v.push("register_tools".into());
    }
    for k in &c.register_checks {
        v.push(format!("register_checks:{k}"));
    }
    if c.intercept {
        v.push("intercept".into());
    }
    if c.observe {
        v.push("observe".into());
    }
    if c.add_findings {
        v.push("add_findings".into());
    }
    for t in &c.call_tools {
        v.push(format!("call_tools:{t}"));
    }
    if c.ui_panel {
        v.push("ui_panel".into());
    }
    v
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PluginInfoIO {
    pub id: String,
    pub name: String,
    pub tier: String,
    pub state: String,
    pub capabilities: Vec<String>,
    pub egress: Vec<String>,
    pub tools: Vec<String>,
    pub checks: Vec<String>,
}

impl From<&PluginInfo> for PluginInfoIO {
    fn from(p: &PluginInfo) -> Self {
        PluginInfoIO {
            id: p.id.0.clone(),
            name: p.name.clone(),
            tier: tier_str(&p.tier).to_string(),
            state: state_str(&p.state).to_string(),
            capabilities: cap_list(&p.capabilities),
            egress: p.egress.hosts.clone(),
            tools: p.tools.clone(),
            checks: p.checks.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// plugins.list
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PluginsListArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PluginsListOut {
    pub plugins: Vec<PluginInfoIO>,
}

pub struct PluginsList;

#[async_trait]
impl ToolHandler<AppDeps> for PluginsList {
    fn name(&self) -> &'static str {
        "plugins.list"
    }
    fn description(&self) -> &'static str {
        "List installed plugins with their tier, state, declared capabilities, and contributed tools/checks."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = PluginsListArgs;
    type Output = PluginsListOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        // An uninitialized host (headless harness) lists nothing rather than
        // erroring — discovery should stay cheap and infallible.
        let plugins = match ctx.state.plugin_host.get() {
            Some(h) => h.list().await.iter().map(PluginInfoIO::from).collect(),
            None => Vec::new(),
        };
        Ok(PluginsListOut { plugins })
    }
}

// ---------------------------------------------------------------------------
// plugins.load
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PluginsLoadArgs {
    /// Plugin directory or manifest path (relative to the plugin dir or absolute).
    pub path: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PluginsLoadOut {
    pub id: String,
}

pub struct PluginsLoad;

#[async_trait]
impl ToolHandler<AppDeps> for PluginsLoad {
    fn name(&self) -> &'static str {
        "plugins.load"
    }
    fn description(&self) -> &'static str {
        "Validate a plugin's manifest and load it, granting the capability bundle it declares. Plugin tools then appear in the tool catalogue."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = PluginsLoadArgs;
    type Output = PluginsLoadOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let host = host(ctx)?;
        let id = host
            .load(&args.path)
            .await
            .map_err(|e| ToolError::internal(format!("plugins.load: {e:#}")))?;
        Ok(PluginsLoadOut { id: id.0 })
    }
}

// ---------------------------------------------------------------------------
// plugins.unload
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PluginsUnloadArgs {
    pub id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PluginsUnloadOut {
    pub unloaded: bool,
}

pub struct PluginsUnload;

#[async_trait]
impl ToolHandler<AppDeps> for PluginsUnload {
    fn name(&self) -> &'static str {
        "plugins.unload"
    }
    fn description(&self) -> &'static str {
        "Tear down a plugin's registrations (its tools are removed from the catalogue) and stop its runtime."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = PluginsUnloadArgs;
    type Output = PluginsUnloadOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let host = host(ctx)?;
        let unloaded = host
            .unload(&PluginId(args.id))
            .await
            .map_err(|e| ToolError::internal(format!("plugins.unload: {e}")))?;
        Ok(PluginsUnloadOut { unloaded })
    }
}

/// One plugin scanner check the host ran, as reported alongside a scan.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PluginCheckRun {
    /// The plugin's manifest id.
    pub plugin: String,
    /// The check's registered name.
    pub check: String,
    pub ok: bool,
    /// Why the check failed (it never affects the scan or other checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl From<artemis_plugins_host::CheckOutcome> for PluginCheckRun {
    fn from(o: artemis_plugins_host::CheckOutcome) -> Self {
        PluginCheckRun {
            plugin: o.plugin.0,
            check: o.check,
            ok: o.result.is_ok(),
            error: o.result.err(),
        }
    }
}

/// Run every loaded plugin's **active** checks against the target of a
/// captured exchange — the plugin half of `scanner.active_scan`. Returns an
/// empty list when no plugin host is running or no plugin has active checks.
/// `only` mirrors the scan's check filter: when given, only plugin checks
/// named in it run. Plugin checks file their findings themselves.
pub async fn run_plugin_active_checks(
    deps: &AppDeps,
    exchange_id: &str,
    only: Option<&[String]>,
) -> Vec<PluginCheckRun> {
    let Some(host) = deps.plugin_host.get().cloned() else {
        return Vec::new();
    };
    if !host
        .has_checks(artemis_plugins_api::CheckKind::Active)
        .await
    {
        return Vec::new();
    }
    let summary = match deps.history.get_summary(exchange_id) {
        Ok(Some(s)) => s,
        Ok(None) => return Vec::new(),
        Err(e) => {
            tracing::warn!(exchange_id, error = %e, "plugin active checks: cannot load exchange");
            return Vec::new();
        }
    };
    let target = artemis_plugins_api::ActiveTarget::new(
        &summary.scheme,
        &summary.host,
        summary.port,
        &summary.path,
    );
    host.run_active_checks(&target, only)
        .await
        .into_iter()
        .map(PluginCheckRun::from)
        .collect()
}

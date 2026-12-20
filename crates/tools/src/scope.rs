//! `scope.get` / `scope.set`.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_history::ScopeRuleRow;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeRule};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

#[derive(Debug, Deserialize, Serialize, JsonSchema, Clone)]
pub struct ScopeRuleIO {
    /// `true` = include-rule (allowlist), `false` = exclude-rule (block even
    /// when an allowlist would match).
    pub include: bool,
    /// Match hosts whose name ends with this suffix. `""` matches everything.
    #[serde(default)]
    pub host_suffix: Option<String>,
    /// Regex over the host.
    #[serde(default)]
    pub host_regex: Option<String>,
    /// Match request paths that begin with this prefix.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// When true, only match HTTPS exchanges.
    #[serde(default)]
    pub https_only: bool,
}

impl From<ScopeRuleIO> for ScopeRule {
    fn from(r: ScopeRuleIO) -> Self {
        ScopeRule {
            include: r.include,
            host_suffix: r.host_suffix,
            host_regex: r.host_regex,
            path_prefix: r.path_prefix,
            https_only: r.https_only,
        }
    }
}

impl From<&ScopeRule> for ScopeRuleIO {
    fn from(r: &ScopeRule) -> Self {
        ScopeRuleIO {
            include: r.include,
            host_suffix: r.host_suffix.clone(),
            host_regex: r.host_regex.clone(),
            path_prefix: r.path_prefix.clone(),
            https_only: r.https_only,
        }
    }
}

// ---------------------------------------------------------------------------
// scope.get
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScopeGetArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScopeGetOut {
    pub rules: Vec<ScopeRuleIO>,
}

pub struct ScopeGet;

#[async_trait]
impl ToolHandler<AppDeps> for ScopeGet {
    fn name(&self) -> &'static str {
        "scope.get"
    }
    fn description(&self) -> &'static str {
        "Return the active scope rules (include / exclude patterns)."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ScopeGetArgs;
    type Output = ScopeGetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules = ctx
            .state
            .scope_rules
            .lock()
            .iter()
            .map(ScopeRuleIO::from)
            .collect();
        Ok(ScopeGetOut { rules })
    }
}

// ---------------------------------------------------------------------------
// scope.set — atomic replace
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScopeSetArgs {
    pub rules: Vec<ScopeRuleIO>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScopeSetOut {
    pub applied: usize,
}

pub struct ScopeSet;

#[async_trait]
impl ToolHandler<AppDeps> for ScopeSet {
    fn name(&self) -> &'static str {
        "scope.set"
    }
    fn description(&self) -> &'static str {
        "Replace the scope ruleset atomically and save it with the project. In-flight requests see either the old or new set, never a partial state."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ScopeSetArgs;
    type Output = ScopeSetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules: Vec<ScopeRule> = args.rules.into_iter().map(ScopeRule::from).collect();
        let compiled = CompiledScope::compile(&ScopeConfig {
            rules: rules.clone(),
        })
        .map_err(|e| ToolError::internal(format!("compile scope: {e}")))?;
        let rows: Vec<ScopeRuleRow> = rules
            .iter()
            .map(|r| ScopeRuleRow {
                include: r.include,
                host_suffix: r.host_suffix.clone(),
                host_regex: r.host_regex.clone(),
                path_prefix: r.path_prefix.clone(),
                https_only: r.https_only,
            })
            .collect();
        let applied = rules.len();
        // Same order as the desktop app's scope edits: nothing changes unless
        // the rules are saved, and the lock keeps concurrent edits apart.
        let mut current = ctx.state.scope_rules.lock();
        ctx.state
            .history
            .save_scope_rules(&rows)
            .map_err(|e| ToolError::internal(format!("save scope: {e}")))?;
        ctx.state.scope.replace(compiled);
        *current = rules;
        Ok(ScopeSetOut { applied })
    }
}

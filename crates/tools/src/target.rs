//! `target.analyze` — summarise a host's attack surface from captured history.
//!
//! Thin bus wrapper over [`artemis_history::HistoryStore::analyze_target`].
//! Read-only, no egress. The store's [`TargetReport`] family only derives
//! `Serialize`, so this crate owns a small IO mirror that also derives
//! `JsonSchema` (same decoupling as `findings::FindingSummaryIO`). Low tier.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_history::{ParamStat, PathStat, TargetReport};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TargetAnalyzeArgs {
    /// Host to analyze (exact match against captured exchanges).
    pub host: String,
}

/// One endpoint's summary on the wire. Mirrors [`PathStat`].
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PathStatIO {
    pub path: String,
    pub methods: Vec<String>,
    /// True when the endpoint was seen with more than one distinct query
    /// string (it takes parameters).
    pub dynamic: bool,
    pub count: u64,
}

impl From<PathStat> for PathStatIO {
    fn from(p: PathStat) -> Self {
        PathStatIO {
            path: p.path,
            methods: p.methods,
            dynamic: p.dynamic,
            count: p.count,
        }
    }
}

/// One parameter's summary on the wire. Mirrors [`ParamStat`].
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ParamStatIO {
    pub name: String,
    /// Where the param appears, e.g. `["query"]`.
    pub locations: Vec<String>,
    pub distinct_values: u64,
    pub example: String,
}

impl From<ParamStat> for ParamStatIO {
    fn from(p: ParamStat) -> Self {
        ParamStatIO {
            name: p.name,
            locations: p.locations,
            distinct_values: p.distinct_values,
            example: p.example,
        }
    }
}

/// The host attack-surface report on the wire. Mirrors [`TargetReport`].
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct TargetReportIO {
    pub host: String,
    pub paths: Vec<PathStatIO>,
    pub params: Vec<ParamStatIO>,
    /// Heuristic auth-related endpoints (path-name based).
    pub auth_surfaces: Vec<String>,
}

impl From<TargetReport> for TargetReportIO {
    fn from(r: TargetReport) -> Self {
        TargetReportIO {
            host: r.host,
            paths: r.paths.into_iter().map(PathStatIO::from).collect(),
            params: r.params.into_iter().map(ParamStatIO::from).collect(),
            auth_surfaces: r.auth_surfaces,
        }
    }
}

pub struct TargetAnalyze;

#[async_trait]
impl ToolHandler<AppDeps> for TargetAnalyze {
    fn name(&self) -> &'static str {
        "target.analyze"
    }
    fn description(&self) -> &'static str {
        "Summarise a host's attack surface from captured history: endpoints, parameters, and likely auth surfaces."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = TargetAnalyzeArgs;
    type Output = TargetReportIO;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let report = ctx
            .state
            .history
            .analyze_target(&args.host)
            .map_err(|e| ToolError::internal(format!("target.analyze: {e}")))?;
        Ok(TargetReportIO::from(report))
    }
}

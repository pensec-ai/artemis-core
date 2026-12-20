//! `scanner.*` tools: list_checks, status, passive_enable, active_scan.
//!
//! Thin bus wrappers over [`artemis_scanner::Scanner`] (held on [`AppDeps`]).
//! `scanner.active_scan` is [`Tier::High`] (approval-gated like
//! `intruder.launch`) because it sends mutating traffic to the target.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_scanner::ScanConfig;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

/// One check in the catalogue.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CheckInfoIO {
    pub id: String,
    pub severity: String,
    pub description: String,
}

fn to_check_infos(
    checks: Vec<(&'static str, artemis_scanner::Severity, &'static str)>,
) -> Vec<CheckInfoIO> {
    checks
        .into_iter()
        .map(|(id, sev, desc)| CheckInfoIO {
            id: id.to_string(),
            severity: sev.as_str().to_string(),
            description: desc.to_string(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// scanner.list_checks
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScannerListChecksArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScannerListChecksOut {
    pub passive: Vec<CheckInfoIO>,
    pub active: Vec<CheckInfoIO>,
}

pub struct ScannerListChecks;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerListChecks {
    fn name(&self) -> &'static str {
        "scanner.list_checks"
    }
    fn description(&self) -> &'static str {
        "List the available passive and active scanner checks with their severities."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ScannerListChecksArgs;
    type Output = ScannerListChecksOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        Ok(ScannerListChecksOut {
            passive: to_check_infos(ctx.state.scanner.passive_checks()),
            active: to_check_infos(ctx.state.scanner.active_checks()),
        })
    }
}

// ---------------------------------------------------------------------------
// scanner.status
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScannerStatusArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SeverityCount {
    pub severity: String,
    pub count: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScannerStatusOut {
    pub passive_enabled: bool,
    pub passive_checks: usize,
    pub active_checks: usize,
    /// Current finding tally per severity.
    pub findings_by_severity: Vec<SeverityCount>,
}

pub struct ScannerStatus;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerStatus {
    fn name(&self) -> &'static str {
        "scanner.status"
    }
    fn description(&self) -> &'static str {
        "Report scanner state: whether passive scanning is on, how many checks are registered, and the current finding tally per severity."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ScannerStatusArgs;
    type Output = ScannerStatusOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let by_sev = ctx
            .state
            .findings
            .count_by_severity()
            .map_err(|e| ToolError::internal(format!("scanner.status: {e}")))?
            .into_iter()
            .map(|(severity, count)| SeverityCount { severity, count })
            .collect();
        Ok(ScannerStatusOut {
            passive_enabled: ctx.state.scanner.passive_enabled(),
            passive_checks: ctx.state.scanner.passive_checks().len(),
            active_checks: ctx.state.scanner.active_checks().len(),
            findings_by_severity: by_sev,
        })
    }
}

// ---------------------------------------------------------------------------
// scanner.passive_enable
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScannerPassiveEnableArgs {
    pub enabled: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScannerPassiveEnableOut {
    pub enabled: bool,
}

pub struct ScannerPassiveEnable;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerPassiveEnable {
    fn name(&self) -> &'static str {
        "scanner.passive_enable"
    }
    fn description(&self) -> &'static str {
        "Turn passive scanning (findings filed from observed traffic) on or off."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ScannerPassiveEnableArgs;
    type Output = ScannerPassiveEnableOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let enabled = ctx.state.scanner.set_passive_enabled(args.enabled);
        Ok(ScannerPassiveEnableOut { enabled })
    }
}

// ---------------------------------------------------------------------------
// scanner.active_scan
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScannerActiveScanArgs {
    /// Id of a captured exchange to scan (its request becomes the seed).
    #[serde(default)]
    pub exchange_id: Option<String>,
    /// Instead of `exchange_id`: scan the captured requests whose URL starts
    /// with this one, one per method and path, newest first.
    #[serde(default)]
    pub url_prefix: Option<String>,
    /// Max in-flight check jobs (default 8).
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    /// Restrict to these active check ids; omit to run all.
    #[serde(default)]
    pub checks: Option<Vec<String>>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScannerActiveScanOut {
    /// Number of check×insertion-point jobs executed.
    pub jobs: usize,
    /// Ids of findings filed (may include consolidations onto existing ones).
    pub finding_ids: Vec<String>,
    /// Requests that were refused or got no response. Above zero, the scan is
    /// incomplete: an empty `finding_ids` does not mean the target is clean.
    pub failed_requests: usize,
    /// Why the most recent of them failed.
    pub last_error: Option<String>,
    /// Plugin active checks that also ran against the target (they file their
    /// own findings). Empty when no loaded plugin registers an active check.
    #[serde(default)]
    pub plugin_checks: Vec<crate::plugins::PluginCheckRun>,
}

pub struct ScannerActiveScan;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerActiveScan {
    fn name(&self) -> &'static str {
        "scanner.active_scan"
    }
    fn description(&self) -> &'static str {
        "Launch an active vulnerability scan against a captured exchange: enumerate insertion points, send mutated requests through the scope gate, and file findings. If failed_requests is above zero the scan is incomplete. Sends mutating traffic to the target."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = ScannerActiveScanArgs;
    type Output = ScannerActiveScanOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let mut config = ScanConfig::default();
        if let Some(mc) = args.max_concurrency {
            config.max_concurrency = mc.max(1);
        }
        config.checks = args.checks.clone();

        let oast = ctx.state.oast();

        let fail = |e: anyhow::Error| ToolError::internal(format!("scanner.active_scan: {e}"));
        let seeds = match (&args.exchange_id, &args.url_prefix) {
            (Some(id), None) => vec![id.clone()],
            (None, Some(url)) => scan_seeds(&ctx.state.history, url).map_err(fail)?,
            _ => return Err(fail(anyhow::anyhow!("pass exchange_id or url_prefix"))),
        };
        let mut out = ScannerActiveScanOut {
            jobs: 0,
            finding_ids: Vec::new(),
            failed_requests: 0,
            last_error: None,
            plugin_checks: Vec::new(),
        };
        for id in &seeds {
            let report = ctx
                .state
                .scanner
                .scan_exchange_with_oast(id, config.clone(), Some(oast.clone()), None)
                .await
                .map_err(fail)?;
            out.jobs += report.jobs;
            out.finding_ids.extend(report.finding_ids);
            out.failed_requests += report.failed_requests;
            out.last_error = report.last_error.or(out.last_error);
            out.plugin_checks.extend(
                crate::plugins::run_plugin_active_checks(ctx.state, id, args.checks.as_deref())
                    .await,
            );
        }
        Ok(out)
    }
}

/// Most requests one `url_prefix` scan covers.
const MAX_SCAN_SEEDS: usize = 50;

/// Captured exchanges at or beneath `prefix`, newest first, one per method and
/// path. Traffic generated by Intruder and the scanner itself is skipped.
fn scan_seeds(
    history: &artemis_history::HistoryStore,
    prefix: &str,
) -> anyhow::Result<Vec<String>> {
    let url = url::Url::parse(prefix)?;
    let host = url.host_str().unwrap_or_default().to_string();
    let rows = history.list(&artemis_history::ExchangeFilter {
        host_contains: Some(host.clone()),
        limit: Some(2000),
        ..Default::default()
    })?;
    let mut seen = std::collections::HashSet::new();
    let seeds: Vec<String> = rows
        .into_iter()
        .filter(|r| {
            r.scheme == url.scheme()
                && r.host == host
                && Some(r.port) == url.port_or_known_default()
                && r.path.starts_with(url.path())
                && !r.tool_source.starts_with("scanner")
                && !r.tool_source.starts_with("intruder")
        })
        .filter(|r| {
            let path = r.path.split('?').next().unwrap_or_default().to_string();
            seen.insert((r.method.clone(), path))
        })
        .map(|r| r.id)
        .take(MAX_SCAN_SEEDS)
        .collect();
    anyhow::ensure!(!seeds.is_empty(), "no captured requests under {prefix}");
    Ok(seeds)
}

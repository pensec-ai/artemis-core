//! `findings.list` / `findings.get` / `findings.create` / `findings.update`.
//!
//! Thin bus wrappers over [`artemis_history::FindingStore`]. The canonical
//! [`Finding`] type (and its enums) already impl `Serialize + JsonSchema`, so
//! `findings.get` returns it directly. List summaries and the producer-input
//! shape get local IO structs (same decoupling as `ScopeRuleIO`) so the wire
//! format is owned here and `artemis-history` needn't depend on schemars.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_findings::{Confidence, Evidence, Finding, FindingStatus, NewFinding, Severity};
use artemis_history::{FindingFilter, FindingRow};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

// ---------------------------------------------------------------------------
// Shared IO shapes
// ---------------------------------------------------------------------------

/// A finding summary as returned by `findings.list` (no evidence bodies).
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct FindingSummaryIO {
    pub id: String,
    pub rule_id: String,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub insertion_point: Option<String>,
    pub status: String,
    pub last_seen: String,
    pub source: String,
}

impl From<FindingRow> for FindingSummaryIO {
    fn from(r: FindingRow) -> Self {
        FindingSummaryIO {
            id: r.id,
            rule_id: r.rule_id,
            name: r.name,
            severity: r.severity,
            confidence: r.confidence,
            host: r.host,
            port: r.port,
            path: r.path,
            insertion_point: r.insertion_point,
            status: r.status,
            last_seen: r.last_seen,
            source: r.source,
        }
    }
}

/// One evidence excerpt on the wire. Mirrors [`Evidence`]; kept local so the
/// create-input schema is owned by this crate.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct EvidenceIO {
    #[serde(default)]
    pub exchange_id: Option<String>,
    #[serde(default)]
    pub request_b64: Option<String>,
    #[serde(default)]
    pub response_b64: Option<String>,
    #[serde(default)]
    pub highlights: Vec<[u64; 2]>,
    #[serde(default)]
    pub note: String,
}

impl From<EvidenceIO> for Evidence {
    fn from(e: EvidenceIO) -> Self {
        Evidence {
            exchange_id: e.exchange_id,
            request_b64: e.request_b64,
            response_b64: e.response_b64,
            highlights: e.highlights,
            note: e.note,
        }
    }
}

fn parse_severity(s: &str) -> Result<Severity, ToolError> {
    Severity::parse(s).ok_or_else(|| {
        ToolError::internal(format!(
            "invalid severity {s:?} (expected one of: info, low, medium, high, critical)"
        ))
    })
}

fn parse_confidence(s: &str) -> Result<Confidence, ToolError> {
    Confidence::parse(s).ok_or_else(|| {
        ToolError::internal(format!(
            "invalid confidence {s:?} (expected one of: tentative, firm, certain)"
        ))
    })
}

fn parse_status(s: &str) -> Result<FindingStatus, ToolError> {
    FindingStatus::parse(s).ok_or_else(|| {
        ToolError::internal(format!(
            "invalid status {s:?} (expected one of: open, confirmed, false_positive, fixed)"
        ))
    })
}

/// RFC3339-ish unix timestamp `secs.millis`, matching the store's own clock.
fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

// ---------------------------------------------------------------------------
// findings.list
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindingsListArgs {
    /// Keep findings at or above this severity (info|low|medium|high|critical).
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Substring match on host.
    #[serde(default)]
    pub host_contains: Option<String>,
    /// Exact triage status (open|confirmed|false_positive|fixed).
    #[serde(default)]
    pub status: Option<String>,
    /// Max rows to return (default 500).
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FindingsListOut {
    pub findings: Vec<FindingSummaryIO>,
}

pub struct FindingsList;

#[async_trait]
impl ToolHandler<AppDeps> for FindingsList {
    fn name(&self) -> &'static str {
        "findings.list"
    }
    fn description(&self) -> &'static str {
        "List security findings (summaries), filtered by severity, host, and status."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = FindingsListArgs;
    type Output = FindingsListOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let min_severity = match &args.min_severity {
            Some(s) => Some(parse_severity(s)?),
            None => None,
        };
        let status = match &args.status {
            Some(s) => Some(parse_status(s)?),
            None => None,
        };
        let filter = FindingFilter {
            min_severity,
            host_contains: args.host_contains,
            status,
            limit: args.limit,
        };
        let rows = ctx
            .state
            .findings
            .list(&filter)
            .map_err(|e| ToolError::internal(format!("findings.list: {e}")))?;
        Ok(FindingsListOut {
            findings: rows.into_iter().map(FindingSummaryIO::from).collect(),
        })
    }
}

// ---------------------------------------------------------------------------
// findings.get
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindingsGetArgs {
    pub id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FindingsGetOut {
    /// `null` when no finding has that id.
    pub finding: Option<Finding>,
}

pub struct FindingsGet;

#[async_trait]
impl ToolHandler<AppDeps> for FindingsGet {
    fn name(&self) -> &'static str {
        "findings.get"
    }
    fn description(&self) -> &'static str {
        "Fetch one finding by id, including its full evidence."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = FindingsGetArgs;
    type Output = FindingsGetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let finding = ctx
            .state
            .findings
            .get(&args.id)
            .map_err(|e| ToolError::internal(format!("findings.get: {e}")))?;
        Ok(FindingsGetOut { finding })
    }
}

// ---------------------------------------------------------------------------
// findings.create
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindingsCreateArgs {
    pub rule_id: String,
    pub name: String,
    /// info|low|medium|high|critical
    pub severity: String,
    /// tentative|firm|certain
    pub confidence: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    #[serde(default)]
    pub insertion_point: Option<String>,
    /// Markdown: what it is, why it matters, how to remediate.
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceIO>,
    /// Producer tag. Defaults to `"manual"` when omitted.
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FindingsCreateOut {
    /// Stored finding id. May be an existing id when the finding
    /// consolidated onto a prior one with the same fingerprint.
    pub id: String,
}

pub struct FindingsCreate;

#[async_trait]
impl ToolHandler<AppDeps> for FindingsCreate {
    fn name(&self) -> &'static str {
        "findings.create"
    }
    fn description(&self) -> &'static str {
        "Record a security finding. Consolidates onto an existing finding with the same fingerprint (rule + location) instead of duplicating."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = FindingsCreateArgs;
    type Output = FindingsCreateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let new = NewFinding {
            rule_id: args.rule_id,
            name: args.name,
            severity: parse_severity(&args.severity)?,
            confidence: parse_confidence(&args.confidence)?,
            scheme: args.scheme,
            host: args.host,
            port: args.port,
            path: args.path,
            insertion_point: args.insertion_point,
            detail: args.detail,
            evidence: args.evidence.into_iter().map(Evidence::from).collect(),
            source: args.source.unwrap_or_else(|| "manual".to_string()),
        };
        let finding = Finding::new(new, now());
        let id = ctx
            .state
            .findings
            .upsert(&finding)
            .map_err(|e| ToolError::internal(format!("findings.create: {e}")))?;
        Ok(FindingsCreateOut { id })
    }
}

// ---------------------------------------------------------------------------
// findings.update — triage status
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindingsUpdateArgs {
    pub id: String,
    /// New triage status: open|confirmed|false_positive|fixed.
    pub status: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FindingsUpdateOut {
    /// `false` when no finding has that id.
    pub updated: bool,
}

pub struct FindingsUpdate;

#[async_trait]
impl ToolHandler<AppDeps> for FindingsUpdate {
    fn name(&self) -> &'static str {
        "findings.update"
    }
    fn description(&self) -> &'static str {
        "Update a finding's triage status (open / confirmed / false_positive / fixed)."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = FindingsUpdateArgs;
    type Output = FindingsUpdateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let status = parse_status(&args.status)?;
        let updated = ctx
            .state
            .findings
            .set_status(&args.id, status)
            .map_err(|e| ToolError::internal(format!("findings.update: {e}")))?;
        Ok(FindingsUpdateOut { updated })
    }
}

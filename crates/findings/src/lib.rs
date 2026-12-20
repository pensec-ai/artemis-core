pub mod dedup;

use serde::{Deserialize, Serialize};

/// Risk severity. Ordered Info < Low < Medium < High < Critical.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
}

/// How sure the check is that this is a real issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Tentative,
    Firm,
    Certain,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::Tentative => "tentative",
            Confidence::Firm => "firm",
            Confidence::Certain => "certain",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "tentative" => Confidence::Tentative,
            "firm" => Confidence::Firm,
            "certain" => Confidence::Certain,
            _ => return None,
        })
    }
}

/// Triage state of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Confirmed,
    FalsePositive,
    Fixed,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingStatus::Open => "open",
            FindingStatus::Confirmed => "confirmed",
            FindingStatus::FalsePositive => "false_positive",
            FindingStatus::Fixed => "fixed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "open" => FindingStatus::Open,
            "confirmed" => FindingStatus::Confirmed,
            "false_positive" => FindingStatus::FalsePositive,
            "fixed" => FindingStatus::Fixed,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Evidence {
    /// Link back to a history exchange, when the evidence came from one.
    pub exchange_id: Option<String>,
    pub request_b64: Option<String>,
    pub response_b64: Option<String>,
    /// Byte ranges `[start, end)` into the request/response to render as
    /// overlays (the UI decides which buffer by context).
    #[serde(default)]
    pub highlights: Vec<[u64; 2]>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Finding {
    pub id: String, // UUIDv7
    /// Stable rule id, e.g. `"xss.reflected"`, `"header.missing_hsts"`.
    pub rule_id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Where the issue was found, e.g. `"param:q"`, `"header:X-Foo"`,
    /// `"body:json:/a/b"`. `None` for non-located findings.
    pub insertion_point: Option<String>,
    /// Markdown: what it is, why it matters, how to remediate.
    pub detail: String,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    /// Dedup key — see [`dedup::fingerprint`].
    pub fingerprint: String,
    pub status: FindingStatus,
    pub first_seen: String,
    pub last_seen: String,
    /// Producer: `"scanner"`, `"agent"`, `"plugin:<id>"`, `"manual"`.
    pub source: String,
}

/// Fields a producer supplies; the id/fingerprint/timestamps/status are
/// derived by [`Finding::new`].
#[derive(Debug, Clone)]
pub struct NewFinding {
    pub rule_id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub insertion_point: Option<String>,
    pub detail: String,
    pub evidence: Vec<Evidence>,
    pub source: String,
}

impl Finding {
    /// Build a finding, deriving id (UUIDv7), fingerprint, timestamps, and
    /// an `Open` status. `now` is an RFC3339-ish timestamp string (the
    /// caller supplies it so this stays free of a clock dependency).
    pub fn new(n: NewFinding, now: String) -> Self {
        let fingerprint = dedup::fingerprint(
            &n.rule_id,
            &n.host,
            n.port,
            &n.path,
            n.insertion_point.as_deref(),
        );
        Finding {
            id: uuid::Uuid::now_v7().to_string(),
            rule_id: n.rule_id,
            name: n.name,
            severity: n.severity,
            confidence: n.confidence,
            scheme: n.scheme,
            host: n.host,
            port: n.port,
            path: n.path,
            insertion_point: n.insertion_point,
            detail: n.detail,
            evidence: n.evidence,
            fingerprint,
            status: FindingStatus::Open,
            first_seen: now.clone(),
            last_seen: now,
            source: n.source,
        }
    }
}

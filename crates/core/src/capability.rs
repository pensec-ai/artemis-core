use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimit {
    pub requests_per_second: u32,
    pub burst: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeMatcher {
    pub host_suffixes: Vec<String>,
    pub host_regexes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub tools_allow: Vec<String>,
    pub tools_deny: Vec<String>,
    pub scope_targets: ScopeMatcher,
    pub rate_limit: Option<RateLimit>,
    pub max_tokens_per_session: Option<u64>,
    pub max_tool_calls_per_turn: Option<u32>,
    pub max_concurrent_jobs: Option<u32>,
}

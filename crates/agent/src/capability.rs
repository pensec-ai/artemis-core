use std::collections::HashMap;

use artemis_capability_bus::Tier;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTier {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Auto,
    AskEach,
    Deny,
}

#[derive(Debug, Clone, Copy)]
pub struct ApprovalPolicy {
    pub low: Mode,
    pub medium: Mode,
    pub high: Mode,
    pub critical: Mode,
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        ApprovalPolicy {
            low: Mode::Auto,
            medium: Mode::Auto,
            high: Mode::AskEach,
            critical: Mode::AskEach,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    RequiresApproval,
    Deny(String),
}

pub struct CapabilitySet {
    pub policy: ApprovalPolicy,
    pub tier_overrides: HashMap<String, AgentTier>,
}

impl Default for CapabilitySet {
    fn default() -> Self {
        CapabilitySet {
            policy: ApprovalPolicy::default(),
            tier_overrides: default_tier_table(),
        }
    }
}

impl CapabilitySet {
    /// The tier an agent call to `tool` runs at. `declared` is the tool's own
    /// tier on the bus. A listed tool uses the table; an unlisted one is Low if
    /// it declares so, and High otherwise.
    pub fn tier_of(&self, tool: &str, declared: Option<Tier>) -> AgentTier {
        match (self.tier_overrides.get(tool), declared) {
            (Some(tier), _) => *tier,
            (None, Some(Tier::Low)) => AgentTier::Low,
            (None, _) => default_tier(tool),
        }
    }

    pub fn evaluate(&self, tier: AgentTier) -> Decision {
        let mode = match tier {
            AgentTier::Low => self.policy.low,
            AgentTier::Medium => self.policy.medium,
            AgentTier::High => self.policy.high,
            AgentTier::Critical => self.policy.critical,
        };
        match mode {
            Mode::Auto => Decision::Allow,
            Mode::AskEach => Decision::RequiresApproval,
            Mode::Deny => Decision::Deny(format!("{tier:?} tools are disabled this session")),
        }
    }
}

/// Unknown tools default to High (fail safe).
pub fn default_tier(tool: &str) -> AgentTier {
    default_tier_table()
        .get(tool)
        .copied()
        .unwrap_or(AgentTier::High)
}

pub fn default_tier_table() -> HashMap<String, AgentTier> {
    use AgentTier::*;
    [
        ("proxy.status", Low),
        ("proxy.list_requests", Low),
        ("proxy.get_exchange", Low),
        ("scope.get", Low),
        ("decoder.transform", Low),
        ("comparer.diff", Low),
        ("intruder.get_results", Low),
        ("proxy.start", Medium),
        ("proxy.stop", Medium),
        // scope.set widens egress — gate against prompt injection
        ("scope.set", High),
        ("repeater.send", High),
        ("intruder.launch", Critical),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_or_low_tools_skip_approval() {
        let caps = CapabilitySet::default();
        let decide = |tool, declared| caps.evaluate(caps.tier_of(tool, declared));
        assert_eq!(decide("decoder.smart", Some(Tier::Low)), Decision::Allow);
        for (tool, declared) in [
            ("findings.update", Some(Tier::Medium)),
            ("crawler.start", Some(Tier::High)),
            ("no.such_tool", None),
            // Listed tools keep the table's tier whatever they declare.
            ("scope.set", Some(Tier::Medium)),
            ("repeater.send", Some(Tier::Low)),
        ] {
            assert_eq!(decide(tool, declared), Decision::RequiresApproval, "{tool}");
        }
    }
}

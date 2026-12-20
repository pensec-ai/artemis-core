//! Rate-limit policies that outlive the process: every change is stored in the
//! project database before it reaches the live governor.

use artemis_history::{HistoryStore, RatelimitRow};
use artemis_sendengine::{HostGovernor, Policy};

const MAX_CONCURRENCY: usize = 1024;

/// Apply the stored policies to a fresh governor.
pub fn restore(history: &HistoryStore, gov: &HostGovernor) -> anyhow::Result<()> {
    for row in history.load_ratelimits()? {
        let base = Policy::default();
        let policy = Policy {
            rate_per_sec: row.rate_per_sec,
            concurrency: row
                .concurrency
                .map_or(base.concurrency, |c| c as usize)
                .clamp(1, MAX_CONCURRENCY),
            breaker_threshold: row.breaker_threshold.unwrap_or(base.breaker_threshold),
            ..base
        };
        if row.host.is_empty() {
            gov.set_default(policy);
        } else {
            gov.set_host(&row.host, policy);
        }
    }
    Ok(())
}

/// Store and apply a policy. No host, or an empty one, sets the global default.
pub fn set(
    history: &HistoryStore,
    gov: &HostGovernor,
    host: Option<&str>,
    policy: Policy,
) -> anyhow::Result<()> {
    let host = normalise(host)?;
    if let Some(rate) = policy.rate_per_sec {
        anyhow::ensure!(
            rate.is_finite() && rate > 0.0,
            "rate must be greater than 0"
        );
    }
    anyhow::ensure!(
        (1..=MAX_CONCURRENCY).contains(&policy.concurrency),
        "concurrency must be between 1 and {MAX_CONCURRENCY}"
    );
    anyhow::ensure!(
        policy.breaker_threshold > 0,
        "breaker threshold must be at least 1"
    );
    history.save_ratelimit(&RatelimitRow {
        host: host.clone().unwrap_or_default(),
        rate_per_sec: policy.rate_per_sec,
        concurrency: Some(policy.concurrency as u32),
        breaker_threshold: Some(policy.breaker_threshold),
    })?;
    match host {
        Some(h) => gov.set_host(&h, policy),
        None => gov.set_default(policy),
    }
    Ok(())
}

/// Remove a host's override, so the global default applies again.
pub fn clear(history: &HistoryStore, gov: &HostGovernor, host: &str) -> anyhow::Result<()> {
    let host = normalise(Some(host))?.ok_or_else(|| anyhow::anyhow!("host is required"))?;
    history.delete_ratelimit(&host)?;
    gov.clear_host(&host);
    Ok(())
}

fn normalise(host: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(host) = host else { return Ok(None) };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return Ok(None);
    }
    anyhow::ensure!(
        !host.contains('/') && !host.contains(char::is_whitespace),
        "enter a host name without a scheme or path"
    );
    Ok(Some(host))
}

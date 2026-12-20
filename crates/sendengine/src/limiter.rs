//! Per-host rate limiting, concurrency caps, and circuit breaking for the
//! single egress chokepoint (`SendEngine::send`). Keyed by host, so it covers
//! every traffic source uniformly (scanner, intruder, repeater, crawler,
//! agent, plugin) with no per-tool code.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Per-host limiter policy.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// Sustained request rate per second (token-bucket refill). `None` = no
    /// rate limit.
    pub rate_per_sec: Option<f64>,
    /// Max concurrent in-flight requests to this host.
    pub concurrency: usize,
    /// Consecutive requests without a response (connect error, timeout,
    /// dropped connection) that trip the breaker open. Any HTTP status counts
    /// as a response.
    pub breaker_threshold: u32,
    /// How long the breaker stays open before admitting a probe.
    pub breaker_cooldown: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            rate_per_sec: None, // unthrottled by default; opt in per host / globally
            concurrency: 16,
            breaker_threshold: 5,
            breaker_cooldown: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

struct Breaker {
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    half_open_in_flight: bool,
    /// A probe has failed since the breaker opened, so the host is down rather
    /// than briefly unreachable.
    probe_failed: bool,
}

struct HostEntry {
    policy: Policy,
    sem: Arc<Semaphore>,
    bucket: Mutex<Bucket>,
    breaker: Mutex<Breaker>,
}

impl HostEntry {
    fn new(policy: Policy) -> Self {
        HostEntry {
            sem: Arc::new(Semaphore::new(policy.concurrency.max(1))),
            bucket: Mutex::new(Bucket {
                tokens: policy.rate_per_sec.unwrap_or(0.0),
                last_refill: Instant::now(),
            }),
            breaker: Mutex::new(Breaker {
                consecutive_failures: 0,
                opened_at: None,
                half_open_in_flight: false,
                probe_failed: false,
            }),
            policy,
        }
    }

    fn breaker_state(&self) -> BreakerState {
        let b = self.breaker.lock();
        match b.opened_at {
            None => BreakerState::Closed,
            Some(at) => {
                if at.elapsed() >= self.policy.breaker_cooldown {
                    BreakerState::HalfOpen
                } else {
                    BreakerState::Open
                }
            }
        }
    }

    /// Reserve one rate token and return how long to sleep before using it.
    /// The balance goes negative while requests queue, so each waiter gets its
    /// own slot and the host sustains exactly the configured rate.
    fn reserve(&self) -> Duration {
        let Some(rate) = self.policy.rate_per_sec else {
            return Duration::ZERO;
        };
        if rate <= 0.0 {
            return Duration::ZERO;
        }
        let mut b = self.bucket.lock();
        let now = Instant::now();
        let elapsed = now.duration_since(b.last_refill).as_secs_f64();
        // Refill, capped at a 1-second burst.
        b.tokens = (b.tokens + elapsed * rate).min(rate.max(1.0));
        b.last_refill = now;
        b.tokens -= 1.0;
        if b.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::try_from_secs_f64(-b.tokens / rate).unwrap_or(Duration::MAX)
        }
    }
}

/// Releases the half-open probe slot on drop, so a cancelled probe doesn't
/// leave the host blocked.
struct ProbeGuard(Arc<HostEntry>);

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        self.0.breaker.lock().half_open_in_flight = false;
    }
}

/// A held permit: keeps the per-host concurrency slot occupied until dropped.
pub struct Permit {
    _permit: OwnedSemaphorePermit,
    _probe: Option<ProbeGuard>,
}

/// One host's limiter state, for the rate-limits UI.
#[derive(Debug, Clone)]
pub struct HostSnapshot {
    pub host: String,
    pub policy: Policy,
    pub breaker: BreakerState,
    /// True when the host has its own policy rather than the global default.
    pub overridden: bool,
}

/// Host names are case-insensitive.
fn host_key(host: &str) -> String {
    host.trim().to_ascii_lowercase()
}

/// Per-host governor.
pub struct HostGovernor {
    hosts: DashMap<String, Arc<HostEntry>>,
    default_policy: Mutex<Policy>,
    overrides: DashMap<String, Policy>,
}

impl Default for HostGovernor {
    fn default() -> Self {
        Self::new(Policy::default())
    }
}

impl HostGovernor {
    pub fn new(default_policy: Policy) -> Self {
        HostGovernor {
            hosts: DashMap::new(),
            default_policy: Mutex::new(default_policy),
            overrides: DashMap::new(),
        }
    }

    /// Set the global default policy (applies to hosts without an override).
    /// Existing per-host entries are reset so the new policy takes effect.
    pub fn set_default(&self, policy: Policy) {
        *self.default_policy.lock() = policy;
        self.hosts.clear();
    }

    /// Set a per-host override.
    pub fn set_host(&self, host: &str, policy: Policy) {
        let host = host_key(host);
        self.overrides.insert(host.clone(), policy);
        self.hosts.remove(&host);
    }

    /// Drop a per-host override, so the global default applies again.
    pub fn clear_host(&self, host: &str) {
        let host = host_key(host);
        self.overrides.remove(&host);
        self.hosts.remove(&host);
    }

    /// The policy in force for a host.
    pub fn policy_for(&self, host: &str) -> Policy {
        self.overrides
            .get(&host_key(host))
            .map(|p| *p)
            .unwrap_or_else(|| self.default_policy())
    }

    fn entry(&self, host: &str) -> Arc<HostEntry> {
        let host = host_key(host);
        if let Some(e) = self.hosts.get(&host) {
            return e.clone();
        }
        let policy = self.policy_for(&host);
        self.hosts
            .entry(host)
            .or_insert_with(|| Arc::new(HostEntry::new(policy)))
            .clone()
    }

    /// The current global default policy.
    pub fn default_policy(&self) -> Policy {
        *self.default_policy.lock()
    }

    /// Every host with an override or an active entry: overrides first, then
    /// by name.
    pub fn snapshot_hosts(&self) -> Vec<HostSnapshot> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for e in self.overrides.iter() {
            let host = e.key().clone();
            out.push(HostSnapshot {
                breaker: self.breaker_state(&host),
                policy: *e.value(),
                overridden: true,
                host: host.clone(),
            });
            seen.insert(host);
        }
        for e in self.hosts.iter() {
            if seen.contains(e.key()) {
                continue;
            }
            out.push(HostSnapshot {
                host: e.key().clone(),
                policy: e.value().policy,
                breaker: e.value().breaker_state(),
                overridden: false,
            });
        }
        out.sort_by(|a, b| {
            b.overridden
                .cmp(&a.overridden)
                .then_with(|| a.host.cmp(&b.host))
        });
        out
    }

    /// Current breaker state for a host (Closed if never seen).
    pub fn breaker_state(&self, host: &str) -> BreakerState {
        self.hosts
            .get(&host_key(host))
            .map(|e| e.breaker_state())
            .unwrap_or(BreakerState::Closed)
    }

    /// Acquire the right to send one request to `host`: fail fast if the
    /// breaker is open, otherwise take a concurrency permit and wait for a
    /// rate token. The returned [`Permit`] must be held for the duration of
    /// the request.
    pub async fn acquire(&self, host: &str) -> anyhow::Result<Permit> {
        let entry = self.entry(host);

        // Breaker gate.
        let mut probe = None;
        match entry.breaker_state() {
            BreakerState::Open => {
                anyhow::bail!("circuit breaker open for host {host}")
            }
            BreakerState::HalfOpen => {
                // Admit exactly one probe.
                let mut b = entry.breaker.lock();
                if b.half_open_in_flight {
                    anyhow::bail!("circuit breaker half-open (probe in flight) for host {host}");
                }
                b.half_open_in_flight = true;
                probe = Some(ProbeGuard(entry.clone()));
            }
            BreakerState::Closed => {}
        }

        // Concurrency permit.
        let permit = entry
            .sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("limiter semaphore closed"))?;

        // Rate token (may sleep).
        let delay = entry.reserve();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }

        Ok(Permit {
            _permit: permit,
            _probe: probe,
        })
    }

    /// Like [`acquire`](Self::acquire), but wait while the breaker is open,
    /// until a probe settles whether the host is back. Once one has failed,
    /// calls fail fast again, so an outage stalls bulk work only once.
    pub async fn acquire_patiently(&self, host: &str) -> anyhow::Result<Permit> {
        const POLL: Duration = Duration::from_millis(100);
        loop {
            match self.acquire(host).await {
                Ok(permit) => return Ok(permit),
                Err(e) if self.entry(host).breaker.lock().probe_failed => return Err(e),
                Err(_) => tokio::time::sleep(POLL).await,
            }
        }
    }

    /// Record the outcome of a request to feed the breaker. `success` is true
    /// when the host sent any response.
    pub fn record(&self, host: &str, success: bool) {
        let Some(entry) = self.hosts.get(&host_key(host)) else {
            return;
        };
        let mut b = entry.breaker.lock();
        let probing = std::mem::take(&mut b.half_open_in_flight);
        if success {
            b.probe_failed = false;
            b.consecutive_failures = 0;
            b.opened_at = None;
        } else {
            b.consecutive_failures += 1;
            b.probe_failed |= probing;
            if b.consecutive_failures >= entry.policy.breaker_threshold {
                b.opened_at = Some(Instant::now());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn rate_limit_spaces_requests() {
        let gov = HostGovernor::new(Policy {
            rate_per_sec: Some(5.0),
            concurrency: 16,
            breaker_threshold: 100,
            breaker_cooldown: Duration::from_secs(10),
        });
        // First token is available immediately (bucket seeded with rate).
        let start = Instant::now();
        for _ in 0..6 {
            let _p = gov.acquire("h").await.unwrap();
        }
        // 6 requests at 5/s with a 5-token burst: the 6th waits ~200ms.
        assert!(start.elapsed() >= Duration::from_millis(150));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn breaker_opens_after_threshold_and_fails_fast() {
        let gov = HostGovernor::new(Policy {
            rate_per_sec: None,
            concurrency: 4,
            breaker_threshold: 3,
            breaker_cooldown: Duration::from_secs(60),
        });
        gov.acquire("h").await.unwrap();
        for _ in 0..3 {
            gov.record("h", false);
        }
        assert_eq!(gov.breaker_state("h"), BreakerState::Open);
        assert!(gov.acquire("h").await.is_err(), "open breaker fails fast");
        // A different host is unaffected.
        assert!(gov.acquire("other").await.is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_waiters_sustain_the_configured_rate() {
        let gov = Arc::new(HostGovernor::new(Policy {
            rate_per_sec: Some(50.0),
            ..Policy::default()
        }));
        let start = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..100 {
            let gov = gov.clone();
            tasks.push(tokio::spawn(async move {
                gov.acquire("h").await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        // A 50-token burst, then 50 more at 50/s: about one second.
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(900), "too fast: {took:?}");
        assert!(took < Duration::from_millis(2500), "too slow: {took:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_probe_frees_the_breaker() {
        let gov = HostGovernor::new(Policy {
            breaker_threshold: 1,
            breaker_cooldown: Duration::ZERO,
            ..Policy::default()
        });
        drop(gov.acquire("h").await.unwrap());
        gov.record("h", false);
        let probe = gov.acquire("h").await.unwrap();
        assert!(gov.acquire("h").await.is_err(), "one probe at a time");
        drop(probe); // cancelled: no outcome recorded
        assert!(gov.acquire("h").await.is_ok());
    }

    #[test]
    fn overrides_ignore_case_and_can_be_cleared() {
        let gov = HostGovernor::default();
        gov.set_host(
            "API.Example.com",
            Policy {
                rate_per_sec: Some(5.0),
                ..Policy::default()
            },
        );
        assert_eq!(gov.policy_for("api.example.com").rate_per_sec, Some(5.0));
        assert!(gov.snapshot_hosts()[0].overridden);
        gov.clear_host("api.EXAMPLE.com");
        assert_eq!(gov.policy_for("api.example.com").rate_per_sec, None);
        assert!(gov.snapshot_hosts().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn success_resets_breaker() {
        let gov = HostGovernor::new(Policy {
            breaker_threshold: 3,
            ..Policy::default()
        });
        gov.acquire("h").await.unwrap();
        gov.record("h", false);
        gov.record("h", false);
        gov.record("h", true); // reset
        gov.record("h", false);
        assert_eq!(gov.breaker_state("h"), BreakerState::Closed);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn patient_callers_wait_for_one_probe_then_fail_fast() {
        let cooldown = Duration::from_millis(300);
        let gov = HostGovernor::new(Policy {
            breaker_threshold: 1,
            breaker_cooldown: cooldown,
            ..Policy::default()
        });
        drop(gov.acquire("h").await.unwrap());
        gov.record("h", false);

        // Open: wait for the cooldown, then get the probe slot.
        let start = Instant::now();
        let probe = gov.acquire_patiently("h").await.unwrap();
        assert!(start.elapsed() >= cooldown);
        gov.record("h", false);
        drop(probe);

        // The probe failed: no more waiting.
        let start = Instant::now();
        assert!(gov.acquire_patiently("h").await.is_err());
        assert!(start.elapsed() < cooldown);

        // The host comes back.
        tokio::time::sleep(cooldown).await;
        let probe = gov.acquire_patiently("h").await.unwrap();
        gov.record("h", true);
        drop(probe);
        assert_eq!(gov.breaker_state("h"), BreakerState::Closed);
        assert!(gov.acquire("h").await.is_ok());
    }
}

use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::FindingHint;

/// A pending correlation: the hint to apply on a callback, and when this
/// registration expires.
#[derive(Debug, Clone)]
pub struct Pending {
    /// What the `cid` is bound to.
    pub hint: FindingHint,
    /// Absolute expiry instant.
    pub expiry: Instant,
}

/// Maps minted `cid`s to the check that minted them. Cheap to clone-share
/// via [`Arc`](std::sync::Arc); internally a [`DashMap`] so the scan driver
/// can register and poll concurrently.
#[derive(Debug, Default)]
pub struct Correlator {
    pending: DashMap<String, Pending>,
}

impl Correlator {
    /// A fresh, empty correlator.
    pub fn new() -> Self {
        Correlator {
            pending: DashMap::new(),
        }
    }

    /// Bind `cid` to `hint` for `ttl`. Overwrites any existing binding.
    pub fn register(&self, cid: impl Into<String>, hint: FindingHint, ttl: Duration) {
        let expiry = Instant::now() + ttl;
        self.pending.insert(cid.into(), Pending { hint, expiry });
    }

    /// Take the hint bound to `cid`, if one is registered and not expired.
    ///
    /// Removes the entry either way — a `cid` correlates at most once, and
    /// an expired entry is garbage regardless.
    pub fn take(&self, cid: &str) -> Option<FindingHint> {
        let (_, pending) = self.pending.remove(cid)?;
        if pending.expiry > Instant::now() {
            Some(pending.hint)
        } else {
            None
        }
    }

    /// Whether `cid` currently has a live (unexpired) binding, without
    /// consuming it.
    pub fn contains(&self, cid: &str) -> bool {
        self.pending
            .get(cid)
            .map(|p| p.expiry > Instant::now())
            .unwrap_or(false)
    }

    /// Drop all expired entries. Call periodically from the scan driver.
    pub fn evict_expired(&self) {
        let now = Instant::now();
        self.pending.retain(|_, p| p.expiry > now);
    }

    /// Number of entries currently held (including any not yet evicted).
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether the correlator holds no entries.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hint(rule: &str) -> FindingHint {
        FindingHint {
            rule_id: rule.into(),
            host_target: "target.test".into(),
            port: 443,
            path: "/".into(),
            insertion_point: Some("url".into()),
        }
    }

    #[test]
    fn match_returns_hint_once() {
        let c = Correlator::new();
        c.register("abc", hint("ssrf-oob"), Duration::from_secs(60));
        assert!(c.contains("abc"));
        let got = c.take("abc").expect("hit");
        assert_eq!(got.rule_id, "ssrf-oob");
        // Consumed: a second take misses.
        assert!(c.take("abc").is_none());
        assert!(!c.contains("abc"));
    }

    #[test]
    fn miss_on_unknown_cid() {
        let c = Correlator::new();
        assert!(c.take("nope").is_none());
    }

    #[test]
    fn ttl_eviction() {
        let c = Correlator::new();
        c.register("live", hint("a"), Duration::from_secs(60));
        c.register("dead", hint("b"), Duration::from_millis(0));
        // The zero-TTL entry is already expired.
        assert_eq!(c.len(), 2);
        c.evict_expired();
        assert_eq!(c.len(), 1);
        assert!(c.contains("live"));
        assert!(!c.contains("dead"));
    }

    #[test]
    fn take_on_expired_returns_none_but_removes() {
        let c = Correlator::new();
        c.register("x", hint("a"), Duration::from_millis(0));
        assert!(c.take("x").is_none(), "expired take yields nothing");
        assert_eq!(c.len(), 0, "expired entry is still removed");
    }
}

//! Passive scanning: non-invasive checks that observe captured traffic and
//! file findings without sending a single extra request.
//!
//! Checks return [`NewFinding`] rather than a finished [`Finding`] so they stay
//! free of a clock and of fingerprinting concerns — the driver stamps `now` and
//! derives the id/fingerprint through [`Finding::new`].

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use artemis_core::event::ProxyEvent;
use artemis_core::id::ExchangeId;
use artemis_findings::{Finding, NewFinding, Severity};
use artemis_history::{FindingStore, HistoryStore};
use tokio::sync::broadcast;

use crate::exchange::{ExchangeMeta, ExchangeView};

/// A non-invasive check over a single exchange.
pub trait PassiveCheck: Send + Sync {
    /// Stable rule id, e.g. `"header.missing_hsts"`.
    fn id(&self) -> &'static str;
    /// Default severity this check files at.
    fn severity(&self) -> Severity;
    /// One-line human description (shown in `scanner.list_checks`).
    fn description(&self) -> &'static str {
        ""
    }
    /// Inspect one exchange; return 0+ findings.
    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding>;
}

/// Immutable set of registered passive checks.
#[derive(Default)]
pub struct PassiveRegistry {
    checks: Vec<Box<dyn PassiveCheck>>,
}

impl PassiveRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<C: PassiveCheck + 'static>(&mut self, check: C) {
        self.checks.push(Box::new(check));
    }

    pub fn len(&self) -> usize {
        self.checks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }

    /// `(id, severity, description)` for each registered check.
    pub fn describe(&self) -> Vec<(&'static str, Severity, &'static str)> {
        self.checks
            .iter()
            .map(|c| (c.id(), c.severity(), c.description()))
            .collect()
    }

    /// Run every check over one view, collecting all findings.
    pub fn inspect_all(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        let mut out = Vec::new();
        for c in &self.checks {
            // A panicking check must not take down the driver; isolate it.
            let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.inspect(ex)));
            match found {
                Ok(mut v) => out.append(&mut v),
                Err(_) => tracing::error!(check = c.id(), "passive check panicked; skipping"),
            }
        }
        out
    }
}

/// Correlates `ExchangeStart` metadata (which carries host/port/scheme) with
/// the later `ExchangeComplete` (which carries only the id), capped so a
/// long-running session can't grow it without bound.
struct MetaCache {
    map: HashMap<ExchangeId, ExchangeMeta>,
    order: VecDeque<ExchangeId>,
    cap: usize,
}

impl MetaCache {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn insert(&mut self, id: ExchangeId, meta: ExchangeMeta) {
        if self.map.insert(id, meta).is_none() {
            self.order.push_back(id);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }

    fn take(&mut self, id: &ExchangeId) -> Option<ExchangeMeta> {
        self.map.remove(id)
    }
}

/// Wait (briefly) until a completed exchange's request bytes are in history.
///
/// The proxy announces `ExchangeComplete` before the batching ingest writer
/// has flushed the row (it batches for up to ~50 ms), so a consumer that reads
/// history straight away usually finds nothing. Polls for up to ~2 s; returns
/// whether the row appeared.
pub async fn await_persisted(history: &HistoryStore, exchange_id: &str) -> bool {
    for _ in 0..40 {
        if matches!(history.get_request(exchange_id), Ok(Some(_))) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// Drives passive checks off the proxy event stream.
#[derive(Clone)]
pub struct PassiveDriver {
    history: HistoryStore,
    findings: FindingStore,
    registry: Arc<PassiveRegistry>,
    enabled: Arc<AtomicBool>,
}

impl PassiveDriver {
    pub fn new(
        history: HistoryStore,
        findings: FindingStore,
        registry: Arc<PassiveRegistry>,
        enabled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            history,
            findings,
            registry,
            enabled,
        }
    }

    /// Shared on/off switch. `scanner.passive_enable` flips this; the driver
    /// keeps consuming events while disabled (so the cache stays warm) but
    /// files no findings.
    pub fn enabled_flag(&self) -> Arc<AtomicBool> {
        self.enabled.clone()
    }

    /// Consume proxy events until the sender is dropped. Intended to be
    /// `tokio::spawn`ed at startup.
    pub async fn run(self, mut rx: broadcast::Receiver<ProxyEvent>) {
        let mut cache = MetaCache::new(4096);
        loop {
            match rx.recv().await {
                Ok(ev) => self.on_event(ev, &mut cache),
                // Lagged: we dropped some events. Nothing to recover; keep going.
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(dropped = n, "passive driver lagged behind proxy events");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    fn on_event(&self, ev: ProxyEvent, cache: &mut MetaCache) {
        match ev {
            ProxyEvent::ExchangeStart {
                id,
                host,
                port,
                path: _,
                tls,
                ..
            } => {
                cache.insert(
                    id,
                    ExchangeMeta {
                        exchange_id: id.to_string(),
                        scheme: if tls { "https".into() } else { "http".into() },
                        host,
                        port,
                    },
                );
            }
            ProxyEvent::ExchangeComplete { id, .. } => {
                let meta = cache.take(&id);
                if self.enabled.load(Ordering::Relaxed) && !self.registry.is_empty() {
                    // The row may not be flushed yet; wait for it off the
                    // event loop so the driver keeps up with the stream.
                    let driver = self.clone();
                    tokio::spawn(async move {
                        if await_persisted(&driver.history, &id.to_string()).await {
                            driver.scan_exchange(id, meta);
                        } else {
                            tracing::warn!(exchange = %id, "passive: exchange never reached history");
                        }
                    });
                }
            }
            _ => {}
        }
    }

    /// Load the raw bytes for a completed exchange, build the view, run
    /// checks, and upsert findings. Errors are logged, never propagated —
    /// the driver must survive a single bad exchange.
    fn scan_exchange(&self, id: ExchangeId, meta: Option<ExchangeMeta>) {
        if self.registry.is_empty() {
            return;
        }
        let key = id.to_string();
        let meta = meta.unwrap_or_else(|| ExchangeMeta {
            exchange_id: key.clone(),
            scheme: "http".into(),
            host: String::new(),
            port: 0,
        });

        let req = match self.history.get_request(&key) {
            Ok(Some(b)) => b,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, id = %key, "passive: get_request failed");
                return;
            }
        };
        let resp = self
            .history
            .get_response(&key)
            .ok()
            .flatten()
            .unwrap_or_default();

        let Some(view) = ExchangeView::parse(meta, &req, &resp) else {
            return;
        };
        let now = now();
        for nf in self.registry.inspect_all(&view) {
            let finding = Finding::new(nf, now.clone());
            if let Err(e) = self.findings.upsert(&finding) {
                tracing::warn!(error = %e, rule = %finding.rule_id, "passive: upsert failed");
            }
        }
    }
}

fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use artemis_findings::Confidence;

    struct AlwaysFires;
    impl PassiveCheck for AlwaysFires {
        fn id(&self) -> &'static str {
            "test.always"
        }
        fn severity(&self) -> Severity {
            Severity::Info
        }
        fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
            vec![NewFinding {
                rule_id: self.id().to_string(),
                name: "Always fires".into(),
                severity: Severity::Info,
                confidence: Confidence::Certain,
                scheme: ex.scheme.clone(),
                host: ex.host.clone(),
                port: ex.port,
                path: ex.path().to_string(),
                insertion_point: None,
                detail: String::new(),
                evidence: Vec::new(),
                source: "scanner".into(),
            }]
        }
    }

    #[test]
    fn registry_runs_checks_and_describes() {
        let mut reg = PassiveRegistry::new();
        assert!(reg.is_empty());
        reg.register(AlwaysFires);
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.describe()[0].0, "test.always");

        let req = b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n";
        let view = ExchangeView::parse(
            ExchangeMeta {
                exchange_id: "e".into(),
                scheme: "https".into(),
                host: "h".into(),
                port: 443,
            },
            req,
            b"HTTP/1.1 200 OK\r\n\r\n",
        )
        .unwrap();
        let found = reg.inspect_all(&view);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "test.always");
    }

    #[test]
    fn meta_cache_evicts_oldest() {
        let mut c = MetaCache::new(2);
        let ids: Vec<ExchangeId> = (0..3).map(|_| ExchangeId::new()).collect();
        for id in &ids {
            c.insert(
                *id,
                ExchangeMeta {
                    exchange_id: id.to_string(),
                    scheme: "http".into(),
                    host: "h".into(),
                    port: 80,
                },
            );
        }
        // First inserted should have been evicted.
        assert!(c.take(&ids[0]).is_none());
        assert!(c.take(&ids[2]).is_some());
    }
}

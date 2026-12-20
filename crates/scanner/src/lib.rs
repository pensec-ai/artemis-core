//! Passive + active web-vulnerability scanning on a shared check framework.
//! This crate is the engine (traits, insertion-point enumeration, exchange
//! parsing, the two drivers); the checks live in `artemis-scanner-checks`.

pub mod active;
pub mod exchange;
pub mod insertion;
pub mod passive;
pub mod request;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use artemis_core::event::ProxyEvent;
use artemis_history::{FindingStore, HistoryStore};
use artemis_sendengine::SendEngine;
use tokio::sync::{broadcast, mpsc};

// Re-export the findings vocabulary so check crates depend on the scanner
// alone for the whole surface they need.
pub use artemis_findings::{Confidence, Evidence, Finding, FindingStatus, NewFinding, Severity};

pub use active::{
    attach_exchange, ActiveCheck, ActiveCtx, ActiveDriver, ActiveRegistry, OastConfig, ScanConfig,
    ScanEvent, ScanReport, ScanTarget,
};
pub use exchange::{ExchangeMeta, ExchangeView};
pub use insertion::{enumerate, InsertionPoint, PointKind, SeedRequest};
pub use passive::{PassiveCheck, PassiveDriver, PassiveRegistry};
pub use request::RequestTemplate;

/// Top-level scanner handle: owns the check registries and engine handles, and
/// hands out the two drivers.
pub struct Scanner {
    history: HistoryStore,
    findings: FindingStore,
    send: SendEngine,
    passive: Arc<PassiveRegistry>,
    active: Arc<ActiveRegistry>,
    /// Shared passive on/off switch. Owned here so `scanner.passive_enable`
    /// can toggle it and the spawned [`PassiveDriver`] reads the same flag.
    passive_enabled: Arc<AtomicBool>,
}

impl Scanner {
    pub fn new(
        history: HistoryStore,
        findings: FindingStore,
        send: SendEngine,
        passive: PassiveRegistry,
        active: ActiveRegistry,
    ) -> Self {
        Self {
            history,
            findings,
            send,
            passive: Arc::new(passive),
            active: Arc::new(active),
            passive_enabled: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Whether passive scanning is currently filing findings.
    pub fn passive_enabled(&self) -> bool {
        self.passive_enabled.load(Ordering::Relaxed)
    }

    /// Turn passive finding-filing on or off. Returns the new state. The
    /// driver keeps consuming events either way (so its metadata cache stays
    /// warm); it just stops writing findings while disabled.
    pub fn set_passive_enabled(&self, enabled: bool) -> bool {
        self.passive_enabled.store(enabled, Ordering::Relaxed);
        enabled
    }

    /// Registered passive checks: `(id, severity, description)`.
    pub fn passive_checks(&self) -> Vec<(&'static str, Severity, &'static str)> {
        self.passive.describe()
    }

    /// Registered active checks: `(id, severity, description)`.
    pub fn active_checks(&self) -> Vec<(&'static str, Severity, &'static str)> {
        self.active.describe()
    }

    /// Spawn the passive driver on the current runtime, consuming proxy
    /// events until the sender drops. Returns the shared enable flag
    /// (`scanner.passive_enable` toggles it).
    pub fn spawn_passive(&self, events: broadcast::Receiver<ProxyEvent>) -> Arc<AtomicBool> {
        let driver = PassiveDriver::new(
            self.history.clone(),
            self.findings.clone(),
            self.passive.clone(),
            self.passive_enabled.clone(),
        );
        let flag = driver.enabled_flag();
        tokio::spawn(driver.run(events));
        flag
    }

    /// Launch an active scan against `target`. Blocks until every job
    /// finishes; findings are consolidated into the store as they are found.
    /// No OAST channel (blind checks self-skip); see [`active_scan_with_oast`].
    ///
    /// [`active_scan_with_oast`]: Self::active_scan_with_oast
    pub async fn active_scan(
        &self,
        target: ScanTarget,
        config: ScanConfig,
        events: Option<mpsc::UnboundedSender<ScanEvent>>,
    ) -> ScanReport {
        self.active_scan_with_oast(target, config, None, events)
            .await
    }

    /// As [`active_scan`](Self::active_scan), but with an optional OAST channel.
    /// When `oast` is `Some`, out-of-band checks can mint payloads and the
    /// driver runs a post-scan correlation pass; when `None`, behaviour is
    /// identical to `active_scan`.
    pub async fn active_scan_with_oast(
        &self,
        target: ScanTarget,
        config: ScanConfig,
        oast: Option<OastConfig>,
        events: Option<mpsc::UnboundedSender<ScanEvent>>,
    ) -> ScanReport {
        let driver = ActiveDriver::new(
            self.send.clone(),
            self.findings.clone(),
            self.active.clone(),
        );
        driver.scan(target, config, oast, events).await
    }

    /// Load a captured exchange by id, turn its request into a [`ScanTarget`],
    /// and run an active scan against it. The common entry point for
    /// `scanner.active_scan` (scan a request the user already captured).
    pub async fn scan_exchange(
        &self,
        exchange_id: &str,
        config: ScanConfig,
        events: Option<mpsc::UnboundedSender<ScanEvent>>,
    ) -> anyhow::Result<ScanReport> {
        self.scan_exchange_with_oast(exchange_id, config, None, events)
            .await
    }

    /// As [`scan_exchange`](Self::scan_exchange), but with an optional OAST
    /// channel threaded into the scan (the caller snapshots the collaborator
    /// client once and passes it here so minting and polling use one client).
    pub async fn scan_exchange_with_oast(
        &self,
        exchange_id: &str,
        config: ScanConfig,
        oast: Option<OastConfig>,
        events: Option<mpsc::UnboundedSender<ScanEvent>>,
    ) -> anyhow::Result<ScanReport> {
        let summary = self
            .history
            .get_summary(exchange_id)?
            .ok_or_else(|| anyhow::anyhow!("no exchange with id {exchange_id}"))?;
        let raw = self
            .history
            .get_request(exchange_id)?
            .ok_or_else(|| anyhow::anyhow!("no request bytes for exchange {exchange_id}"))?;
        let meta = ExchangeMeta {
            exchange_id: exchange_id.to_string(),
            scheme: summary.scheme.clone(),
            host: summary.host.clone(),
            port: summary.port,
        };
        let view = ExchangeView::parse(meta, &raw, &[])
            .ok_or_else(|| anyhow::anyhow!("could not parse request for exchange {exchange_id}"))?;
        let target = ScanTarget {
            scheme: summary.scheme,
            host: summary.host,
            port: summary.port,
            method: view.method,
            target: view.target,
            headers: view.req_headers,
            body: view.req_body,
        };
        Ok(self
            .active_scan_with_oast(target, config, oast, events)
            .await)
    }
}

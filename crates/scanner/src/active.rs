//! Active scanning: given a seed request, enumerate insertion points, mutate
//! each with check-specific payloads, send through the scope-gated
//! [`SendEngine`], and judge the responses.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use artemis_collaborator::{
    CollabClient, CollabHealth, CollabStore, Correlator, FindingHint, Interaction, Payload,
};
use artemis_core::body::MAX_DECODED_BODY;
use artemis_core::id::SessionId;
use artemis_core::tool::ToolSource;
use artemis_findings::{Confidence, Evidence, Finding, NewFinding, Severity};
use artemis_history::FindingStore;
use artemis_sendengine::{SendEngine, SendRequest, SendResponse};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

use crate::insertion::{enumerate, InsertionPoint, SeedRequest};
use crate::request::RequestTemplate;

/// How long a minted OAST payload stays correlatable in-scan. Matches the
/// collaborator client's own default TTL; late callbacks past this window are
/// still recoverable via the standalone `collaborator.poll` tool because the
/// payload + hint are persisted in the [`CollabStore`].
const OAST_TTL: Duration = Duration::from_secs(600);

/// Everything the active driver needs to run OAST-backed checks against one
/// target: the (snapshotted) collaborator client and the persistence store.
/// Passed as `Some(..)` by OAST-aware callers and `None` by everyone else.
///
/// The client is snapshotted **once** by the caller (`collaborator.lock().clone()`)
/// so a mid-scan `collaborator.configure` can never split minting (at arm time)
/// from polling (at the correlation pass) across two different clients.
#[derive(Clone)]
pub struct OastConfig {
    /// The OAST client used to mint payloads and poll for callbacks.
    pub client: Arc<dyn CollabClient>,
    /// Payload + interaction persistence.
    pub store: CollabStore,
}

/// A deferred finding: filed only when (and if) an OAST callback for its `cid`
/// arrives. Held in the driver's pending map between arm time and the post-scan
/// correlation pass.
#[derive(Clone)]
struct PendingFinding {
    rule_id: String,
    name: String,
    severity: Severity,
    detail: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    insertion_point: Option<String>,
}

/// The per-scan OAST handle stored on [`ActiveCtx`]. Shared (through its clones)
/// with every check job so `oast_arm` can register pending findings, and read
/// back by the driver's post-scan correlation pass.
#[derive(Clone)]
struct OastHandle {
    client: Arc<dyn CollabClient>,
    store: CollabStore,
    /// Our own cid→hint registry (the trait hides the client's internal one).
    correlator: Arc<Correlator>,
    /// cid→deferred finding template, finalised on a matching callback.
    pending: Arc<Mutex<HashMap<String, PendingFinding>>>,
    /// Base `FindingHint` facts for this target.
    host_target: String,
    port: u16,
    path: String,
}

/// An owned seed request to scan (a captured exchange, a repeater tab, or a
/// crawl result).
#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    /// Request-target (path + optional `?query`).
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl ScanTarget {
    fn insertion_points(&self) -> Vec<InsertionPoint> {
        enumerate(&SeedRequest {
            method: &self.method,
            target: &self.target,
            headers: &self.headers,
            body: &self.body,
        })
    }
}

/// The capability an [`ActiveCheck`] uses to talk to the target. Holds the
/// connection facts plus the scope-gated send engine; a check cannot egress
/// any other way.
pub struct ActiveCtx {
    pub session: SessionId,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    send: SendEngine,
    timeout: Duration,
    /// The unmodified seed request. Checks mutate this at an insertion point
    /// via [`ActiveCtx::send_mutated`] rather than hand-rolling HTTP.
    template: RequestTemplate,
    /// OAST handle, present only when the scan was launched with an
    /// [`OastConfig`]. `None` makes every OAST method a no-op so a blind check
    /// can skip or fall back.
    oast: Option<OastHandle>,
    /// The most recent probe and its response as received. Each check job has its own
    /// context, so this is the exchange the check judged last.
    last: Mutex<Option<(Bytes, Bytes)>>,
    /// Requests that got no response, shared by every job of the scan.
    failures: Arc<Mutex<SendFailures>>,
}

#[derive(Debug, Clone, Default)]
struct SendFailures {
    count: usize,
    last_error: Option<String>,
}

/// Response bytes kept per evidence row; a larger response is cut off here.
const EVIDENCE_RESPONSE_MAX: usize = 256 * 1024;

/// Store a request and its response on `evidence`.
pub fn attach_exchange(evidence: &mut Evidence, request: &[u8], response: &[u8]) {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let response = &response[..response.len().min(EVIDENCE_RESPONSE_MAX)];
    evidence.request_b64 = Some(b64.encode(request));
    evidence.response_b64 = Some(b64.encode(response));
}

impl ActiveCtx {
    /// A context for one check job.
    fn for_job(&self) -> Self {
        Self {
            session: self.session,
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            send: self.send.clone(),
            timeout: self.timeout,
            template: self.template.clone(),
            oast: self.oast.clone(),
            last: Mutex::new(None),
            failures: self.failures.clone(),
        }
    }

    /// Attach the last exchange to evidence that carries none. Checks return as
    /// soon as a probe confirms, so that exchange is the proof.
    fn attach_proof(&self, findings: &mut [NewFinding]) {
        let Ok(last) = self.last.lock() else { return };
        let Some((request, response)) = last.as_ref() else {
            return;
        };
        for ev in findings.iter_mut().flat_map(|f| f.evidence.iter_mut()) {
            if ev.exchange_id.is_none() && ev.request_b64.is_none() && ev.response_b64.is_none() {
                attach_exchange(ev, request, response);
            }
        }
    }

    /// The unmodified seed request template.
    pub fn template(&self) -> &RequestTemplate {
        &self.template
    }

    /// Whether an OAST (out-of-band) channel is wired into this scan. A blind
    /// check should skip itself (or fall back to an in-band variant) when this
    /// is `false`, rather than emitting an unconfirmable finding.
    pub fn oast_available(&self) -> bool {
        self.oast.is_some()
    }

    /// Current reachability of the OAST path, or `None` when no channel is
    /// configured. A check can use this to set its confidence: a `Local`
    /// channel catches only same-host HTTP callbacks, never external DNS.
    pub async fn oast_health(&self) -> Option<CollabHealth> {
        match &self.oast {
            Some(h) => Some(h.client.health().await),
            None => None,
        }
    }

    /// Arm an out-of-band check at one insertion point: mint a fresh OAST
    /// [`Payload`], register a deferred finding for its `cid`, persist the
    /// payload, and return it. The caller then injects `payload.http_url` /
    /// `payload.host` at `point` with [`send_mutated`](Self::send_mutated) and
    /// files **no** in-band finding — the finding is created by the driver's
    /// post-scan correlation pass if and only if a callback for this `cid`
    /// arrives (the zero-false-positive OAST model).
    ///
    /// Returns `None` when no OAST channel is configured, so a check can write
    /// `let Some(p) = ctx.oast_arm(..) else { return Vec::new(); };`.
    pub fn oast_arm(
        &self,
        rule_id: &str,
        severity: Severity,
        name: &str,
        detail: &str,
        point: &InsertionPoint,
    ) -> Option<Payload> {
        let h = self.oast.as_ref()?;
        let hint = FindingHint {
            rule_id: rule_id.to_string(),
            host_target: h.host_target.clone(),
            port: h.port,
            path: h.path.clone(),
            insertion_point: Some(point.label()),
        };
        // Mint via the snapshotted client (also registers in the client's own
        // internal correlator, which the trait hides from us).
        let payload = h.client.generate(hint.clone());

        // Register in OUR correlator (liveness/TTL) and the pending-finding map.
        h.correlator
            .register(payload.cid.clone(), hint.clone(), OAST_TTL);
        if let Ok(mut map) = h.pending.lock() {
            map.insert(
                payload.cid.clone(),
                PendingFinding {
                    rule_id: rule_id.to_string(),
                    name: name.to_string(),
                    severity,
                    detail: detail.to_string(),
                    scheme: self.scheme.clone(),
                    host: self.host.clone(),
                    port: self.port,
                    path: h.path.clone(),
                    insertion_point: Some(point.label()),
                },
            );
        }

        // Persist so a late callback stays correlatable via `collaborator.poll`
        // even after this scan's in-memory state is gone.
        if let Err(e) = h.store.save_payload(&payload, &hint) {
            tracing::warn!(error = %e, rule = rule_id, "oast_arm: save_payload failed");
        }
        Some(payload)
    }

    /// Send a raw, byte-exact request to the target. Scope is enforced at the
    /// engine; an out-of-scope target is rejected here, not silently sent. The
    /// returned response has its body decoded, so checks match on plaintext.
    pub async fn send(&self, raw: Bytes) -> Result<SendResponse> {
        let response = self.exchange(raw.clone()).await?;
        if let Ok(mut last) = self.last.lock() {
            *last = Some((raw, response.raw.clone()));
        }
        Ok(decode(response))
    }

    /// Send the unmodified seed request (the differential baseline). It is
    /// never attached to a finding as proof.
    pub async fn send_baseline(&self) -> Result<SendResponse> {
        self.exchange(self.template.render()).await.map(decode)
    }

    async fn exchange(&self, raw: Bytes) -> Result<SendResponse> {
        let result = self
            .send
            .send(SendRequest {
                scheme: self.scheme.clone(),
                host: self.host.clone(),
                port: self.port,
                raw,
                timeout: self.timeout,
                source: ToolSource::Scanner {
                    session: self.session,
                },
                session_rule: None,
            })
            .await;
        if let Err(e) = &result {
            if let Ok(mut failures) = self.failures.lock() {
                failures.count += 1;
                failures.last_error = Some(e.to_string());
            }
        }
        result
    }

    /// Set `point` to `payload`, render, and send. The common path for a
    /// check: `ctx.send_mutated(point, "' OR 1=1--").await`.
    pub async fn send_mutated(
        &self,
        point: &InsertionPoint,
        payload: &str,
    ) -> Result<SendResponse> {
        let mutated = self.template.with_mutation(point, payload);
        self.send(mutated.render()).await
    }
}

fn decode(response: SendResponse) -> SendResponse {
    let decoded = match artemis_core::decoded_response(&response.raw, MAX_DECODED_BODY) {
        Cow::Borrowed(_) => None,
        Cow::Owned(bytes) => Some(Bytes::from(bytes)),
    };
    SendResponse {
        raw: decoded.unwrap_or(response.raw),
        ..response
    }
}

/// One active check.
#[async_trait]
pub trait ActiveCheck: Send + Sync {
    fn id(&self) -> &'static str;
    fn severity(&self) -> Severity;
    fn description(&self) -> &'static str {
        ""
    }
    /// Which insertion-point kinds this check wants to run against. The driver
    /// filters points by this before scheduling, so a header-only check isn't
    /// run on every query param. `None` = all kinds.
    fn wants(&self, _point: &InsertionPoint) -> bool {
        true
    }
    /// Try payloads at one insertion point; return 0+ findings.
    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding>;
}

/// Immutable set of registered active checks.
#[derive(Default)]
pub struct ActiveRegistry {
    checks: Vec<Arc<dyn ActiveCheck>>,
}

impl ActiveRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<C: ActiveCheck + 'static>(&mut self, check: C) {
        self.checks.push(Arc::new(check));
    }

    pub fn len(&self) -> usize {
        self.checks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }

    pub fn describe(&self) -> Vec<(&'static str, Severity, &'static str)> {
        self.checks
            .iter()
            .map(|c| (c.id(), c.severity(), c.description()))
            .collect()
    }

    /// Checks whose id is in `allow` (or all, when `allow` is `None`).
    fn selected(&self, allow: Option<&[String]>) -> Vec<Arc<dyn ActiveCheck>> {
        match allow {
            None => self.checks.clone(),
            Some(ids) => self
                .checks
                .iter()
                .filter(|c| ids.iter().any(|id| id == c.id()))
                .cloned()
                .collect(),
        }
    }
}

/// Knobs for one active scan.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Max in-flight check jobs.
    pub max_concurrency: usize,
    /// Per-request timeout.
    pub per_request_timeout: Duration,
    /// Restrict to these check ids; `None` runs all registered checks.
    pub checks: Option<Vec<String>>,
    /// Grace budget for the post-scan OAST correlation pass: after the check
    /// jobs drain, the driver polls the collaborator for callbacks, then
    /// re-polls in short intervals until this much time has elapsed. `0`
    /// disables the pass entirely (late callbacks still correlate out-of-band
    /// via the standalone `collaborator.poll` tool). Ignored when the scan has
    /// no OAST channel or nothing was armed.
    pub oast_grace: Duration,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 8,
            per_request_timeout: Duration::from_secs(20),
            checks: None,
            oast_grace: Duration::from_secs(3),
        }
    }
}

/// Progress event streamed to the UI (mirrors the intruder event pattern).
#[derive(Debug, Clone)]
pub enum ScanEvent {
    Started {
        total_jobs: usize,
    },
    Progress {
        done: usize,
        total: usize,
    },
    FindingFiled {
        id: String,
        rule_id: String,
        severity: Severity,
    },
    Completed {
        findings: usize,
    },
}

/// Result of a completed active scan.
#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub jobs: usize,
    pub finding_ids: Vec<String>,
    /// Requests that were refused or got no response, so their checks are
    /// incomplete.
    pub failed_requests: usize,
    /// Why the most recent of them failed.
    pub last_error: Option<String>,
}

/// Runs active checks against a target.
pub struct ActiveDriver {
    send: SendEngine,
    findings: FindingStore,
    registry: Arc<ActiveRegistry>,
}

impl ActiveDriver {
    pub fn new(send: SendEngine, findings: FindingStore, registry: Arc<ActiveRegistry>) -> Self {
        Self {
            send,
            findings,
            registry,
        }
    }

    /// Scan one target. Emits [`ScanEvent`]s on `events` (when provided) and
    /// returns a [`ScanReport`] when every job has finished. Findings are
    /// consolidated into the store as they are produced.
    pub async fn scan(
        &self,
        target: ScanTarget,
        config: ScanConfig,
        oast: Option<OastConfig>,
        events: Option<mpsc::UnboundedSender<ScanEvent>>,
    ) -> ScanReport {
        let session = SessionId::new();
        let checks = self.registry.selected(config.checks.as_deref());
        let points = target.insertion_points();

        // Build the (check, point) job list, honouring each check's `wants`.
        let mut jobs: Vec<(Arc<dyn ActiveCheck>, InsertionPoint)> = Vec::new();
        for check in &checks {
            for point in &points {
                if check.wants(point) {
                    jobs.push((check.clone(), point.clone()));
                }
            }
        }
        let total = jobs.len();
        emit(&events, ScanEvent::Started { total_jobs: total });

        let template = RequestTemplate::new(
            target.method.clone(),
            target.target.clone(),
            target.headers.clone(),
            target.body.clone(),
        );
        // Build the OAST handle (if a channel was supplied). The path drops any
        // query string, matching how findings record their location.
        let path = target.target.split('?').next().unwrap_or("/").to_string();
        let oast = oast.map(|cfg| OastHandle {
            client: cfg.client,
            store: cfg.store,
            correlator: Arc::new(Correlator::new()),
            pending: Arc::new(Mutex::new(HashMap::new())),
            host_target: target.host.clone(),
            port: target.port,
            path,
        });
        let ctx = ActiveCtx {
            session,
            scheme: target.scheme.clone(),
            host: target.host.clone(),
            port: target.port,
            send: self.send.clone(),
            timeout: config.per_request_timeout,
            template,
            oast,
            last: Mutex::new(None),
            failures: Arc::default(),
        };
        let sem = Arc::new(Semaphore::new(config.max_concurrency.max(1)));

        let mut set: JoinSet<Vec<NewFinding>> = JoinSet::new();
        for (check, point) in jobs {
            let ctx = ctx.for_job();
            let sem = sem.clone();
            set.spawn(async move {
                // Permit dropped at task end → bounds in-flight jobs.
                let _permit = sem.acquire_owned().await.expect("semaphore not closed");
                let mut produced = check.run(&ctx, &point).await;
                ctx.attach_proof(&mut produced);
                produced
            });
        }

        let mut report = ScanReport {
            jobs: total,
            ..Default::default()
        };
        let mut done = 0usize;
        while let Some(res) = set.join_next().await {
            done += 1;
            emit(&events, ScanEvent::Progress { done, total });
            let produced = match res {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(error = %e, "active check job failed");
                    continue;
                }
            };
            let now = now();
            for nf in produced {
                let finding = Finding::new(nf, now.clone());
                match self.findings.upsert(&finding) {
                    Ok(id) => {
                        emit(
                            &events,
                            ScanEvent::FindingFiled {
                                id: id.clone(),
                                rule_id: finding.rule_id.clone(),
                                severity: finding.severity,
                            },
                        );
                        report.finding_ids.push(id);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, rule = %finding.rule_id, "active: upsert failed")
                    }
                }
            }
        }

        // Deferred OAST correlation: after the in-band jobs drain, poll the
        // collaborator for callbacks and finalise any armed-but-pending finding
        // whose `cid` called back. This is the zero-false-positive path: a blind
        // check files nothing in-band, so a finding here means a real callback.
        self.correlate_oast(&ctx, &config, &events, &mut report)
            .await;

        if let Ok(failures) = ctx.failures.lock() {
            report.failed_requests = failures.count;
            report.last_error = failures.last_error.clone();
        }
        if let Some(error) = &report.last_error {
            tracing::warn!(
                host = %ctx.host,
                failed = report.failed_requests,
                %error,
                "scan requests got no response; results are incomplete",
            );
        }

        emit(
            &events,
            ScanEvent::Completed {
                findings: report.finding_ids.len(),
            },
        );
        report
    }

    /// Poll the OAST channel for callbacks and file a confirmed finding for each
    /// interaction that matches a pending (armed) `cid`. No-op when the scan has
    /// no OAST channel, nothing was armed, or `oast_grace` is zero.
    async fn correlate_oast(
        &self,
        ctx: &ActiveCtx,
        config: &ScanConfig,
        events: &Option<mpsc::UnboundedSender<ScanEvent>>,
        report: &mut ScanReport,
    ) {
        let Some(h) = ctx.oast.as_ref() else {
            return;
        };
        // Nothing armed → nothing to wait for.
        if h.pending.lock().map(|m| m.is_empty()).unwrap_or(true) {
            return;
        }
        if config.oast_grace.is_zero() {
            return;
        }

        // Poll immediately, then re-poll on a short cadence until the grace
        // budget elapses or every armed cid has correlated.
        let deadline = std::time::Instant::now() + config.oast_grace;
        loop {
            let interactions: Vec<Interaction> = h.client.poll().await.unwrap_or_default();
            for i in interactions {
                // Persist every interaction we observe (correlated or not).
                if let Err(e) = h.store.save_interaction(&i) {
                    tracing::warn!(error = %e, "oast correlate: save_interaction failed");
                }
                // Consume the correlator entry; a miss means this callback is
                // not ours (or already handled / expired).
                if h.correlator.take(&i.cid).is_none() {
                    continue;
                }
                let Some(pend) = h.pending.lock().ok().and_then(|mut m| m.remove(&i.cid)) else {
                    continue;
                };
                let nf = finalize_oast_finding(&pend, &i);
                let finding = Finding::new(nf, now());
                match self.findings.upsert(&finding) {
                    Ok(id) => {
                        if let Err(e) = h.store.mark_correlated(&i.id, &id) {
                            tracing::warn!(error = %e, "oast correlate: mark_correlated failed");
                        }
                        emit(
                            events,
                            ScanEvent::FindingFiled {
                                id: id.clone(),
                                rule_id: finding.rule_id.clone(),
                                severity: finding.severity,
                            },
                        );
                        report.finding_ids.push(id);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, rule = %finding.rule_id, "oast correlate: upsert failed")
                    }
                }
            }

            h.correlator.evict_expired();
            let all_correlated = h.pending.lock().map(|m| m.is_empty()).unwrap_or(true);
            if all_correlated || std::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Build a confirmed [`NewFinding`] from a pending template and the callback
/// that confirmed it. Evidence records the interaction kind, the remote address
/// that called back, and the decoded raw request (when the channel captured one).
fn finalize_oast_finding(pend: &PendingFinding, i: &Interaction) -> NewFinding {
    use base64::Engine as _;
    let decoded_raw = i.raw_request_b64.as_deref().and_then(|b64| {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    });
    let mut note = format!(
        "Confirmed out-of-band: a {} callback for the minted payload arrived from {}",
        i.kind.as_str(),
        i.remote_addr
    );
    if let Some(q) = &i.query {
        note.push_str(&format!(" (query: {q})"));
    }
    if let Some(raw) = &decoded_raw {
        // Keep the evidence note bounded; the full raw is base64 in request_b64.
        let snippet: String = raw.chars().take(512).collect();
        note.push_str("\n\n--- callback request ---\n");
        note.push_str(&snippet);
    }
    NewFinding {
        rule_id: pend.rule_id.clone(),
        name: pend.name.clone(),
        severity: pend.severity,
        // A callback is proof the server reached our host: zero-FP → Certain.
        confidence: Confidence::Certain,
        scheme: pend.scheme.clone(),
        host: pend.host.clone(),
        port: pend.port,
        path: pend.path.clone(),
        insertion_point: pend.insertion_point.clone(),
        detail: pend.detail.clone(),
        evidence: vec![Evidence {
            request_b64: i.raw_request_b64.clone(),
            note,
            ..Default::default()
        }],
        source: "scanner".to_string(),
    }
}

fn emit(events: &Option<mpsc::UnboundedSender<ScanEvent>>, ev: ScanEvent) {
    if let Some(tx) = events {
        let _ = tx.send(ev);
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
    use crate::insertion::PointKind;

    struct NoopCheck;
    #[async_trait]
    impl ActiveCheck for NoopCheck {
        fn id(&self) -> &'static str {
            "test.noop"
        }
        fn severity(&self) -> Severity {
            Severity::Info
        }
        fn wants(&self, point: &InsertionPoint) -> bool {
            point.kind == PointKind::Query
        }
        async fn run(&self, _ctx: &ActiveCtx, _point: &InsertionPoint) -> Vec<NewFinding> {
            Vec::new()
        }
    }

    #[test]
    fn registry_select_and_describe() {
        let mut reg = ActiveRegistry::new();
        reg.register(NoopCheck);
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.describe()[0].0, "test.noop");
        assert_eq!(reg.selected(None).len(), 1);
        assert_eq!(reg.selected(Some(&["other".to_string()])).len(), 0);
        assert_eq!(reg.selected(Some(&["test.noop".to_string()])).len(), 1);
    }

    #[test]
    fn scan_config_defaults() {
        let c = ScanConfig::default();
        assert_eq!(c.max_concurrency, 8);
        assert!(c.checks.is_none());
        assert_eq!(c.oast_grace, Duration::from_secs(3));
    }
}

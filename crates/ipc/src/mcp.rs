//! GUI-mode approval gateway: the Tauri plumbing that renders per-call approval
//! modals for incoming MCP tool calls. It lives in `ipc` (not `capability-bus`)
//! because it needs a `tauri::AppHandle` to emit the event; the pure state
//! machine lives in [`GatewayState`] (no Tauri dep) so it's unit-testable, and
//! [`GuiApprovalGateway`] wraps it with the emit path.

use std::sync::Arc;
use std::time::Duration;

use artemis_capability_bus::{ApprovalGateway, ApprovalRequest, ApprovalResponse, Tier};
use artemis_tools::AppDeps;
use async_trait::async_trait;
use dashmap::DashMap;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::Artemis;

/// Build an [`AppDeps`] that shares every engine with the running
/// [`Artemis`] runtime. Every field is either an `Arc`/`Clone` handle or an
/// `Arc<Mutex<…>>` slot, so the returned `AppDeps` and the `Artemis` it was
/// built from point at the *same* state. The two `parking_lot::Mutex` slots
/// (`scope_rules` and the proxy handle) are shared via `Arc<Mutex<…>>`, so a
/// bus tool mutating them (`scope.set`, `proxy.start`, `proxy.stop`,
/// `intercept.*`, `proxy.rewrite_rules_set`, …) writes the exact slot the GUI
/// reads: a GUI edit and an MCP/agent edit converge. The whole catalogue is
/// therefore safe to surface through the in-process adapter.
pub fn appdeps_from_artemis(a: &Artemis) -> AppDeps {
    AppDeps {
        root_ca: a.root_ca.clone(),
        minter: a.minter.clone(),
        scope: a.scope.clone(),
        scope_rules: a.scope_rules.clone(),
        ingest: a.ingest.clone(),
        history: a.history.clone(),
        repeater: a.repeater.clone(),
        send_engine: a.send_engine.clone(),
        intruder: a.intruder.clone(),
        event_bus: a.event_bus.clone(),
        interceptor: a.interceptor.clone(),
        ws_frames: a.ws_frames.clone(),
        findings: a.findings.clone(),
        scanner: a.scanner.clone(),
        crawler: a.crawler.clone(),
        crawl_store: a.crawl_store.clone(),
        collaborator: a.collaborator.clone(),
        collab_store: a.collab_store.clone(),
        organizer: a.organizer.clone(),
        plugin_host: a.plugin_host.clone(),
        session_manager: a.session_manager.clone(),
        session_store: a.session_store.clone(),
        scheduler: a.scheduler.clone(),
        proxy: a.proxy.clone(),
        pool: a.pool.clone(),
        data_dir: a.data_dir.clone(),
    }
}

/// A pending approval shipped to the frontend. Mirrors
/// [`ApprovalRequest`] 1:1, plus a stable `id` the frontend uses when
/// calling `mcp_resolve_approval`.
#[derive(Clone, Debug, Serialize)]
pub struct PendingApproval {
    pub id: String,
    pub tool: String,
    /// `"low" | "medium" | "high"` — matches the TS `Tier` type.
    pub tier: String,
    pub source: String,
    pub client: String,
    /// Pretty-printed args; the gateway stringifies on request so the
    /// frontend doesn't need to.
    pub args_preview: String,
}

/// Payload of `mcp-approval-resolved`: sent once for every request that was
/// announced with `mcp-approval-pending`, however it ended.
#[derive(Clone, Debug, Serialize)]
pub struct ResolvedApproval {
    pub id: String,
    pub outcome: ApprovalOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Allowed,
    Denied,
    /// Nobody answered in time.
    Expired,
    /// The caller stopped waiting.
    Withdrawn,
}

/// Pure state machine for the gateway. Tauri-free so it can be driven
/// from unit tests without a webview.
///
/// Invariants:
/// * every entry in `pending` has a corresponding entry in `live` with
///   the same id, and vice-versa.
/// * `pending` holds the oneshot sender; sending through it resolves the
///   suspended `request()` future.
pub struct GatewayState {
    pending: DashMap<Uuid, oneshot::Sender<ApprovalResponse>>,
    live: DashMap<Uuid, PendingApproval>,
}

impl Default for GatewayState {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayState {
    pub fn new() -> Self {
        Self {
            pending: DashMap::new(),
            live: DashMap::new(),
        }
    }

    /// Enqueue a pending request. Returns the id (so the Tauri wrapper
    /// can emit it) and the receiver the caller `await`s on.
    pub fn enqueue(&self, pending: PendingApproval) -> (Uuid, oneshot::Receiver<ApprovalResponse>) {
        let id = Uuid::now_v7();
        let (tx, rx) = oneshot::channel();
        self.pending.insert(id, tx);
        let mut row = pending;
        row.id = id.to_string();
        self.live.insert(id, row);
        (id, rx)
    }

    /// Resolve a pending approval. Returns true if the answer reached a
    /// caller that was still waiting.
    pub fn resolve(&self, id: Uuid, allow: bool) -> bool {
        self.live.remove(&id);
        if let Some((_, tx)) = self.pending.remove(&id) {
            let resp = if allow {
                ApprovalResponse::Granted
            } else {
                ApprovalResponse::Denied("operator denied".into())
            };
            tx.send(resp).is_ok()
        } else {
            false
        }
    }

    /// Snapshot every live request.
    pub fn snapshot(&self) -> Vec<PendingApproval> {
        self.live.iter().map(|e| e.value().clone()).collect()
    }

    /// Clear a row without resolving it. Returns false when it was already
    /// answered or cleared.
    pub fn discard(&self, id: Uuid) -> bool {
        let open = self.pending.remove(&id).is_some();
        self.live.remove(&id);
        open
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }
}

/// Approval gateway that routes decisions through the Tauri UI.
///
/// Semantics:
///   * Only Low (read-only) calls are auto-granted; the modal would be noise.
///   * Medium (state-changing) and High (traffic-generating) calls emit a
///     `mcp-approval-pending` Tauri event with a
///     [`PendingApproval`] payload and park on a oneshot waiting for the
///     operator's decision.
///   * If the operator never responds and the gateway is dropped, the
///     oneshot closes and `request()` returns
///     `Denied("gateway dropped")` — the safe default.
///   * If the operator simply never answers, the request FAILS CLOSED after
///     [`APPROVAL_TIMEOUT`] with `Denied("approval timed out")`, so an
///     unanswered modal can't wedge the agent turn forever.
pub struct GuiApprovalGateway {
    app: AppHandle,
    state: Arc<GatewayState>,
}

/// How long an approval request may stay unanswered before the gateway gives
/// up and FAILS CLOSED. Generous enough for a human to decide, bounded so a
/// never-answered modal can't block a turn indefinitely.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

/// Withdraws a request whose caller went away: dropping the waiting future
/// drops this.
struct WithdrawOnDrop<'a, F: Fn(ApprovalOutcome)> {
    state: &'a GatewayState,
    id: Uuid,
    closed: &'a F,
}

impl<F: Fn(ApprovalOutcome)> Drop for WithdrawOnDrop<'_, F> {
    fn drop(&mut self) {
        if self.state.discard(self.id) {
            (self.closed)(ApprovalOutcome::Withdrawn);
        }
    }
}

/// Await an operator decision on an enqueued request, failing closed on both
/// a dropped gateway and a timeout. `closed` is called when the request ends
/// without an answer. Tauri-free so these paths are unit testable without a
/// webview.
async fn await_decision<F: Fn(ApprovalOutcome)>(
    state: &GatewayState,
    id: Uuid,
    mut rx: oneshot::Receiver<ApprovalResponse>,
    timeout: Duration,
    closed: F,
) -> ApprovalResponse {
    let _withdraw = WithdrawOnDrop {
        state,
        id,
        closed: &closed,
    };
    match tokio::time::timeout(timeout, &mut rx).await {
        Ok(Ok(resp)) => resp,
        // Sender dropped without resolving (gateway torn down).
        Ok(Err(_closed)) => ApprovalResponse::Denied("gateway dropped".into()),
        Err(_elapsed) if state.discard(id) => {
            tracing::warn!("approval request timed out; failing closed (denied)");
            closed(ApprovalOutcome::Expired);
            ApprovalResponse::Denied("approval timed out".into())
        }
        // Answered right at the deadline: the operator was told the answer
        // counted, so honour it.
        Err(_elapsed) => rx
            .await
            .unwrap_or_else(|_| ApprovalResponse::Denied("approval timed out".into())),
    }
}

/// Start the HTTP gateway unless one is already in `slot`. The slot stays
/// locked while `start` runs, so a concurrent start or stop waits for it.
pub(crate) async fn start_once<T: Clone, Fut>(
    slot: &tokio::sync::Mutex<Option<T>>,
    start: impl FnOnce() -> Fut,
) -> Result<T, String>
where
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let mut slot = slot.lock().await;
    if slot.is_some() {
        return Err("gateway already running".into());
    }
    let handle = start().await.map_err(|e| e.to_string())?;
    *slot = Some(handle.clone());
    Ok(handle)
}

impl GuiApprovalGateway {
    pub fn new(app: AppHandle) -> Self {
        Self {
            app,
            state: Arc::new(GatewayState::new()),
        }
    }

    pub fn snapshot(&self) -> Vec<PendingApproval> {
        self.state.snapshot()
    }

    /// Called by the `mcp_resolve_approval` Tauri command. Returns `true`
    /// when the id matched a live request.
    pub fn resolve(&self, id: Uuid, allow: bool) -> bool {
        if self.state.resolve(id, allow) {
            self.emit_resolved(
                id,
                if allow {
                    ApprovalOutcome::Allowed
                } else {
                    ApprovalOutcome::Denied
                },
            );
            true
        } else {
            false
        }
    }

    fn emit_resolved(&self, id: Uuid, outcome: ApprovalOutcome) {
        let payload = ResolvedApproval {
            id: id.to_string(),
            outcome,
        };
        if let Err(e) = self.app.emit("mcp-approval-resolved", payload) {
            tracing::warn!(error = %e, "failed to emit mcp-approval-resolved");
        }
    }
}

#[async_trait]
impl ApprovalGateway for GuiApprovalGateway {
    async fn request(&self, req: ApprovalRequest) -> ApprovalResponse {
        // Auto-grant only read-only Low tools. Medium (state-changing, e.g.
        // proxy.start / scope.set / plugins.unload) and High (traffic-
        // generating) require operator approval — an external MCP client must
        // not silently run them.
        if matches!(req.tier, Tier::Low) {
            return ApprovalResponse::Granted;
        }

        let pending = PendingApproval {
            id: String::new(), // GatewayState fills this in with the minted uuid
            tool: req.tool.to_string(),
            tier: tier_str(req.tier).to_string(),
            source: req.source.to_string(),
            client: req.client.clone(),
            args_preview: req.args_preview.clone(),
        };
        let (id, rx) = self.state.enqueue(pending.clone());
        // Re-sync the id onto the payload we emit so the frontend has the
        // canonical uuid.
        let mut emit_payload = pending;
        emit_payload.id = id.to_string();

        if let Err(e) = self.app.emit("mcp-approval-pending", &emit_payload) {
            // No UI listener yet — fall back to a hard deny so a bug in
            // the frontend doesn't silently let dangerous calls through.
            self.state.discard(id);
            tracing::error!(error = %e, "failed to emit mcp-approval-pending");
            return ApprovalResponse::Denied(format!("ui emit failed: {e}"));
        }

        await_decision(&self.state, id, rx, APPROVAL_TIMEOUT, |outcome| {
            self.emit_resolved(id, outcome)
        })
        .await
    }
}

fn tier_str(t: Tier) -> &'static str {
    match t {
        Tier::Low => "low",
        Tier::Medium => "medium",
        Tier::High => "high",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(tool: &str) -> PendingApproval {
        PendingApproval {
            id: String::new(),
            tool: tool.to_string(),
            tier: "high".into(),
            source: "agent".into(),
            client: "copilot".into(),
            args_preview: "{}".into(),
        }
    }

    // Fix 5: an unanswered approval must FAIL CLOSED after the timeout, not
    // block the turn forever.
    #[tokio::test]
    async fn unanswered_approval_times_out_denied() {
        let state = GatewayState::new();
        let (id, rx) = state.enqueue(pending("repeater.send"));
        let ended = parking_lot::Mutex::new(Vec::new());
        // Never resolve; a short timeout stands in for APPROVAL_TIMEOUT.
        let resp = await_decision(&state, id, rx, Duration::from_millis(50), |o| {
            ended.lock().push(o)
        })
        .await;
        assert_eq!(*ended.lock(), [ApprovalOutcome::Expired]);
        assert!(!state.resolve(id, true), "a late Allow is refused");
        match resp {
            ApprovalResponse::Denied(why) => {
                assert!(
                    why.contains("timed out"),
                    "expected a timeout denial, got: {why}"
                )
            }
            _ => panic!("expected Denied(timed out) on timeout"),
        }
        // The pending/live rows were discarded on timeout.
        assert!(state.is_empty(), "timed-out request is cleaned up");
    }

    // An answer that arrives before the deadline is honored.
    #[tokio::test]
    async fn answered_before_timeout_is_honored() {
        let state = Arc::new(GatewayState::new());
        let (id, rx) = state.enqueue(pending("scope.set"));
        let s2 = state.clone();
        tokio::spawn(async move {
            s2.resolve(id, true);
        });
        let resp = await_decision(&state, id, rx, Duration::from_secs(5), |_| {}).await;
        assert!(matches!(resp, ApprovalResponse::Granted));
    }

    // A dropped sender (gateway torn down) also fails closed.
    #[tokio::test]
    async fn dropped_gateway_denies() {
        let state = GatewayState::new();
        let (id, rx) = state.enqueue(pending("intruder.launch"));
        // Drop the sender without resolving.
        state.pending.remove(&id);
        let resp = await_decision(&state, id, rx, Duration::from_secs(5), |_| {}).await;
        match resp {
            ApprovalResponse::Denied(why) => assert!(why.contains("dropped")),
            _ => panic!("expected Denied(gateway dropped)"),
        }
    }

    #[tokio::test]
    async fn caller_going_away_withdraws_the_request() {
        let state = GatewayState::new();
        let (id, rx) = state.enqueue(pending("repeater.send"));
        let ended = parking_lot::Mutex::new(Vec::new());
        let wait = await_decision(&state, id, rx, Duration::from_secs(60), |o| {
            ended.lock().push(o)
        });
        // Poll once, then drop the future as a departed caller would.
        let _ = tokio::time::timeout(Duration::from_millis(10), wait).await;
        assert_eq!(*ended.lock(), [ApprovalOutcome::Withdrawn]);
        assert!(state.is_empty());
        assert!(!state.resolve(id, true), "a late Allow is refused");
    }

    #[tokio::test]
    async fn concurrent_gateway_starts_open_one_listener() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let slot = tokio::sync::Mutex::new(None);
        let opened = AtomicU32::new(0);
        let start = || {
            start_once(&slot, || async {
                tokio::task::yield_now().await;
                Ok(opened.fetch_add(1, Ordering::SeqCst))
            })
        };
        let (a, b) = tokio::join!(start(), start());
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        assert!(a.is_ok() != b.is_ok());
    }
}

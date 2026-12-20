//! Request interception: pause outbound requests for a UI decision, with a
//! user-editable rule list (first match wins, else `default_action`).
//! Near-zero-cost pass-through when disabled.

use crate::rewrite::{compile, CompileError, CompiledRewriteSet, RewriteRule, SharedRules};
use arc_swap::ArcSwap;
use artemis_core::{ExchangeId, FrameDirection, ProxyEvent};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, oneshot};

/// What the UI decided to do with a paused request or response.
#[derive(Debug, Clone)]
pub enum InterceptDecision {
    /// Forward. If `Some`, use the modified bytes; if `None`, forward the
    /// original bytes unchanged.
    Forward(Option<Bytes>),
    /// Drop. For a request: synthesise an error response to the client and
    /// never contact upstream. For a response: close the connection so the
    /// client sees the upstream "vanish".
    Drop,
}

pub use artemis_core::InterceptDirection as Direction;

/// What a rule (or the default policy) says to do with a request. `Drop`
/// synthesises a 504 to the client and never contacts upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptRuleAction {
    Intercept,
    Forward,
    Drop,
}

/// Direction filter for intercept rules — controls whether a rule applies
/// to requests, responses, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum RuleDirection {
    #[default]
    Request,
    Response,
    Both,
}

impl RuleDirection {
    fn matches(self, dir: Direction) -> bool {
        matches!(
            (self, dir),
            (RuleDirection::Both, _)
                | (RuleDirection::Request, Direction::Request)
                | (RuleDirection::Response, Direction::Response)
        )
    }
}

/// A single row in the user's intercept-rules table.
///
/// Matchers are **all AND'd together**. An empty matcher (`None`, or
/// `Some("")`) is treated as "any", which is why they're all optional.
/// `host_contains` and `path_contains` use case-insensitive substring
/// matching so users can type `google` instead of crafting a regex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptRule {
    pub action: InterceptRuleAction,
    /// Upper-case verb (`"GET"`, `"POST"`, …). `None` = any method.
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub host_contains: Option<String>,
    #[serde(default)]
    pub path_contains: Option<String>,
    /// Whether this rule fires on requests, responses, or both. Defaults to
    /// `Request` for backwards-compat with persisted v0004 rows.
    #[serde(default)]
    pub direction: RuleDirection,
    /// Lower bound (inclusive) of HTTP status codes the rule matches on the
    /// response side. `None` = any.
    #[serde(default)]
    pub status_min: Option<u16>,
    /// Upper bound (inclusive). `None` = any.
    #[serde(default)]
    pub status_max: Option<u16>,
}

impl InterceptRule {
    fn matches_request(&self, method: &str, host: &str, path: &str) -> bool {
        if !self.direction.matches(Direction::Request) {
            return false;
        }
        self.matches_common(method, host, path)
    }

    fn matches_response(&self, method: &str, host: &str, path: &str, status: u16) -> bool {
        if !self.direction.matches(Direction::Response) {
            return false;
        }
        if !self.matches_common(method, host, path) {
            return false;
        }
        if let Some(lo) = self.status_min {
            if status < lo {
                return false;
            }
        }
        if let Some(hi) = self.status_max {
            if status > hi {
                return false;
            }
        }
        true
    }

    fn matches_common(&self, method: &str, host: &str, path: &str) -> bool {
        if let Some(m) = self.method.as_deref() {
            let m = m.trim();
            if !m.is_empty() && !m.eq_ignore_ascii_case(method) {
                return false;
            }
        }
        if let Some(h) = self.host_contains.as_deref() {
            let h = h.trim();
            if !h.is_empty() && !host.to_ascii_lowercase().contains(&h.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(p) = self.path_contains.as_deref() {
            let p = p.trim();
            if !p.is_empty() && !path.to_ascii_lowercase().contains(&p.to_ascii_lowercase()) {
                return false;
            }
        }
        true
    }
}

/// Summary of one pending item for the UI list. The same struct is used for
/// requests and responses; `direction` distinguishes which editor the UI
/// should render.
#[derive(Debug, Clone, Serialize)]
pub struct InterceptedRequestSummary {
    pub id: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls: bool,
    pub size: u64,
    /// `"request"` or `"response"`.
    pub direction: String,
    /// Status code, only present for response-direction items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// A paused message as the editor shows it: see [`Interceptor::editable`].
#[derive(Debug, Clone, Serialize)]
pub struct InterceptedRequestBody {
    /// The message as text; empty when `raw_b64` is set.
    pub raw: String,
    /// The exact bytes of a message that is not valid UTF-8.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_b64: Option<String>,
    pub size: u64,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub direction: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

struct Pending {
    method: String,
    host: String,
    port: u16,
    path: String,
    tls: bool,
    raw: Bytes,
    tx: Option<oneshot::Sender<InterceptDecision>>,
    direction: Direction,
    status: Option<u16>,
}

/// Shared interceptor state. Cheap to clone via `Arc`.
pub struct Interceptor {
    enabled: AtomicBool,
    pending: Mutex<HashMap<ExchangeId, Pending>>,
    rules: Mutex<Vec<InterceptRule>>,
    /// Action applied when no rule matches. Defaults to `Intercept` so that
    /// flipping the toggle on with an empty rule list preserves the
    /// pre-rules behaviour (everything pauses).
    default_action: Mutex<InterceptRuleAction>,
    /// Exchanges whose request was manually paused, so the response is paused
    /// too even if the response rule chain would auto-forward. Entries are
    /// removed when the response is staged, the request dropped, or the toggle
    /// flipped off.
    intercept_response_for: Mutex<std::collections::HashSet<ExchangeId>>,
    events: broadcast::Sender<ProxyEvent>,
    /// Source list for match-and-replace rules. Persisted via the
    /// history layer; the compiled view is `compiled_rewrites`.
    rewrite_rules: Mutex<Vec<RewriteRule>>,
    /// Lock-free hot path: every request/response forwarder reads this.
    compiled_rewrites: SharedRules,
    /// Per-frame WebSocket interception. Off by default — chat firehoses
    /// emit dozens of frames/sec and auto-pausing every one is unusable.
    ws_enabled: AtomicBool,
    ws_pending: Mutex<HashMap<(ExchangeId, u64), PendingWsFrame>>,
}

impl Interceptor {
    pub fn new(events: broadcast::Sender<ProxyEvent>) -> Self {
        Self {
            enabled: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            rules: Mutex::new(Vec::new()),
            default_action: Mutex::new(InterceptRuleAction::Intercept),
            intercept_response_for: Mutex::new(std::collections::HashSet::new()),
            events,
            rewrite_rules: Mutex::new(Vec::new()),
            compiled_rewrites: Arc::new(ArcSwap::new(Arc::new(CompiledRewriteSet::default()))),
            ws_enabled: AtomicBool::new(false),
            ws_pending: Mutex::new(HashMap::new()),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn events(&self) -> &broadcast::Sender<ProxyEvent> {
        &self.events
    }

    /// Get the persisted rewrite rules (source-of-truth list, not the
    /// compiled view).
    pub fn rewrite_rules(&self) -> Vec<RewriteRule> {
        self.rewrite_rules.lock().clone()
    }

    /// Replace the rewrite rule list. Recompiles the lock-free view in one
    /// pass and atomically swaps it in.
    pub fn set_rewrite_rules(&self, rules: Vec<RewriteRule>) -> Result<(), CompileError> {
        let compiled = compile(&rules)?;
        *self.rewrite_rules.lock() = rules;
        self.compiled_rewrites.store(Arc::new(compiled));
        Ok(())
    }

    /// Borrow the compiled rule set for read-only access on the hot path.
    pub fn compiled_rewrites(&self) -> SharedRules {
        self.compiled_rewrites.clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn rules(&self) -> Vec<InterceptRule> {
        self.rules.lock().clone()
    }

    pub fn set_rules(&self, rules: Vec<InterceptRule>) {
        *self.rules.lock() = rules;
    }

    pub fn default_action(&self) -> InterceptRuleAction {
        *self.default_action.lock()
    }

    pub fn set_default_action(&self, a: InterceptRuleAction) {
        *self.default_action.lock() = a;
    }

    /// Walk the rule list in order; first rule whose matchers all pass
    /// decides the action. Falls back to `default_action` on no match.
    fn decide_request(&self, method: &str, host: &str, path: &str) -> InterceptRuleAction {
        for r in self.rules.lock().iter() {
            if r.matches_request(method, host, path) {
                return r.action;
            }
        }
        *self.default_action.lock()
    }

    /// Response-direction equivalent of `decide_request`.
    fn decide_response(
        &self,
        method: &str,
        host: &str,
        path: &str,
        status: u16,
    ) -> InterceptRuleAction {
        for r in self.rules.lock().iter() {
            if r.matches_response(method, host, path, status) {
                return r.action;
            }
        }
        // Default for the response side: never pause unless the user asked
        // for it explicitly via a rule. Otherwise every site they visit would
        // freeze waiting for them to click "forward". This deviates from the
        // request side default (`Intercept`) deliberately.
        InterceptRuleAction::Forward
    }

    /// What `stage_request` would do right now, so callers buffer only the
    /// messages that will pause.
    pub(crate) fn request_action(
        &self,
        method: &str,
        host: &str,
        path: &str,
    ) -> InterceptRuleAction {
        if !self.is_enabled() {
            return InterceptRuleAction::Forward;
        }
        self.decide_request(method, host, path)
    }

    /// What `stage_response` would do right now.
    pub(crate) fn response_action(
        &self,
        id: ExchangeId,
        method: &str,
        host: &str,
        path: &str,
        status: u16,
    ) -> InterceptRuleAction {
        if !self.is_enabled() {
            return InterceptRuleAction::Forward;
        }
        match self.decide_response(method, host, path, status) {
            InterceptRuleAction::Forward if self.intercept_response_for.lock().contains(&id) => {
                InterceptRuleAction::Intercept
            }
            action => action,
        }
    }

    /// Clear the follow-up flag of an exchange that is over.
    pub(crate) fn forget(&self, id: ExchangeId) {
        self.intercept_response_for.lock().remove(&id);
    }

    /// Turn interception on/off. Flipping to `false` auto-forwards every
    /// currently-paused entry (request or response) with its original bytes
    /// so no connection stays hung.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Release);
        if !on {
            // Don't keep a "pause the response when it arrives" flag
            // around for exchanges whose request was paused before the
            // toggle flipped off — the response should just stream.
            self.intercept_response_for.lock().clear();
            let mut guard = self.pending.lock();
            let drained: Vec<_> = guard.drain().collect();
            drop(guard);
            for (id, mut p) in drained {
                if let Some(tx) = p.tx.take() {
                    let _ = tx.send(InterceptDecision::Forward(None));
                    match p.direction {
                        Direction::Request => {
                            let _ = self.events.send(ProxyEvent::RequestReleased {
                                id,
                                action: "forward".into(),
                            });
                        }
                        Direction::Response => {
                            let _ = self.events.send(ProxyEvent::ResponseReleased {
                                id,
                                action: "forward".into(),
                                edited: false,
                            });
                        }
                    }
                }
            }
        }
    }

    /// Park a request and return a oneshot the caller awaits for the UI's
    /// decision. Safe to call when disabled — returns `Forward(None)`. Only an
    /// `Intercept` verdict actually stashes the pending record and waits.
    // Each arg is a distinct part of the staged exchange; a struct would only add indirection.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_request(
        &self,
        id: ExchangeId,
        method: String,
        host: String,
        port: u16,
        path: String,
        tls: bool,
        raw: Bytes,
    ) -> InterceptDecision {
        if !self.is_enabled() {
            return InterceptDecision::Forward(None);
        }
        match self.decide_request(&method, &host, &path) {
            InterceptRuleAction::Forward => return InterceptDecision::Forward(None),
            InterceptRuleAction::Drop => {
                let _ = self.events.send(ProxyEvent::RequestReleased {
                    id,
                    action: "drop".into(),
                });
                return InterceptDecision::Drop;
            }
            InterceptRuleAction::Intercept => {}
        }
        let (tx, rx) = oneshot::channel::<InterceptDecision>();
        {
            let mut guard = self.pending.lock();
            guard.insert(
                id,
                Pending {
                    method: method.clone(),
                    host: host.clone(),
                    port,
                    path: path.clone(),
                    tls,
                    raw: raw.clone(),
                    tx: Some(tx),
                    direction: Direction::Request,
                    status: None,
                },
            );
        }
        // Mark this exchange so the response side pauses too: a user who paused
        // the request almost certainly wants to see what came back. Cleared in
        // `stage_response`, `drop_pending`, or when the toggle flips off.
        {
            let mut g = self.intercept_response_for.lock();
            g.insert(id);
        }
        let _guard = PendingGuard {
            interceptor: self,
            id,
        };
        let _ = self.events.send(ProxyEvent::RequestIntercepted {
            id,
            method,
            host,
            port,
            path,
            tls,
            size: raw.len() as u64,
        });
        match rx.await {
            Ok(d) => d,
            // If the sender was dropped without a decision (e.g. the proxy is
            // shutting down), default to passing through unchanged.
            Err(_) => InterceptDecision::Forward(None),
        }
    }

    /// Backwards-compatible alias for the old `stage()` name.
    // Thin delegating alias; mirrors stage_request's argument list by design.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage(
        &self,
        id: ExchangeId,
        method: String,
        host: String,
        port: u16,
        path: String,
        tls: bool,
        raw: Bytes,
    ) -> InterceptDecision {
        self.stage_request(id, method, host, port, path, tls, raw)
            .await
    }

    /// Park a response. The proxy has already drained the upstream response
    /// into `raw` (head + body). The user gets the chance to edit/drop it
    /// before it's written to the client. Symmetric to `stage_request` —
    /// shares the same pending map and resolution methods.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_response(
        &self,
        id: ExchangeId,
        method: String,
        host: String,
        port: u16,
        path: String,
        tls: bool,
        status: u16,
        raw: Bytes,
    ) -> InterceptDecision {
        if !self.is_enabled() {
            // Don't leak the follow-up flag if the toggle flipped off
            // between request pause and response arrival.
            self.intercept_response_for.lock().remove(&id);
            return InterceptDecision::Forward(None);
        }
        // Was this response's request paused interactively? If so,
        // intercept the response too, regardless of what the rule
        // chain says. `Drop` rules still win because they're an
        // explicit user policy.
        let follow_up_intercept = self.intercept_response_for.lock().remove(&id);
        if !follow_up_intercept {
            match self.decide_response(&method, &host, &path, status) {
                InterceptRuleAction::Forward => return InterceptDecision::Forward(None),
                InterceptRuleAction::Drop => {
                    let _ = self.events.send(ProxyEvent::ResponseReleased {
                        id,
                        action: "drop".into(),
                        edited: false,
                    });
                    return InterceptDecision::Drop;
                }
                InterceptRuleAction::Intercept => {}
            }
        } else {
            // Even on the follow-up path, honour an explicit Drop rule.
            if matches!(
                self.decide_response(&method, &host, &path, status),
                InterceptRuleAction::Drop
            ) {
                let _ = self.events.send(ProxyEvent::ResponseReleased {
                    id,
                    action: "drop".into(),
                    edited: false,
                });
                return InterceptDecision::Drop;
            }
        }
        let (tx, rx) = oneshot::channel::<InterceptDecision>();
        {
            let mut guard = self.pending.lock();
            guard.insert(
                id,
                Pending {
                    method,
                    host,
                    port,
                    path,
                    tls,
                    raw: raw.clone(),
                    tx: Some(tx),
                    direction: Direction::Response,
                    status: Some(status),
                },
            );
        }
        let _guard = PendingGuard {
            interceptor: self,
            id,
        };
        let _ = self.events.send(ProxyEvent::ResponseIntercepted {
            id,
            status,
            size: raw.len() as u64,
        });
        match rx.await {
            Ok(d) => d,
            Err(_) => InterceptDecision::Forward(None),
        }
    }

    /// Paused messages, oldest exchange first.
    pub fn list(&self) -> Vec<InterceptedRequestSummary> {
        let pending = self.pending.lock();
        let mut items: Vec<_> = pending.iter().collect();
        items.sort_by_key(|(id, _)| id.as_uuid());
        items
            .into_iter()
            .map(|(id, p)| InterceptedRequestSummary {
                id: id.to_string(),
                method: p.method.clone(),
                scheme: if p.tls { "https".into() } else { "http".into() },
                host: p.host.clone(),
                port: p.port,
                path: p.path.clone(),
                tls: p.tls,
                size: p.raw.len() as u64,
                direction: dir_str(p.direction).into(),
                status: p.status,
            })
            .collect()
    }

    /// The bytes an edit of a paused message starts from. A compressed or
    /// chunked response is decoded, with its headers updated to match, so it
    /// can be changed and forwarded; everything else is the exact message.
    pub fn editable(&self, id: ExchangeId) -> Option<Bytes> {
        let (raw, direction) = {
            let guard = self.pending.lock();
            let p = guard.get(&id)?;
            (p.raw.clone(), p.direction)
        };
        Some(match direction {
            Direction::Request => raw,
            Direction::Response => artemis_core::decode_http_blob(&raw).0,
        })
    }

    pub fn body(&self, id: ExchangeId) -> Option<InterceptedRequestBody> {
        let editable = self.editable(id)?;
        let (raw, raw_b64) = match std::str::from_utf8(&editable) {
            Ok(text) => (text.to_string(), None),
            Err(_) => (
                String::new(),
                Some(base64::engine::general_purpose::STANDARD.encode(&editable)),
            ),
        };
        let guard = self.pending.lock();
        let p = guard.get(&id)?;
        Some(InterceptedRequestBody {
            raw,
            raw_b64,
            size: p.raw.len() as u64,
            host: p.host.clone(),
            port: p.port,
            scheme: if p.tls { "https".into() } else { "http".into() },
            direction: dir_str(p.direction).into(),
            status: p.status,
        })
    }

    /// Resolve a specific pending item — direction-agnostic. `raw =
    /// Some(bytes)` means the UI edited the message; `None` means "forward
    /// as-is".
    pub fn forward(&self, id: ExchangeId, raw: Option<Bytes>) -> Result<(), ResolveError> {
        let (direction, edited) = {
            let mut p = self
                .pending
                .lock()
                .remove(&id)
                .ok_or(ResolveError::NotFound)?;
            let direction = p.direction;
            let edited = raw.is_some();
            if let Some(tx) = p.tx.take() {
                tx.send(InterceptDecision::Forward(raw))
                    .map_err(|_| ResolveError::SenderGone)?;
            }
            (direction, edited)
        };
        match direction {
            Direction::Request => {
                let _ = self.events.send(ProxyEvent::RequestReleased {
                    id,
                    action: "forward".into(),
                });
            }
            Direction::Response => {
                let _ = self.events.send(ProxyEvent::ResponseReleased {
                    id,
                    action: "forward".into(),
                    edited,
                });
            }
        }
        Ok(())
    }

    pub fn drop_request(&self, id: ExchangeId) -> Result<(), ResolveError> {
        self.drop_pending(id)
    }

    /// Direction-agnostic drop: removes the pending entry, sends `Drop` on
    /// the oneshot, emits the matching `Released` event.
    pub fn drop_pending(&self, id: ExchangeId) -> Result<(), ResolveError> {
        let direction = {
            let mut p = self
                .pending
                .lock()
                .remove(&id)
                .ok_or(ResolveError::NotFound)?;
            let direction = p.direction;
            if let Some(tx) = p.tx.take() {
                tx.send(InterceptDecision::Drop)
                    .map_err(|_| ResolveError::SenderGone)?;
            }
            direction
        };
        match direction {
            Direction::Request => {
                // Dropped request → no upstream contact → no response
                // expected. Clear the follow-up flag so we don't keep
                // a stale id around forever.
                self.intercept_response_for.lock().remove(&id);
                let _ = self.events.send(ProxyEvent::RequestReleased {
                    id,
                    action: "drop".into(),
                });
            }
            Direction::Response => {
                let _ = self.events.send(ProxyEvent::ResponseReleased {
                    id,
                    action: "drop".into(),
                    edited: false,
                });
            }
        }
        Ok(())
    }

    // -------- WebSocket frames --------

    /// Whether per-frame WebSocket intercept is enabled. When off, the pump
    /// skips per-frame staging so high-rate WS apps stay snappy.
    pub fn ws_intercept_enabled(&self) -> bool {
        self.ws_enabled.load(Ordering::Acquire)
    }

    /// Toggle per-frame WebSocket interception. Off by default so high-rate
    /// WS apps aren't slowed by per-frame staging.
    pub fn set_ws_intercept_enabled(&self, on: bool) {
        self.ws_enabled.store(on, Ordering::Release);
        if !on {
            // Drain pending frames; auto-forward them.
            let mut g = self.ws_pending.lock();
            let drained: Vec<_> = g.drain().collect();
            drop(g);
            for (_k, mut p) in drained {
                if let Some(tx) = p.tx.take() {
                    let _ = tx.send(WsDecision::Forward(None));
                }
            }
        }
    }

    /// Stage a single WebSocket frame for UI decision. When intercept is off,
    /// resolves immediately to `Forward(None)`.
    pub async fn stage_ws_frame(
        &self,
        exchange_id: ExchangeId,
        seq: u64,
        direction: FrameDirection,
        payload: Bytes,
    ) -> WsDecision {
        if !self.ws_intercept_enabled() {
            return WsDecision::Forward(None);
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.ws_pending.lock();
            g.insert(
                (exchange_id, seq),
                PendingWsFrame {
                    direction,
                    payload: payload.clone(),
                    tx: Some(tx),
                },
            );
        }
        match rx.await {
            Ok(d) => d,
            Err(_) => WsDecision::Forward(None),
        }
    }

    /// Snapshot of WS frames currently awaiting a UI decision, oldest
    /// connection first.
    pub fn ws_pending_list(&self) -> Vec<PendingWsFrameSummary> {
        let pending = self.ws_pending.lock();
        let mut items: Vec<_> = pending.iter().collect();
        items.sort_by_key(|((id, seq), _)| (id.as_uuid(), *seq));
        items
            .into_iter()
            .map(|((eid, seq), p)| PendingWsFrameSummary {
                exchange_id: eid.to_string(),
                seq: *seq,
                direction: match p.direction {
                    FrameDirection::C2s => "c2s".into(),
                    FrameDirection::S2c => "s2c".into(),
                },
                size: p.payload.len() as u64,
                preview: String::from_utf8_lossy(&p.payload[..std::cmp::min(p.payload.len(), 256)])
                    .to_string(),
            })
            .collect()
    }

    /// Full payload of one paused frame.
    pub fn ws_payload(&self, exchange_id: ExchangeId, seq: u64) -> Option<Bytes> {
        self.ws_pending
            .lock()
            .get(&(exchange_id, seq))
            .map(|p| p.payload.clone())
    }

    pub fn ws_forward(
        &self,
        exchange_id: ExchangeId,
        seq: u64,
        edited: Option<Bytes>,
    ) -> Result<(), ResolveError> {
        let mut p = self
            .ws_pending
            .lock()
            .remove(&(exchange_id, seq))
            .ok_or(ResolveError::NotFound)?;
        if let Some(tx) = p.tx.take() {
            tx.send(WsDecision::Forward(edited))
                .map_err(|_| ResolveError::SenderGone)?;
        }
        Ok(())
    }

    pub fn ws_drop(&self, exchange_id: ExchangeId, seq: u64) -> Result<(), ResolveError> {
        let mut p = self
            .ws_pending
            .lock()
            .remove(&(exchange_id, seq))
            .ok_or(ResolveError::NotFound)?;
        if let Some(tx) = p.tx.take() {
            tx.send(WsDecision::Drop)
                .map_err(|_| ResolveError::SenderGone)?;
        }
        Ok(())
    }
}

/// Make an edited HTTP message ready to forward. A head written with bare LF
/// line endings gets CRLF; one that has any CR is taken as intended. With
/// `fix_length`, `Content-Length` is set to the body's size. The body is never
/// changed.
pub fn prepare_edit(edited: &[u8], fix_length: bool) -> Bytes {
    let head_end = edited
        .windows(2)
        .position(|w| w == b"\n\n")
        .map_or(edited.len(), |p| p + 2);
    let (head, body) = edited.split_at(head_end);
    let mut out = BytesMut::with_capacity(edited.len() + 64);
    if head.contains(&b'\r') {
        out.extend_from_slice(edited);
    } else {
        for line in head.split_inclusive(|b| *b == b'\n') {
            match line.strip_suffix(b"\n") {
                Some(text) => {
                    out.extend_from_slice(text);
                    out.extend_from_slice(b"\r\n");
                }
                None => out.extend_from_slice(line),
            }
        }
        out.extend_from_slice(body);
    }
    if fix_length {
        crate::rewrite::recompute_content_length_if_needed(&mut out);
    }
    out.freeze()
}

/// Takes a paused message off the queue when its client goes away before a
/// decision. A resolved message has already been removed.
struct PendingGuard<'a> {
    interceptor: &'a Interceptor,
    id: ExchangeId,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        let Some(pending) = self.interceptor.pending.lock().remove(&self.id) else {
            return;
        };
        self.interceptor.forget(self.id);
        let (id, action) = (self.id, "drop".to_string());
        let _ = self.interceptor.events.send(match pending.direction {
            Direction::Request => ProxyEvent::RequestReleased { id, action },
            Direction::Response => ProxyEvent::ResponseReleased {
                id,
                action,
                edited: false,
            },
        });
    }
}

/// Decision applied to one WebSocket frame.
#[derive(Debug, Clone)]
pub enum WsDecision {
    /// Forward the frame, optionally with edited payload.
    Forward(Option<Bytes>),
    /// Drop the frame (don't relay it).
    Drop,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingWsFrameSummary {
    pub exchange_id: String,
    pub seq: u64,
    pub direction: String,
    pub size: u64,
    pub preview: String,
}

struct PendingWsFrame {
    direction: FrameDirection,
    payload: Bytes,
    tx: Option<oneshot::Sender<WsDecision>>,
}

fn dir_str(d: Direction) -> &'static str {
    match d {
        Direction::Request => "request",
        Direction::Response => "response",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("no pending intercepted request with that id")]
    NotFound,
    #[error("connection task already exited")]
    SenderGone,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::broadcast;

    fn setup() -> (Interceptor, broadcast::Receiver<ProxyEvent>) {
        let (tx, rx) = broadcast::channel(64);
        (Interceptor::new(tx), rx)
    }

    #[test]
    fn prepared_edits_fix_the_head_and_keep_the_body() {
        let out = prepare_edit(
            b"POST / HTTP/1.1\nContent-Length: 1\n\n\xff\n\r\n\x00",
            true,
        );
        assert_eq!(
            &out[..],
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n\xff\n\r\n\x00"
        );
        let smuggled = b"POST / HTTP/1.1\r\nX: 1\nContent-Length: 1\r\n\r\nabc\n\nd";
        assert_eq!(&prepare_edit(smuggled, false)[..], smuggled);
    }

    #[tokio::test]
    async fn ws_payload_is_complete() {
        let (i, _rx) = setup();
        i.set_ws_intercept_enabled(true);
        let i = Arc::new(i);
        let id = ExchangeId::new();
        let payload = Bytes::from(vec![0xfe; 5000]);
        let staged = tokio::spawn({
            let (i, payload) = (i.clone(), payload.clone());
            async move { i.stage_ws_frame(id, 1, FrameDirection::C2s, payload).await }
        });
        while i.ws_pending_list().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(i.ws_payload(id, 1), Some(payload));
        assert_eq!(i.ws_payload(id, 2), None);
        i.ws_drop(id, 1).unwrap();
        staged.await.unwrap();
    }

    #[tokio::test]
    async fn paused_messages_are_listed_oldest_first() {
        let (i, _rx) = setup();
        i.set_enabled(true);
        let i = Arc::new(i);
        let ids: Vec<_> = (0..20).map(|_| ExchangeId::new()).collect();
        for id in ids.iter().rev().copied() {
            let i = i.clone();
            tokio::spawn(async move {
                let (host, raw) = ("example.com".into(), Bytes::from_static(b"x"));
                i.stage(id, "GET".into(), host, 443, "/".into(), true, raw)
                    .await
            });
        }
        while i.list().len() < ids.len() {
            tokio::task::yield_now().await;
        }
        let listed: Vec<_> = i.list().into_iter().map(|m| m.id).collect();
        let expected: Vec<_> = ids.iter().map(|id| id.to_string()).collect();
        assert_eq!(listed, expected);
    }

    #[tokio::test]
    async fn disabled_passes_through_immediately() {
        let (i, _rx) = setup();
        let id = ExchangeId::new();
        let d = i
            .stage(
                id,
                "GET".into(),
                "example.com".into(),
                443,
                "/".into(),
                true,
                Bytes::from_static(b"hi"),
            )
            .await;
        match d {
            InterceptDecision::Forward(None) => {}
            _ => panic!("expected Forward(None), got {d:?}"),
        }
    }

    #[tokio::test]
    async fn enabled_forward_returns_modified() {
        let (i, _rx) = setup();
        i.set_enabled(true);
        let id = ExchangeId::new();
        let i = std::sync::Arc::new(i);
        let i2 = i.clone();

        let staged = tokio::spawn(async move {
            i2.stage(
                id,
                "GET".into(),
                "example.com".into(),
                443,
                "/".into(),
                true,
                Bytes::from_static(b"original"),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(i.list().len(), 1);
        i.forward(id, Some(Bytes::from_static(b"modified")))
            .unwrap();

        let decision = staged.await.unwrap();
        match decision {
            InterceptDecision::Forward(Some(bytes)) => assert_eq!(&bytes[..], b"modified"),
            other => panic!("expected Forward(Some(_)), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn enabled_drop_returns_drop() {
        let i = std::sync::Arc::new(setup().0);
        i.set_enabled(true);
        let id = ExchangeId::new();
        let i2 = i.clone();
        let fut = tokio::spawn(async move {
            i2.stage(
                id,
                "POST".into(),
                "h".into(),
                80,
                "/p".into(),
                false,
                Bytes::from_static(b"x"),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        i.drop_request(id).unwrap();
        let d = fut.await.unwrap();
        assert!(matches!(d, InterceptDecision::Drop));
    }

    fn rule(
        action: InterceptRuleAction,
        method: Option<&str>,
        host: Option<&str>,
        path: Option<&str>,
    ) -> InterceptRule {
        InterceptRule {
            action,
            method: method.map(Into::into),
            host_contains: host.map(Into::into),
            path_contains: path.map(Into::into),
            direction: RuleDirection::Request,
            status_min: None,
            status_max: None,
        }
    }

    #[tokio::test]
    async fn rule_auto_forward_skips_pending_list() {
        let i = std::sync::Arc::new(setup().0);
        i.set_enabled(true);
        i.set_rules(vec![rule(
            InterceptRuleAction::Forward,
            None,
            Some("googleapis.com"),
            None,
        )]);

        // Matching host → auto-forward, never paused.
        let d = i
            .stage(
                ExchangeId::new(),
                "GET".into(),
                "fonts.googleapis.com".into(),
                443,
                "/css".into(),
                true,
                Bytes::from_static(b"x"),
            )
            .await;
        assert!(matches!(d, InterceptDecision::Forward(None)));
        assert!(
            i.list().is_empty(),
            "auto-forwarded request shouldn't stage"
        );
    }

    #[tokio::test]
    async fn rule_order_first_match_wins() {
        let i = std::sync::Arc::new(setup().0);
        i.set_enabled(true);
        // Rule #1: intercept POSTs even to googleapis (more specific, listed first).
        // Rule #2: forward everything on googleapis.
        i.set_rules(vec![
            rule(
                InterceptRuleAction::Intercept,
                Some("POST"),
                Some("googleapis.com"),
                None,
            ),
            rule(
                InterceptRuleAction::Forward,
                None,
                Some("googleapis.com"),
                None,
            ),
        ]);

        // A GET matches the second rule → auto-forward.
        let d1 = i
            .stage(
                ExchangeId::new(),
                "GET".into(),
                "fonts.googleapis.com".into(),
                443,
                "/x".into(),
                true,
                Bytes::from_static(b"x"),
            )
            .await;
        assert!(matches!(d1, InterceptDecision::Forward(None)));

        // A POST matches the FIRST rule → intercept (we spawn it and resolve).
        let i2 = i.clone();
        let id = ExchangeId::new();
        let task = tokio::spawn(async move {
            i2.stage(
                id,
                "POST".into(),
                "fonts.googleapis.com".into(),
                443,
                "/track".into(),
                true,
                Bytes::from_static(b"y"),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(i.list().len(), 1, "POST should have been intercepted");
        i.forward(id, None).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn rule_auto_drop_returns_drop_without_queuing() {
        let i = std::sync::Arc::new(setup().0);
        i.set_enabled(true);
        i.set_rules(vec![rule(
            InterceptRuleAction::Drop,
            None,
            Some("analytics.example.com"),
            None,
        )]);
        let d = i
            .stage(
                ExchangeId::new(),
                "POST".into(),
                "analytics.example.com".into(),
                443,
                "/beacon".into(),
                true,
                Bytes::from_static(b"x"),
            )
            .await;
        assert!(matches!(d, InterceptDecision::Drop));
        assert!(
            i.list().is_empty(),
            "auto-drop shouldn't queue a pending request"
        );
    }

    #[tokio::test]
    async fn default_forward_skips_all_with_no_matching_rule() {
        let i = std::sync::Arc::new(setup().0);
        i.set_enabled(true);
        i.set_default_action(InterceptRuleAction::Forward);
        // Only intercept logins.
        i.set_rules(vec![rule(
            InterceptRuleAction::Intercept,
            None,
            None,
            Some("/login"),
        )]);

        // /search doesn't match → default (forward).
        let d = i
            .stage(
                ExchangeId::new(),
                "GET".into(),
                "example.com".into(),
                443,
                "/search".into(),
                true,
                Bytes::from_static(b"x"),
            )
            .await;
        assert!(matches!(d, InterceptDecision::Forward(None)));
        assert!(i.list().is_empty());
    }

    #[tokio::test]
    async fn disable_flushes_pending() {
        let i = std::sync::Arc::new(setup().0);
        i.set_enabled(true);
        let id = ExchangeId::new();
        let i2 = i.clone();
        let fut = tokio::spawn(async move {
            i2.stage(
                id,
                "GET".into(),
                "h".into(),
                80,
                "/".into(),
                false,
                Bytes::from_static(b"x"),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        i.set_enabled(false);
        let d = fut.await.unwrap();
        assert!(matches!(d, InterceptDecision::Forward(None)));
        assert!(i.list().is_empty());
    }
}

//! State shared by the HTTP/1 and HTTP/2 forwarders: where a connection goes,
//! and what one exchange sent and received, for history and events.

use crate::http1::{Capture, Head};
use crate::interceptor::Interceptor;
use crate::rewrite::RewriteCtx;
use anyhow::{anyhow, Result};
use artemis_core::{ExchangeId, ProxyEvent};
use artemis_history::{IngestHandle, IngestRecord, WsFrameStore};
use artemis_scope::ScopeGuard;
use bytes::Bytes;
use parking_lot::Mutex;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

/// Largest response held in memory for editing, and the most of one kept in
/// history. Longer responses stream to the client in full.
pub(crate) const MAX_RESPONSE_BUFFER: usize = 8 * 1024 * 1024;

/// The same limit for requests. Higher, so recorded uploads can be replayed.
pub(crate) const MAX_REQUEST_BUFFER: usize = 64 * 1024 * 1024;

/// How long a server may take to start its response once the request stops
/// making progress.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct Shared {
    pub scope: Arc<ScopeGuard>,
    pub ingest: IngestHandle,
    pub interceptor: Arc<Interceptor>,
    pub ws_frames: Option<Arc<WsFrameStore>>,
    pub events: broadcast::Sender<ProxyEvent>,
}

/// The server a connection goes to.
#[derive(Clone, Debug)]
pub struct Target {
    pub tls: bool,
    /// Host to dial. IPv6 literals are bracketed, as in a URL.
    pub host: String,
    pub port: u16,
    /// Name offered in the TLS handshake: the client's SNI, else `host`.
    pub server_name: String,
}

impl Target {
    pub fn new(tls: bool, host: String, port: u16) -> Self {
        Self {
            tls,
            server_name: host.clone(),
            host,
            port,
        }
    }

    pub fn scheme(&self) -> &'static str {
        if self.tls {
            "https"
        } else {
            "http"
        }
    }

    pub fn authority(&self) -> String {
        match (self.tls, self.port) {
            (true, 443) | (false, 80) => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        }
    }

    /// Scope check for one request. A client can name a different host in its
    /// TLS handshake than it connects to; both must be in scope.
    pub fn in_scope(&self, scope: &ScopeGuard, request_target: &str) -> bool {
        let check = |host: &str| scope.is_in_scope(self.scheme(), host, self.port, request_target);
        check(&self.host) && (self.server_name == self.host || check(&self.server_name))
    }
}

/// `[::1]` is how URLs write the address `::1`.
pub(crate) fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Reduce an absolute-form request target to its path and query.
pub(crate) fn origin_path(target: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        if let Ok(u) = url::Url::parse(target) {
            return u[url::Position::BeforePath..url::Position::AfterQuery].to_string();
        }
    }
    target.to_string()
}

#[derive(Default)]
struct Log {
    request: Capture,
    status: Option<u16>,
    response: Capture,
    done: bool,
}

/// One request and its response. Unless it was finished explicitly, dropping
/// it records what had been sent so far: the client cancelled.
pub(crate) struct Exchange {
    pub id: ExchangeId,
    pub shared: Shared,
    pub target: Target,
    pub method: String,
    pub path: String,
    /// In scope. Other requests on an intercepted connection pass through
    /// unchanged and leave no trace.
    pub recorded: bool,
    h2: bool,
    started: Instant,
    log: Mutex<Log>,
}

impl Exchange {
    pub fn start(
        shared: &Shared,
        target: &Target,
        method: &str,
        path: String,
        recorded: bool,
        h2: bool,
    ) -> Self {
        let ex = Self {
            id: ExchangeId::new(),
            shared: shared.clone(),
            target: target.clone(),
            method: method.to_string(),
            path,
            recorded,
            h2,
            started: Instant::now(),
            log: Mutex::default(),
        };
        ex.emit(ProxyEvent::ExchangeStart {
            id: ex.id,
            method: ex.method.clone(),
            host: target.host.clone(),
            port: target.port,
            path: ex.path.clone(),
            tls: target.tls,
        });
        ex
    }

    pub fn emit(&self, event: ProxyEvent) {
        if self.recorded {
            let _ = self.shared.events.send(event);
        }
    }

    pub fn rewrite_ctx(&self, status: Option<u16>) -> RewriteCtx<'_> {
        RewriteCtx {
            method: &self.method,
            host: &self.target.host,
            path: &self.path,
            status,
        }
    }

    /// Log request bytes as sent to the server.
    pub fn request(&self, data: &[u8]) {
        let cap = if self.recorded { MAX_REQUEST_BUFFER } else { 0 };
        self.log.lock().request.push(data, cap);
    }

    /// Log response bytes as sent to the client.
    pub fn response(&self, data: &[u8]) {
        let cap = if self.recorded {
            MAX_RESPONSE_BUFFER
        } else {
            0
        };
        self.log.lock().response.push(data, cap);
    }

    pub fn response_started(&self, status: u16) {
        self.log.lock().status = Some(status);
    }

    pub fn is_responding(&self) -> bool {
        self.log.lock().status.is_some()
    }

    /// Wait for a response to begin, for as long as the request makes progress.
    pub async fn response_within<T>(&self, response: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::pin!(response);
        let mut sent = self.log.lock().request.total;
        loop {
            if let Ok(result) = tokio::time::timeout(RESPONSE_TIMEOUT, &mut response).await {
                return result;
            }
            let now = self.log.lock().request.total;
            if now == sent {
                return Err(anyhow!(
                    "no response after {} seconds",
                    RESPONSE_TIMEOUT.as_secs()
                ));
            }
            sent = now;
        }
    }

    pub fn complete(&self) {
        self.save(None, None);
    }

    /// The response stopped before its end.
    pub fn cut_short(&self, err: &anyhow::Error) {
        self.save(None, Some(format!("response ended early: {err}")));
    }

    /// No response to pass on. Returns the 502 to send instead, which is also
    /// what history shows.
    pub fn fail(&self, err: &anyhow::Error) -> Bytes {
        let body = format!("Artemis: forwarding failed: {err:#}\n");
        let reply = Bytes::from(format!(
            "HTTP/1.1 502 Bad Gateway\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            body.len(),
        ));
        self.save(Some(&reply), Some(format!("forward failed: {err:#}")));
        reply
    }

    /// The operator dropped the request; it was never sent.
    pub fn request_dropped(&self) {
        self.log.lock().done = true;
        self.emit(ProxyEvent::ExchangeError {
            id: self.id,
            message: "dropped by interceptor".into(),
        });
    }

    /// Record a WebSocket handshake now, so it shows while the socket is open.
    pub fn upgraded(&self, response_head: &Bytes) {
        self.response_started(101);
        self.response(response_head);
        let mut log = self.log.lock();
        log.done = true;
        self.submit(&mut log, Some(101), response_head.clone());
    }

    /// Tell listeners the exchange is over.
    pub fn announce_complete(&self) {
        let log = self.log.lock();
        self.emit(ProxyEvent::ExchangeComplete {
            id: self.id,
            status: log.status.unwrap_or(0),
            latency_ms: self.elapsed_ms(),
            request_bytes: log.request.total,
            response_bytes: log.response.total,
        });
    }

    fn save(&self, reply: Option<&Bytes>, error: Option<String>) {
        {
            let mut log = self.log.lock();
            if std::mem::replace(&mut log.done, true) {
                return;
            }
            let response = match reply {
                Some(reply) => reply.clone(),
                None => std::mem::take(&mut log.response.kept).freeze(),
            };
            let status = if reply.is_some() {
                Some(502)
            } else {
                log.status
            };
            self.submit(&mut log, status, response);
        }
        match error {
            Some(message) => self.emit(ProxyEvent::ExchangeError {
                id: self.id,
                message,
            }),
            None => self.announce_complete(),
        }
    }

    fn submit(&self, log: &mut Log, status_code: Option<u16>, response_body: Bytes) {
        if !self.recorded {
            return;
        }
        // History lists what was sent, after edits and rewrites.
        let request_body = std::mem::take(&mut log.request.kept).freeze();
        let (method, path) = match Head::request(&request_body) {
            Ok(head) => (head.method, origin_path(&head.target)),
            Err(_) => (self.method.clone(), self.path.clone()),
        };
        let protocol = if self.h2 { "h2" } else { "http/1.1" };
        let record = IngestRecord {
            id: self.id,
            ts: time::OffsetDateTime::now_utc(),
            method,
            scheme: self.target.scheme().into(),
            host: self.target.host.clone(),
            port: self.target.port,
            path,
            request_body,
            status_code,
            response_body,
            latency_ms: Some(self.elapsed_ms()),
            tool_source: "proxy".into(),
            protocol: protocol.into(),
            alpn: self.target.tls.then(|| protocol.into()),
        };
        if let Err(e) = self.shared.ingest.submit(record) {
            tracing::warn!(error = %e, "ingest submit failed");
        }
    }

    fn elapsed_ms(&self) -> u32 {
        self.started.elapsed().as_millis().min(u32::MAX as u128) as u32
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.shared.interceptor.forget(self.id);
        let log = self.log.get_mut();
        if log.done {
            return;
        }
        let (sent, responding) = (log.request.total > 0, log.status.is_some());
        let message = "cancelled by the client".to_string();
        if responding {
            self.save(None, None);
        } else if sent {
            self.save(None, Some(message));
        } else {
            self.emit(ProxyEvent::ExchangeError {
                id: self.id,
                message,
            });
        }
    }
}

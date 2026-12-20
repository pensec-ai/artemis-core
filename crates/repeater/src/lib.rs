//! Per-tab manual request re-sender. Each tab holds a raw HTTP/1.1 request
//! template plus its destination (scheme / host / port), re-sent via the shared
//! [`SendEngine`]. The raw-bytes buffer is the ground truth.

pub mod ws;
pub use ws::{ws_replay, WsOpcode, WsOutFrame, WsReplay};

use anyhow::Result;
use artemis_core::{ExchangeId, SessionId, ToolSource};
use artemis_history::{decode_http_blob, IngestHandle, IngestRecord};
use artemis_sendengine::{SendEngine, SendRequest, SendResponse};
use base64::Engine as _;
use bytes::Bytes;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct RepeaterTabSummary {
    pub id: String,
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub history_len: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepeaterTabDetail {
    pub id: String,
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// The request as text; empty when `raw_b64` is set.
    pub raw: String,
    /// The exact bytes of a request that is not valid UTF-8.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepeaterSendResult {
    pub exchange_id: String,
    pub status: u16,
    pub latency_ms: u32,
    pub response_size: u64,
    /// Decoded (content-encoding-stripped) response bytes as a UTF-8-lossy
    /// string, so the UI never has to wait on the ingest batcher before
    /// displaying the reply.
    pub response: String,
    pub response_truncated: bool,
}

struct Tab {
    label: String,
    raw_template: Bytes,
    scheme: String,
    host: String,
    port: u16,
    history: Vec<(Bytes, Option<SendResponse>)>,
}

pub struct Repeater {
    engine: SendEngine,
    ingest: IngestHandle,
    tabs: Mutex<HashMap<SessionId, Tab>>,
}

impl Repeater {
    pub fn new(engine: SendEngine, ingest: IngestHandle) -> Self {
        Self {
            engine,
            ingest,
            tabs: Mutex::new(HashMap::new()),
        }
    }

    pub fn create_tab(
        &self,
        label: String,
        scheme: String,
        host: String,
        port: u16,
        raw: Bytes,
    ) -> SessionId {
        let id = SessionId::new();
        let tab = Tab {
            label,
            raw_template: raw,
            scheme,
            host,
            port,
            history: Vec::new(),
        };
        self.tabs.lock().insert(id, tab);
        id
    }

    pub fn list_tabs(&self) -> Vec<RepeaterTabSummary> {
        let mut tabs: Vec<_> = self
            .tabs
            .lock()
            .iter()
            .map(|(id, t)| RepeaterTabSummary {
                id: id.to_string(),
                label: t.label.clone(),
                scheme: t.scheme.clone(),
                host: t.host.clone(),
                port: t.port,
                history_len: t.history.len(),
            })
            .collect();
        // Ids are time-ordered, so tabs keep the order they were opened in.
        tabs.sort_by(|a, b| a.id.cmp(&b.id));
        tabs
    }

    pub fn get_template(&self, id: SessionId) -> Option<(String, u16, Bytes)> {
        self.tabs
            .lock()
            .get(&id)
            .map(|t| (t.host.clone(), t.port, t.raw_template.clone()))
    }

    pub fn get_detail(&self, id: SessionId) -> Option<RepeaterTabDetail> {
        self.tabs.lock().get(&id).map(|t| {
            let (raw, raw_b64) = match std::str::from_utf8(&t.raw_template) {
                Ok(text) => (text.to_string(), None),
                Err(_) => (
                    String::new(),
                    Some(base64::engine::general_purpose::STANDARD.encode(&t.raw_template)),
                ),
            };
            RepeaterTabDetail {
                id: id.to_string(),
                label: t.label.clone(),
                scheme: t.scheme.clone(),
                host: t.host.clone(),
                port: t.port,
                raw,
                raw_b64,
            }
        })
    }

    /// Update the stored raw template so that subsequent `send` calls use the
    /// most recent edit as the default. Returns `Err` if the tab is gone.
    pub fn update_template(&self, id: SessionId, raw: Bytes) -> Result<()> {
        let mut tabs = self.tabs.lock();
        let tab = tabs
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("no such repeater tab"))?;
        tab.raw_template = raw;
        Ok(())
    }

    pub async fn send(
        &self,
        id: SessionId,
        raw: Option<Bytes>,
        timeout: Duration,
    ) -> Result<RepeaterSendResult> {
        let (scheme, host, port, body) = {
            let mut tabs = self.tabs.lock();
            let tab = tabs
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("no such repeater tab"))?;
            let body = match raw {
                Some(b) => {
                    tab.raw_template = b.clone();
                    b
                }
                None => tab.raw_template.clone(),
            };
            (tab.scheme.clone(), tab.host.clone(), tab.port, body)
        };
        let req = SendRequest {
            scheme: scheme.clone(),
            host: host.clone(),
            port,
            raw: body.clone(),
            timeout,
            source: ToolSource::Repeater { session: id },
            session_rule: None,
        };
        let resp = self.engine.send(req).await?;
        let exchange_id = ExchangeId::new();
        // Path is best-effort for the summary log.
        let path = peek_path(&body).unwrap_or_else(|| "/".into());
        let method = peek_method(&body).unwrap_or_else(|| "GET".into());
        let _ = self.ingest.submit(IngestRecord {
            id: exchange_id,
            ts: time::OffsetDateTime::now_utc(),
            method,
            scheme,
            host,
            port,
            path,
            request_body: body,
            status_code: Some(resp.status),
            response_body: resp.raw.clone(),
            latency_ms: Some(resp.latency_ms),
            tool_source: format!("repeater:{}", id),
            ..Default::default()
        });
        // Keep an in-memory tab history copy too.
        if let Some(tab) = self.tabs.lock().get_mut(&id) {
            tab.history
                .push((tab.raw_template.clone(), Some(resp.clone())));
        }
        let raw_size = resp.raw.len() as u64;
        let (decoded, _) = decode_http_blob(&resp.raw);
        const BODY_LIMIT: usize = 256 * 1024;
        let truncated = decoded.len() > BODY_LIMIT;
        let slice = decoded.slice(..std::cmp::min(decoded.len(), BODY_LIMIT));
        let response = String::from_utf8_lossy(&slice).to_string();
        Ok(RepeaterSendResult {
            exchange_id: exchange_id.to_string(),
            status: resp.status,
            latency_ms: resp.latency_ms,
            response_size: raw_size,
            response,
            response_truncated: truncated,
        })
    }

    /// Remove a tab. No-op if the tab doesn't exist.
    pub fn close_tab(&self, id: SessionId) -> bool {
        self.tabs.lock().remove(&id).is_some()
    }

    /// Rename a tab. Returns `Err` if the tab doesn't exist.
    pub fn rename(&self, id: SessionId, label: String) -> Result<()> {
        let mut tabs = self.tabs.lock();
        let tab = tabs
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("no such repeater tab"))?;
        tab.label = label;
        Ok(())
    }

    /// Update the request metadata (scheme / host / port) for a tab. The raw
    /// template is left alone — only the wire destination + url scheme change.
    pub fn update_target(
        &self,
        id: SessionId,
        scheme: String,
        host: String,
        port: u16,
    ) -> Result<()> {
        let mut tabs = self.tabs.lock();
        let tab = tabs
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("no such repeater tab"))?;
        tab.scheme = scheme;
        tab.host = host;
        tab.port = port;
        Ok(())
    }
}

fn peek_path(buf: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(buf).ok()?;
    req.path.map(|s| s.to_string())
}

fn peek_method(buf: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(buf).ok()?;
    req.method.map(|s| s.to_string())
}

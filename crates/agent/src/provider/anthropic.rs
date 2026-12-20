//! Anthropic Messages API provider: builds the `/v1/messages` request from an
//! [`AgentRequest`] and parses the SSE stream into [`ProviderEvent`]s.

use std::sync::Arc;

use async_trait::async_trait;
use futures::stream::{BoxStream, StreamExt};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use super::config::Secret;
use super::egress::{resolve_and_pin, validate_egress};
use super::{
    AgentRequest, Capabilities, ContentBlock, EgressGuard, LlmProvider, Message, ProviderError,
    ProviderEvent, Role, StopReason, ToolChoice, UsageReport,
};

const API_BASE: &str = "https://api.anthropic.com/v1/messages";
const API_VERSION: &str = "2023-06-01";

pub struct AnthropicProvider {
    api_key: Secret,
    client: reqwest::Client,
    base_url: url::Url,
    egress: Arc<EgressGuard>,
    /// Hosted Anthropic is never a local model, so this is always `false`; it
    /// exists so the shared egress helpers read the same way across providers.
    allow_local: bool,
}

impl AnthropicProvider {
    /// Build an Anthropic provider. The HTTP client is pinned to a validated
    /// IP at construction (SSRF guard), and a dangerous `base_url` is rejected
    /// here. `base_url` defaults to the hosted Messages endpoint.
    pub fn new(
        api_key: Secret,
        base_url: Option<String>,
        egress: Arc<EgressGuard>,
    ) -> Result<Self, ProviderError> {
        let base_url = match base_url {
            Some(b) => url::Url::parse(&b).map_err(|_| ProviderError::NotConfigured)?,
            None => url::Url::parse(API_BASE).expect("API_BASE is a valid url"),
        };
        // Hosted Anthropic is never a local model (a loopback base_url is only
        // valid for an explicit OpenAI-compat local provider).
        let allow_local = false;
        let client = build_client(&base_url, allow_local)?;
        Ok(AnthropicProvider {
            api_key,
            client,
            base_url,
            egress,
            allow_local,
        })
    }

    /// Access the egress guard (airgap toggle) — mirrors `OpenAiProvider`.
    pub fn egress(&self) -> &Arc<EgressGuard> {
        &self.egress
    }
}

/// Build the HTTP client. Three security-relevant behaviours:
///
/// * **Pinning** — the base_url host is resolved and validated against the SSRF
///   denylist at construction, then the client is pinned to that IP with
///   `.resolve(host, addr)` so DNS cannot rebind to an internal address between
///   validation and connect. A blocked literal (e.g. `169.254.169.254`) is
///   rejected here.
/// * **No redirects** — `redirect::Policy::none()`, so a `302` to a loopback /
///   metadata URL is never followed (it would bypass the airgap/SSRF gate).
/// * **CA bundle** — additionally trusts a CA named by `SSL_CERT_FILE` on top
///   of the built-in roots, so the Copilot works behind a TLS-intercepting
///   pentest proxy. In an ordinary environment the var is unset (no-op).
fn build_client(base: &url::Url, allow_local: bool) -> Result<reqwest::Client, ProviderError> {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some((host, addr)) = resolve_and_pin(base, allow_local)? {
        builder = builder.resolve(&host, addr);
    }
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if let Ok(pem) = std::fs::read(&path) {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&pem) {
                for c in certs {
                    builder = builder.add_root_certificate(c);
                }
            }
        }
    }
    Ok(builder.build().unwrap_or_else(|_| reqwest::Client::new()))
}

/// Anthropic requires tool names to match `^[a-zA-Z0-9_-]{1,128}$` — no
/// dots. Our bus names are dotted (`proxy.list_requests`), so we map
/// `.`→`-` on the way out and `-`→`.` on the way back. Our tool names
/// never contain a literal `-`, so this is a clean round-trip. (If a tool
/// ever needs a hyphen, switch to a reserved multi-char escape.)
fn anthropic_tool_name(canonical: &str) -> String {
    canonical.replace('.', "-")
}

/// Inverse of [`anthropic_tool_name`].
pub(crate) fn canonical_tool_name(wire: &str) -> String {
    wire.replace('-', ".")
}

/// Build the JSON body for `/v1/messages`. Public for the wire-shape test.
pub fn build_body(req: &AgentRequest, stream: bool) -> Value {
    let messages: Vec<Value> = req.messages.iter().map(message_to_json).collect();

    let mut body = json!({
        "model": req.model,
        "max_tokens": req.max_tokens,
        "temperature": req.temperature,
        "stream": stream,
        "messages": messages,
    });

    if let Some(sys) = &req.system {
        body["system"] = json!(sys);
    }
    if !req.tools.is_empty() {
        body["tools"] = json!(req
            .tools
            .iter()
            .map(|t| json!({
                "name": anthropic_tool_name(&t.name),
                "description": t.description,
                "input_schema": t.input_schema,
            }))
            .collect::<Vec<_>>());
        body["tool_choice"] = match req.tool_choice {
            ToolChoice::Auto => json!({"type": "auto"}),
            ToolChoice::Required => json!({"type": "any"}),
            ToolChoice::None => json!({"type": "none"}),
        };
    }
    if let Some(think) = &req.thinking {
        body["thinking"] = json!({
            "type": "enabled",
            "budget_tokens": think.budget_tokens,
        });
    }
    body
}

fn message_to_json(m: &Message) -> Value {
    let role = match m.role {
        // Anthropic has only user/assistant roles; tool results ride inside
        // a user message as tool_result content blocks.
        Role::User | Role::Tool => "user",
        Role::Assistant => "assistant",
    };
    let content: Vec<Value> = m.content.iter().map(content_to_json).collect();
    json!({ "role": role, "content": content })
}

fn content_to_json(c: &ContentBlock) -> Value {
    match c {
        ContentBlock::Text { text: t } => json!({"type": "text", "text": t}),
        ContentBlock::ToolUse { id, name, input } => {
            // Re-encode to the wire name so it matches the tool definition.
            json!({"type": "tool_use", "id": id, "name": anthropic_tool_name(name), "input": input})
        }
        ContentBlock::ToolResult {
            tool_use_id,
            text,
            is_error,
        } => json!({
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "content": text,
            "is_error": is_error,
        }),
        ContentBlock::UntrustedText { source, text } => json!({
            "type": "text",
            "text": crate::context::wrap_untrusted(source, text),
        }),
    }
}

/// Parse one SSE `data:` payload into zero-or-more provider events. Public
/// for the wire test. Returns `None` for events we ignore
/// (`message_start`, `ping`, `content_block_start` for text, …).
pub fn parse_sse_data(data: &str) -> Option<ProviderEvent> {
    let v: Value = serde_json::from_str(data).ok()?;
    let ty = v.get("type")?.as_str()?;
    match ty {
        "content_block_start" => {
            let block = v.get("content_block")?;
            match block.get("type")?.as_str()? {
                "tool_use" => Some(ProviderEvent::ToolUseStart {
                    id: block.get("id")?.as_str()?.to_string(),
                    name: block.get("name")?.as_str()?.to_string(),
                }),
                _ => None,
            }
        }
        "content_block_delta" => {
            let delta = v.get("delta")?;
            match delta.get("type")?.as_str()? {
                "text_delta" => Some(ProviderEvent::Text(
                    delta.get("text")?.as_str()?.to_string(),
                )),
                "input_json_delta" => Some(ProviderEvent::ToolUseDelta {
                    id: v.get("index").map(|i| i.to_string()).unwrap_or_default(),
                    json_delta: delta.get("partial_json")?.as_str()?.to_string(),
                }),
                "thinking_delta" => Some(ProviderEvent::ThinkingDelta(
                    delta.get("thinking")?.as_str()?.to_string(),
                )),
                _ => None,
            }
        }
        "message_delta" => {
            let stop = v
                .get("delta")
                .and_then(|d| d.get("stop_reason"))?
                .as_str()?;
            let usage = v.get("usage").map(|u| UsageReport {
                input_tokens: u.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                output_tokens: u.get("output_tokens").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                ..Default::default()
            });
            // Prefer surfacing the stop reason; usage is folded in separately
            // on the full stream. Here we map stop_reason → StopReason.
            let _ = usage;
            Some(ProviderEvent::Stop(map_stop_reason(stop)))
        }
        _ => None,
    }
}

fn map_stop_reason(s: &str) -> StopReason {
    match s {
        "end_turn" => StopReason::EndTurn,
        "max_tokens" => StopReason::MaxTokens,
        "tool_use" => StopReason::ToolUse,
        "stop_sequence" => StopReason::StopSequence,
        _ => StopReason::EndTurn,
    }
}

/// Stateful SSE decoder. Anthropic streams a tool call as
/// `content_block_start(tool_use)` → N × `content_block_delta(input_json_delta)`
/// → `content_block_stop`; the arguments arrive only as the concatenation of
/// the `partial_json` deltas. `parse_sse_data` (stateless) can't assemble
/// that, so the real stream uses this decoder, which tracks the open block
/// and emits a `ToolUseEnd` with the fully-parsed input on
/// `content_block_stop`.
#[derive(Default)]
pub struct SseDecoder {
    /// (id, name, accumulated partial_json) for the currently-open tool_use
    /// block, if any.
    cur_tool: Option<(String, String, String)>,
    input_tokens: u32,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one SSE `data:` payload; return zero-or-more events.
    pub fn push(&mut self, data: &str) -> Vec<ProviderEvent> {
        let v: serde_json::Value = match serde_json::from_str(data) {
            Ok(v) => v,
            Err(_) => return vec![],
        };
        let ty = match v.get("type").and_then(|t| t.as_str()) {
            Some(t) => t,
            None => return vec![],
        };
        match ty {
            "message_start" => {
                if let Some(u) = v.get("message").and_then(|m| m.get("usage")) {
                    self.input_tokens =
                        u.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                }
                vec![]
            }
            "content_block_start" => {
                if let Some(block) = v.get("content_block") {
                    if block.get("type").and_then(|t| t.as_str()) == Some("tool_use") {
                        let id = block
                            .get("id")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let name = canonical_tool_name(
                            block
                                .get("name")
                                .and_then(|x| x.as_str())
                                .unwrap_or_default(),
                        );
                        self.cur_tool = Some((id.clone(), name.clone(), String::new()));
                        return vec![ProviderEvent::ToolUseStart { id, name }];
                    }
                }
                vec![]
            }
            "content_block_delta" => {
                let delta = match v.get("delta") {
                    Some(d) => d,
                    None => return vec![],
                };
                match delta.get("type").and_then(|t| t.as_str()) {
                    Some("text_delta") => delta
                        .get("text")
                        .and_then(|x| x.as_str())
                        .map(|t| vec![ProviderEvent::Text(t.to_string())])
                        .unwrap_or_default(),
                    Some("input_json_delta") => {
                        let piece = delta
                            .get("partial_json")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default();
                        if let Some((id, _, buf)) = self.cur_tool.as_mut() {
                            buf.push_str(piece);
                            return vec![ProviderEvent::ToolUseDelta {
                                id: id.clone(),
                                json_delta: piece.to_string(),
                            }];
                        }
                        vec![]
                    }
                    Some("thinking_delta") => delta
                        .get("thinking")
                        .and_then(|x| x.as_str())
                        .map(|t| vec![ProviderEvent::ThinkingDelta(t.to_string())])
                        .unwrap_or_default(),
                    _ => vec![],
                }
            }
            "content_block_stop" => {
                if let Some((id, _name, buf)) = self.cur_tool.take() {
                    let input: serde_json::Value = if buf.trim().is_empty() {
                        serde_json::json!({})
                    } else {
                        serde_json::from_str(&buf).unwrap_or_else(|_| serde_json::json!({}))
                    };
                    return vec![ProviderEvent::ToolUseEnd {
                        id,
                        full_input: input,
                    }];
                }
                vec![]
            }
            "message_delta" => {
                let mut out = Vec::new();
                let output_tokens = v
                    .get("usage")
                    .and_then(|u| u.get("output_tokens"))
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0) as u32;
                out.push(ProviderEvent::Usage(UsageReport {
                    input_tokens: self.input_tokens,
                    output_tokens,
                    ..Default::default()
                }));
                if let Some(stop) = v
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(|s| s.as_str())
                {
                    out.push(ProviderEvent::Stop(map_stop_reason(stop)));
                }
                out
            }
            _ => vec![],
        }
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn id(&self) -> &str {
        "anthropic"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            native_tool_use: true,
            prompt_caching: true,
            max_input_tokens: 200_000,
            max_output_tokens: 8_192,
            supports_system: true,
            supports_streaming: true,
            supports_thinking: true,
        }
    }

    async fn stream(
        &self,
        req: AgentRequest,
        cancel: CancellationToken,
    ) -> Result<BoxStream<'static, ProviderEvent>, ProviderError> {
        // Airgap + SSRF gate before any network touch (airgap re-checked live).
        validate_egress(&self.egress, &self.base_url, self.allow_local)?;

        let body = build_body(&req, true);
        let resp = self
            .client
            .post(self.base_url.clone())
            .header("x-api-key", self.api_key.expose())
            .header("anthropic-version", API_VERSION)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderError::Request(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(match status.as_u16() {
                401 | 403 => ProviderError::Auth(text),
                429 => ProviderError::RateLimited(text),
                _ => ProviderError::Request(format!("{status}: {text}")),
            });
        }

        // Turn the byte stream into an SSE-line event stream. We accumulate
        // bytes, split on newlines, and parse any `data:` line.
        let byte_stream = resp.bytes_stream();
        let s = async_stream::stream! {
            let mut buf = String::new();
            let mut decoder = SseDecoder::new();
            futures::pin_mut!(byte_stream);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        yield ProviderEvent::Error(ProviderError::Cancelled);
                        break;
                    }
                    chunk = byte_stream.next() => {
                        match chunk {
                            Some(Ok(bytes)) => {
                                buf.push_str(&String::from_utf8_lossy(&bytes));
                                while let Some(nl) = buf.find('\n') {
                                    let line = buf[..nl].trim().to_string();
                                    buf.drain(..=nl);
                                    if let Some(data) = line.strip_prefix("data:") {
                                        let data = data.trim();
                                        if data == "[DONE]" { continue; }
                                        for ev in decoder.push(data) {
                                            yield ev;
                                        }
                                    }
                                }
                            }
                            Some(Err(e)) => {
                                yield ProviderEvent::Error(ProviderError::Request(e.to_string()));
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
        };
        Ok(s.boxed())
    }

    async fn smoke(&self, model: &str) -> Result<(), ProviderError> {
        validate_egress(&self.egress, &self.base_url, self.allow_local)?;
        let body = json!({
            "model": model,
            "max_tokens": 1,
            "messages": [{"role": "user", "content": "ping"}],
        });
        let resp = self
            .client
            .post(self.base_url.clone())
            .header("x-api-key", self.api_key.expose())
            .header("anthropic-version", API_VERSION)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderError::Request(e.to_string()))?;
        if resp.status().is_success() {
            Ok(())
        } else if resp.status().as_u16() == 401 {
            Err(ProviderError::Auth("invalid api key".into()))
        } else {
            Err(ProviderError::Request(resp.status().to_string()))
        }
    }

    /// Anthropic has no public, key-scoped model-list endpoint that is
    /// stable across SDK versions, so we return a curated static list of
    /// the currently-recommended models.
    async fn list_models(&self) -> Result<Vec<String>, ProviderError> {
        // Curated static list — no network call. We still consult the egress
        // gate (airgap + SSRF) for symmetry with the other providers, but a
        // blocked gate just yields the static list (same graceful behaviour as
        // the OpenAI provider) so the model picker still populates.
        let _ = validate_egress(&self.egress, &self.base_url, self.allow_local);
        Ok(KNOWN_MODELS.iter().map(|m| m.to_string()).collect())
    }
}

/// Curated Anthropic model ids, newest first.
const KNOWN_MODELS: &[&str] = &[
    "claude-opus-4-8",
    "claude-opus-4-1",
    "claude-sonnet-4-5",
    "claude-3-5-haiku-latest",
];

/// The curated static catalogue, for populating the model picker before a key
/// or network is available (the list itself needs neither).
pub fn known_models() -> Vec<String> {
    KNOWN_MODELS.iter().map(|m| m.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> AgentRequest {
        AgentRequest {
            model: "claude-opus-4-8".into(),
            system: None,
            messages: vec![],
            tools: vec![],
            tool_choice: ToolChoice::Auto,
            max_tokens: 16,
            temperature: 0.0,
            thinking: None,
        }
    }

    #[test]
    fn blocked_base_url_rejected_at_build() {
        // SSRF guard rejects metadata / RFC1918 / loopback (non-local) bases
        // at construction, before any request is ever made.
        for base in [
            "http://169.254.169.254/",
            "http://10.0.0.1/",
            "http://127.0.0.1:8080/", // Anthropic is never local → loopback blocked
        ] {
            let r = AnthropicProvider::new(
                Secret::new("sk-ant"),
                Some(base.into()),
                EgressGuard::shared(),
            );
            assert!(r.is_err(), "{base} should be rejected at build");
        }
    }

    #[tokio::test]
    async fn airgap_blocks_smoke_and_stream() {
        let g = EgressGuard::shared();
        g.set_airgap(true);
        // A public literal base keeps this hermetic: airgap rejects before any
        // DNS/connect.
        let p = AnthropicProvider::new(
            Secret::new("sk-ant"),
            Some("https://1.1.1.1/v1/messages".into()),
            g,
        )
        .unwrap();
        assert!(matches!(
            p.smoke("claude-opus-4-8").await,
            Err(ProviderError::AirgapBlocked(_))
        ));
        assert!(matches!(
            p.stream(req(), CancellationToken::new()).await,
            Err(ProviderError::AirgapBlocked(_))
        ));
    }

    #[test]
    fn hosted_builds_with_default_base() {
        // The default hosted endpoint builds even when DNS is unavailable
        // (pinning is best-effort); the per-call gate still applies.
        assert!(AnthropicProvider::new(Secret::new("sk-ant"), None, EgressGuard::shared()).is_ok());
    }
}

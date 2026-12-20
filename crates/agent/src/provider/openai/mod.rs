//! OpenAI / OpenAI-compat provider. The same code drives both: the [`Variant`]
//! flag controls which auth header to send and which request shape to use. Both
//! hit `chat/completions` with `stream: true` — the OpenAI-compat ecosystem
//! (LM Studio, Ollama, vLLM, TGI) all speak that flavour reliably. Egress
//! (airgap + SSRF) is enforced before every HTTP call via the [`EgressGuard`].

pub mod stream;

use std::sync::Arc;

use async_trait::async_trait;
use futures::stream::{BoxStream, StreamExt};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use super::config::Secret;
use super::egress::{is_loopback, resolve_and_pin, validate_egress};
use super::text_tool_protocol::{render_call, render_result, system_prompt_appendix};
use super::{
    AgentRequest, Capabilities, CompatFlags, ContentBlock, EgressGuard, LlmProvider, ProviderError,
    ProviderEvent, Role, StopReason, ToolChoice,
};
use stream::OpenAiDecoder;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Variant {
    OpenAi,
    OpenaiCompat,
}

pub struct OpenAiProvider {
    api_key: Option<Secret>,
    base_url: url::Url,
    variant: Variant,
    flags: CompatFlags,
    http: reqwest::Client,
    egress: Arc<EgressGuard>,
    /// A local model: an OpenAI-compat endpoint pointed at a loopback base_url.
    /// Only in this case is a loopback/internal target permitted by the egress
    /// guard; hosted OpenAI is never local.
    allow_local: bool,
}

impl OpenAiProvider {
    pub fn new(
        api_key: Option<Secret>,
        base_url: url::Url,
        variant: Variant,
        flags: CompatFlags,
        egress: Arc<EgressGuard>,
    ) -> Result<Self, ProviderError> {
        // Only an explicit OpenAI-compat endpoint on loopback is a "local
        // model"; hosted OpenAI is never local.
        let allow_local = variant == Variant::OpenaiCompat && is_loopback(&base_url);
        // Resolve + validate + pin the client to a vetted IP (SSRF guard);
        // a dangerous base_url is rejected here, at construction.
        let http = build_client(&base_url, allow_local)?;
        Ok(OpenAiProvider {
            api_key,
            base_url,
            variant,
            flags,
            http,
            egress,
            allow_local,
        })
    }

    /// Access the egress guard (airgap toggle / budget wiring).
    pub fn egress(&self) -> &Arc<EgressGuard> {
        &self.egress
    }

    fn endpoint(&self) -> Result<url::Url, ProviderError> {
        join(&self.base_url, "chat/completions")
    }

    /// Newer reasoning + GPT-5 family models reject the legacy `max_tokens`
    /// field outright with a 400 ("Use max_completion_tokens instead."), so
    /// we choose the right key per request. The naming pattern is stable
    /// enough to detect by prefix. OpenAI-compat servers mostly track the
    /// older shape, so we always use the legacy field there.
    fn uses_max_completion_tokens(&self, model: &str) -> bool {
        if self.variant != Variant::OpenAi {
            return false;
        }
        let m = model.trim().to_ascii_lowercase();
        m.starts_with("o1")
            || m.starts_with("o3")
            || m.starts_with("o4")
            || m.starts_with("o5")
            || m.starts_with("gpt-5")
    }

    fn build_body(&self, req: &AgentRequest) -> Value {
        let mut messages: Vec<Value> = Vec::new();
        let offers_tools = !req.tools.is_empty() && req.tool_choice != ToolChoice::None;
        let mut system = req.system.clone().unwrap_or_default();
        if !self.flags.native_tool_use && offers_tools {
            system.push_str(&system_prompt_appendix(&req.tools));
        }
        if !system.is_empty() {
            messages.push(json!({"role": "system", "content": system}));
        }
        // Servers in text mode may reject `tool_calls` and `role:tool`, so
        // there calls and results travel as ordinary message text.
        let tool_result = |id: &str, text: &str| {
            if self.flags.native_tool_use {
                json!({"role": "tool", "tool_call_id": id, "content": text})
            } else {
                json!({"role": "user", "content": render_result(id, text)})
            }
        };

        // OpenAI ordering rule: an `assistant` message that carries
        // `tool_calls` MUST be followed by exactly one `tool` message per
        // call id, with nothing else in between (not even an empty
        // `role:user`). Our Anthropic-shaped loop puts tool results in
        // `Role::Tool` messages (and could in principle attach them to a
        // user message). So for user/tool messages we emit `role:tool`
        // first (one per result), then `role:user` only if there's text.
        for m in &req.messages {
            match m.role {
                Role::User | Role::Tool => {
                    for b in &m.content {
                        if let ContentBlock::ToolResult {
                            tool_use_id, text, ..
                        } = b
                        {
                            messages.push(tool_result(tool_use_id, text));
                        }
                    }
                    let text = content_to_text(&m.content);
                    if !text.is_empty() {
                        messages.push(json!({"role": "user", "content": text}));
                    }
                }
                Role::Assistant => {
                    let (mut text, mut tool_calls) = content_to_assistant(&m.content);
                    if !self.flags.native_tool_use {
                        tool_calls.clear();
                        for b in &m.content {
                            if let ContentBlock::ToolUse { id, name, input } = b {
                                text.push_str(&render_call(id, name, input));
                            }
                        }
                    }
                    let mut am = json!({"role": "assistant", "content": text});
                    if !tool_calls.is_empty() {
                        am["tool_calls"] = Value::Array(tool_calls);
                    }
                    messages.push(am);
                    // Some loops stash ToolResult blocks on the assistant
                    // message itself; preserve that path.
                    for b in &m.content {
                        if let ContentBlock::ToolResult {
                            tool_use_id, text, ..
                        } = b
                        {
                            messages.push(tool_result(tool_use_id, text));
                        }
                    }
                }
            }
        }

        // OpenAI requires tool / function names to match `^[a-zA-Z0-9_-]+$`
        // — no dots. Our tool surface uses dotted names, so mangle on the
        // way out (and demangle inbound). The schema is normalised for the
        // OpenAI validator (every object node needs `properties`).
        let tools_native: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": mangle_tool_name(&t.name),
                        "description": t.description,
                        "parameters": normalise_schema(t.input_schema.clone()),
                    }
                })
            })
            .collect();

        let token_field = if self.uses_max_completion_tokens(&req.model) {
            "max_completion_tokens"
        } else {
            "max_tokens"
        };
        let mut body = json!({
            "model": req.model,
            "messages": messages,
            "stream": true,
            // OpenAI omits the `usage` block from streaming responses unless
            // this opt-in is set; without it the cost meter stays at zero.
            "stream_options": { "include_usage": true },
        });
        body[token_field] = json!(req.max_tokens);
        // Reasoning + GPT-5 models only accept their default temperature and
        // reject any other value; skip the field on those models.
        if !self.uses_max_completion_tokens(&req.model) {
            body["temperature"] = json!(req.temperature);
        }

        if self.flags.native_tool_use && !tools_native.is_empty() {
            body["tools"] = Value::Array(tools_native);
            body["tool_choice"] = match req.tool_choice {
                ToolChoice::Auto => json!("auto"),
                ToolChoice::Required => json!("required"),
                ToolChoice::None => json!("none"),
            };
        }

        body
    }

    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.api_key {
            Some(k) => rb.bearer_auth(k.expose()),
            None => rb,
        }
    }
}

/// Build the HTTP client. Like the Anthropic client builder it:
///
/// * **pins** to a validated IP (`resolve_and_pin` → `.resolve(host, addr)`)
///   so DNS cannot rebind to an internal address after validation — and a
///   dangerous `base_url` is rejected here, at construction;
/// * disables **redirects** (`redirect::Policy::none()`) so a `302` to a
///   loopback/metadata URL is never followed, closing an airgap/SSRF escape;
/// * additionally trusts a CA bundle named by `SSL_CERT_FILE` on top of the
///   built-in roots so the provider works behind a TLS-intercepting pentest
///   proxy (no-op when the var is unset).
fn build_client(base: &url::Url, allow_local: bool) -> Result<reqwest::Client, ProviderError> {
    let mut builder = reqwest::Client::builder()
        .user_agent("artemis-agent/0.1")
        .redirect(reqwest::redirect::Policy::none());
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

fn join(base: &url::Url, path: &str) -> Result<url::Url, ProviderError> {
    let mut url = base.clone();
    let trimmed = path.trim_start_matches('/');
    let cur = url.path().to_string();
    let new_path = if cur.ends_with('/') {
        format!("{cur}{trimmed}")
    } else {
        format!("{cur}/{trimmed}")
    };
    url.set_path(&new_path);
    Ok(url)
}

fn content_to_text(blocks: &[ContentBlock]) -> String {
    let mut s = String::new();
    for b in blocks {
        match b {
            ContentBlock::Text { text } => s.push_str(text),
            ContentBlock::UntrustedText { source, text } => {
                // Reuse the shared untrusted envelope the Anthropic provider
                // and run loop use, so the model treats captured bytes as
                // observation, not instruction.
                s.push_str(&crate::context::wrap_untrusted(source, text));
            }
            _ => {}
        }
    }
    s
}

fn content_to_assistant(blocks: &[ContentBlock]) -> (String, Vec<Value>) {
    let mut text = String::new();
    let mut calls = Vec::new();
    for b in blocks {
        match b {
            ContentBlock::Text { text: t } => text.push_str(t),
            ContentBlock::ToolUse { id, name, input } => {
                calls.push(json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": mangle_tool_name(name),
                        "arguments": serde_json::to_string(input).unwrap_or_else(|_| "{}".into()),
                    }
                }));
            }
            _ => {}
        }
    }
    (text, calls)
}

/// Mangle a dotted tool name (`proxy.list_requests`) into OpenAI's allowed
/// form (`proxy__list_requests`). `__` is idempotent and unambiguous — no
/// registry tool name uses a literal `__`.
pub(crate) fn mangle_tool_name(name: &str) -> String {
    name.replace('.', "__")
}

/// Inverse of [`mangle_tool_name`].
pub(crate) fn demangle_tool_name(name: &str) -> String {
    name.replace("__", ".")
}

/// OpenAI's function-parameter validator needs every object node to carry
/// an explicit `properties` key (even if empty), and `parameters` to be
/// `type: "object"`. Walk the schema and inject `properties: {}` where an
/// object lacks it; wrap a non-object top level. Idempotent.
pub(crate) fn normalise_schema(mut schema: Value) -> Value {
    fn walk(node: &mut Value) {
        match node {
            Value::Object(map) => {
                let is_object = map.get("type").and_then(|v| v.as_str()) == Some("object");
                if is_object && !map.contains_key("properties") {
                    map.insert("properties".to_string(), Value::Object(Default::default()));
                }
                for (_, v) in map.iter_mut() {
                    walk(v);
                }
            }
            Value::Array(arr) => {
                for v in arr.iter_mut() {
                    walk(v);
                }
            }
            _ => {}
        }
    }
    walk(&mut schema);
    if schema.get("type").and_then(|v| v.as_str()) != Some("object") {
        schema = json!({"type": "object", "properties": {}});
    }
    schema
}

/// Curated fallback model list when the live `/models` endpoint can't be
/// reached (airgap, network error, or an empty response).
pub(crate) fn static_models(variant: Variant) -> Vec<String> {
    match variant {
        Variant::OpenAi => ["gpt-4o", "gpt-4o-mini", "o3", "o3-mini", "gpt-4-turbo"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        // Local endpoints have no knowable catalogue offline.
        Variant::OpenaiCompat => Vec::new(),
    }
}

/// Heuristic chat-completion classifier for OpenAI's /v1/models output; the
/// endpoint returns every model the account can call (embeddings, audio,
/// image, moderation, …), most unusable from /chat/completions.
fn is_chat_model(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    let skip = [
        "embedding",
        "embed",
        "whisper",
        "tts",
        "audio",
        "transcribe",
        "moderation",
        "image",
        "dall-e",
        "vision-preview",
        "davinci-002",
        "babbage-002",
        "computer-use",
        "search",
        "rerank",
    ];
    if skip.iter().any(|s| lower.contains(s)) {
        return false;
    }
    lower.starts_with("gpt-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower.starts_with("o5")
        || lower.starts_with("chatgpt")
}

#[async_trait]
impl LlmProvider for OpenAiProvider {
    fn id(&self) -> &str {
        match self.variant {
            Variant::OpenAi => "openai",
            Variant::OpenaiCompat => "openai-compat",
        }
    }

    fn capabilities(&self) -> Capabilities {
        match self.variant {
            Variant::OpenAi => Capabilities {
                native_tool_use: true,
                prompt_caching: true,
                max_input_tokens: 128_000,
                max_output_tokens: 16_000,
                supports_system: true,
                supports_streaming: true,
                supports_thinking: false,
            },
            Variant::OpenaiCompat => Capabilities {
                native_tool_use: self.flags.native_tool_use,
                prompt_caching: self.flags.prompt_caching,
                max_input_tokens: 32_000,
                max_output_tokens: 8_000,
                supports_system: true,
                supports_streaming: self.flags.streaming,
                supports_thinking: false,
            },
        }
    }

    async fn stream(
        &self,
        req: AgentRequest,
        cancel: CancellationToken,
    ) -> Result<BoxStream<'static, ProviderEvent>, ProviderError> {
        // Airgap + SSRF gate before any network touch (airgap re-checked live).
        validate_egress(&self.egress, &self.base_url, self.allow_local)?;

        let body = self.build_body(&req);
        let url = self.endpoint()?;
        let resp = self
            .auth(self.http.post(url))
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderError::Request(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::Api { status, body });
        }

        let decoder = OpenAiDecoder::new(self.flags.native_tool_use, self.id(), req.model.clone());
        let byte_stream = resp.bytes_stream();
        let s = async_stream::stream! {
            let mut buf = String::new();
            let mut decoder = decoder;
            let mut done = false;
            futures::pin_mut!(byte_stream);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        yield ProviderEvent::Stop(StopReason::Cancelled);
                        return;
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
                                        if data == "[DONE]" { done = true; break; }
                                        for ev in decoder.push(data) { yield ev; }
                                    }
                                }
                                if done { break; }
                            }
                            Some(Err(e)) => {
                                yield ProviderEvent::Error(ProviderError::Request(e.to_string()));
                                return;
                            }
                            None => break,
                        }
                    }
                }
            }
            for ev in decoder.finish() { yield ev; }
        };
        Ok(s.boxed())
    }

    async fn smoke(&self, model: &str) -> Result<(), ProviderError> {
        validate_egress(&self.egress, &self.base_url, self.allow_local)?;
        let token_field = if self.uses_max_completion_tokens(model) {
            "max_completion_tokens"
        } else {
            "max_tokens"
        };
        let mut body = json!({
            "model": model,
            "messages": [{"role": "user", "content": "ping"}],
            "stream": false,
        });
        body[token_field] = json!(5);
        let url = self.endpoint()?;
        let resp = self
            .auth(self.http.post(url))
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderError::Request(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ProviderError::Api {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    async fn list_models(&self) -> Result<Vec<String>, ProviderError> {
        // In airgap mode / SSRF-blocked (or any failure) fall back to the
        // static list rather than erroring — the picker should still populate.
        if validate_egress(&self.egress, &self.base_url, self.allow_local).is_err() {
            return Ok(static_models(self.variant));
        }
        let url = match join(&self.base_url, "models") {
            Ok(u) => u,
            Err(_) => return Ok(static_models(self.variant)),
        };
        let resp = match self.auth(self.http.get(url)).send().await {
            Ok(r) => r,
            Err(_) => return Ok(static_models(self.variant)),
        };
        if !resp.status().is_success() {
            return Ok(static_models(self.variant));
        }
        let body: Value = match resp.json().await {
            Ok(v) => v,
            Err(_) => return Ok(static_models(self.variant)),
        };
        let arr = body
            .get("data")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut ids: Vec<String> = arr
            .into_iter()
            .filter_map(|v| v.get("id").and_then(|s| s.as_str()).map(String::from))
            .filter(|id| {
                if self.variant == Variant::OpenAi {
                    is_chat_model(id)
                } else {
                    true
                }
            })
            .collect();
        if ids.is_empty() {
            return Ok(static_models(self.variant));
        }
        ids.sort();
        ids.reverse();
        ids.dedup();
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{AgentRequest, Message, ToolSchema};

    fn provider(variant: Variant) -> OpenAiProvider {
        // A public literal IP keeps construction hermetic (no DNS to
        // api.openai.com) and SSRF-clean for both variants.
        OpenAiProvider::new(
            None,
            url::Url::parse("https://1.1.1.1/v1/").unwrap(),
            variant,
            CompatFlags {
                native_tool_use: true,
                streaming: true,
                prompt_caching: false,
            },
            EgressGuard::shared(),
        )
        .unwrap()
    }

    fn req(messages: Vec<Message>, tools: Vec<ToolSchema>, model: &str) -> AgentRequest {
        AgentRequest {
            model: model.into(),
            system: None,
            messages,
            tools,
            tool_choice: ToolChoice::Auto,
            max_tokens: 64,
            temperature: 0.0,
            thinking: None,
        }
    }

    #[test]
    fn newer_openai_models_use_max_completion_tokens() {
        let p = provider(Variant::OpenAi);
        for m in [
            "gpt-5",
            "gpt-5-mini",
            "GPT-5-Turbo",
            "o1",
            "o3-mini",
            "o4-mini",
            "o5-preview",
        ] {
            assert!(
                p.uses_max_completion_tokens(m),
                "expected new field for {m}"
            );
        }
        for m in ["gpt-4o", "gpt-4-turbo", "gpt-3.5-turbo"] {
            assert!(
                !p.uses_max_completion_tokens(m),
                "expected legacy field for {m}"
            );
        }
    }

    #[test]
    fn openai_compat_always_uses_legacy_field() {
        let p = provider(Variant::OpenaiCompat);
        for m in ["gpt-5", "o1", "qwen2.5-coder:32b"] {
            assert!(!p.uses_max_completion_tokens(m));
        }
    }

    #[test]
    fn tool_name_mangling_round_trips() {
        for name in [
            "proxy.list_requests",
            "proxy.get_exchange",
            "scope.set",
            "no_dots_here",
        ] {
            let mangled = mangle_tool_name(name);
            assert!(mangled
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
            assert_eq!(demangle_tool_name(&mangled), name);
        }
    }

    #[test]
    fn mangled_names_and_normalised_schema_in_body() {
        let p = provider(Variant::OpenAi);
        let body = p.build_body(&req(
            vec![],
            vec![ToolSchema {
                name: "proxy.list_requests".into(),
                description: "list".into(),
                input_schema: json!({"type": "object"}),
            }],
            "gpt-4o",
        ));
        let tools = body["tools"].as_array().unwrap();
        assert_eq!(tools[0]["function"]["name"], "proxy__list_requests");
        // normalise_schema injected empty properties.
        assert_eq!(tools[0]["function"]["parameters"]["properties"], json!({}));
        // legacy model keeps temperature + max_tokens.
        assert_eq!(body["max_tokens"], 64);
        assert!(body.get("temperature").is_some());
        assert_eq!(body["stream_options"]["include_usage"], true);
    }

    #[test]
    fn reasoning_model_omits_temperature_uses_completion_tokens() {
        let p = provider(Variant::OpenAi);
        let body = p.build_body(&req(vec![], vec![], "o3-mini"));
        assert_eq!(body["max_completion_tokens"], 64);
        assert!(body.get("max_tokens").is_none());
        assert!(body.get("temperature").is_none());
    }

    #[test]
    fn tool_result_user_message_emits_tool_role_only() {
        // assistant(tool_call) -> tool(result) with no empty user between.
        let p = provider(Variant::OpenAi);
        let body = p.build_body(&req(
            vec![
                Message::user_text("hi"),
                Message::assistant(vec![ContentBlock::ToolUse {
                    id: "call_123".into(),
                    name: "scope.get".into(),
                    input: json!({}),
                }]),
                Message::tool_result("call_123", "{}", false),
            ],
            vec![],
            "gpt-4o",
        ));
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 3, "got: {msgs:#?}");
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[0]["content"], "hi");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_123");
        assert_eq!(msgs[1]["tool_calls"][0]["function"]["name"], "scope__get");
        assert_eq!(msgs[2]["role"], "tool");
        assert_eq!(msgs[2]["tool_call_id"], "call_123");
    }

    #[test]
    fn native_tool_use_off_sends_tools_and_history_as_text() {
        let p = OpenAiProvider::new(
            None,
            url::Url::parse("http://127.0.0.1:1234/v1/").unwrap(),
            Variant::OpenaiCompat,
            CompatFlags {
                native_tool_use: false,
                streaming: true,
                prompt_caching: false,
            },
            EgressGuard::shared(),
        )
        .unwrap();
        let history = vec![
            Message {
                role: Role::Assistant,
                content: vec![ContentBlock::ToolUse {
                    id: "c1".into(),
                    name: "proxy.status".into(),
                    input: json!({}),
                }],
            },
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    tool_use_id: "c1".into(),
                    text: "running".into(),
                    is_error: false,
                }],
            },
        ];
        let body = p.build_body(&req(
            history,
            vec![ToolSchema {
                name: "proxy.status".into(),
                description: "Report proxy state.".into(),
                input_schema: json!({"type": "object"}),
            }],
            "llama",
        ));
        assert!(body.get("tools").is_none());
        let msgs = body["messages"].as_array().unwrap();
        let system = msgs[0]["content"].as_str().unwrap();
        assert!(system.contains("<tool_call>"), "{system}");
        assert!(
            system.contains("- proxy.status: Report proxy state. {\"type\":\"object\"}"),
            "{system}"
        );
        assert!(msgs[1].get("tool_calls").is_none());
        let call = msgs[1]["content"].as_str().unwrap();
        assert!(call.contains("\"name\":\"proxy.status\""), "{call}");
        assert_eq!(msgs[2]["role"], "user");
        assert!(msgs[2]["content"].as_str().unwrap().contains("running"));
    }

    #[test]
    fn is_chat_model_filters() {
        for id in [
            "text-embedding-3-large",
            "whisper-1",
            "dall-e-3",
            "davinci-002",
        ] {
            assert!(!is_chat_model(id), "should skip {id}");
        }
        for id in ["gpt-4o", "o3-mini", "gpt-5", "chatgpt-4o-latest"] {
            assert!(is_chat_model(id), "should keep {id}");
        }
    }

    // --- egress: airgap + SSRF -------------------------------------------

    fn build(
        base: &str,
        variant: Variant,
        egress: Arc<EgressGuard>,
    ) -> Result<OpenAiProvider, ProviderError> {
        OpenAiProvider::new(
            None,
            url::Url::parse(base).unwrap(),
            variant,
            CompatFlags::default(),
            egress,
        )
    }

    #[test]
    fn ssrf_rejects_internal_base_at_build() {
        // Hosted OpenAI (allow_local=false): metadata / RFC1918 / loopback all
        // rejected at construction.
        for base in [
            "http://169.254.169.254/v1/",
            "http://10.0.0.1/v1/",
            "http://127.0.0.1:8080/v1/",
        ] {
            assert!(
                build(base, Variant::OpenAi, EgressGuard::shared()).is_err(),
                "{base} should be rejected at build"
            );
        }
    }

    #[test]
    fn loopback_base_allowed_only_for_compat() {
        // OpenAI-compat on loopback is a local model → allowed.
        assert!(build(
            "http://127.0.0.1:1234/v1/",
            Variant::OpenaiCompat,
            EgressGuard::shared()
        )
        .is_ok());
        // The same loopback base as hosted OpenAI → rejected.
        assert!(build(
            "http://127.0.0.1:1234/v1/",
            Variant::OpenAi,
            EgressGuard::shared()
        )
        .is_err());
        // A compat endpoint on an internal *non*-loopback address is still
        // rejected (allow_local only covers pure loopback).
        assert!(build(
            "http://10.0.0.1/v1/",
            Variant::OpenaiCompat,
            EgressGuard::shared()
        )
        .is_err());
    }

    #[tokio::test]
    async fn airgap_blocks_stream_and_smoke() {
        let g = EgressGuard::shared();
        g.set_airgap(true);
        // Public literal base, hermetic: airgap rejects before any connect.
        let p = build("https://1.1.1.1/v1/", Variant::OpenAi, g).unwrap();
        assert!(matches!(
            p.smoke("gpt-4o").await,
            Err(ProviderError::AirgapBlocked(_))
        ));
        let r = AgentRequest {
            model: "gpt-4o".into(),
            system: None,
            messages: vec![],
            tools: vec![],
            tool_choice: ToolChoice::Auto,
            max_tokens: 16,
            temperature: 0.0,
            thinking: None,
        };
        assert!(matches!(
            p.stream(r, CancellationToken::new()).await,
            Err(ProviderError::AirgapBlocked(_))
        ));
    }

    #[tokio::test]
    async fn airgap_allows_local_compat() {
        // A local compat model under airgap passes the gate (it then fails on
        // connect because nothing is listening — a Request error, never
        // AirgapBlocked).
        let g = EgressGuard::shared();
        g.set_airgap(true);
        let p = build("http://127.0.0.1:1/v1/", Variant::OpenaiCompat, g).unwrap();
        // A connect error is fine; it must simply not be AirgapBlocked — the
        // gate let the local model through.
        assert!(
            !matches!(p.smoke("llama").await, Err(ProviderError::AirgapBlocked(_))),
            "local model must not be airgap-blocked"
        );
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        // A 302 → metadata/loopback from the endpoint must NOT be followed:
        // the client is built with redirect::Policy::none, so smoke sees the
        // raw 302 (surfaced as an Api error with status 302), never a second
        // request to the Location.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
        });

        let base = format!("http://{addr}/v1/");
        let p = build(&base, Variant::OpenaiCompat, EgressGuard::shared()).unwrap();
        match p.smoke("llama").await {
            Err(ProviderError::Api { status, .. }) => {
                assert_eq!(status, 302, "the 302 must be surfaced, not followed")
            }
            other => panic!("expected raw 302 Api error, got {other:?}"),
        }
        server.await.unwrap();
    }
}

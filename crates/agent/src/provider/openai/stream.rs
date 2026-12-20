//! OpenAI / OpenAI-compat SSE → [`ProviderEvent`] translation.
//!
//! The wire protocol is `chat/completions` with `stream: true`: `data: {json}`
//! lines whose `choices[0].delta` carries incremental `content` and
//! `tool_calls`, a final `finish_reason`, and (with
//! `stream_options.include_usage`) a trailing `usage` block. Selected by
//! `native`: either the model streams `tool_calls` deltas, or (text fallback)
//! its prose is run through [`TextToolSplitter`] to splice out
//! `<tool_call>{...}</tool_call>` blocks.

use std::collections::BTreeMap;

use serde_json::json;

use super::super::text_tool_protocol::TextToolSplitter;
use super::super::{pricing, ProviderEvent, StopReason, UsageReport};
use super::demangle_tool_name;

#[derive(Default)]
struct ToolAcc {
    id: String,
    name: String,
    args: String,
    started: bool,
}

/// Stateful decoder from OpenAI SSE `data:` payloads to [`ProviderEvent`]s.
/// Feed each payload's JSON string to [`push`](Self::push); call
/// [`finish`](Self::finish) once the stream ends to drain tool calls and
/// emit the terminal `Usage` + `Stop`.
pub struct OpenAiDecoder {
    native: bool,
    provider_id: String,
    model: String,
    tools_by_idx: BTreeMap<u64, ToolAcc>,
    splitter: TextToolSplitter,
    input_tokens: u32,
    output_tokens: u32,
    finish_reason: Option<String>,
}

impl OpenAiDecoder {
    pub fn new(native: bool, provider_id: impl Into<String>, model: impl Into<String>) -> Self {
        OpenAiDecoder {
            native,
            provider_id: provider_id.into(),
            model: model.into(),
            tools_by_idx: BTreeMap::new(),
            splitter: TextToolSplitter::new(),
            input_tokens: 0,
            output_tokens: 0,
            finish_reason: None,
        }
    }

    /// Feed one SSE `data:` JSON payload (the caller strips the `data:`
    /// prefix and the `[DONE]` sentinel). Unparseable payloads are ignored.
    pub fn push(&mut self, data: &str) -> Vec<ProviderEvent> {
        let mut out = Vec::new();
        let value: serde_json::Value = match serde_json::from_str(data) {
            Ok(v) => v,
            Err(_) => return out,
        };

        if let Some(usage) = value.get("usage") {
            if let Some(n) = usage.get("prompt_tokens").and_then(|v| v.as_u64()) {
                self.input_tokens = n as u32;
            }
            if let Some(n) = usage.get("completion_tokens").and_then(|v| v.as_u64()) {
                self.output_tokens = n as u32;
            }
        }

        let Some(choice) = value
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
        else {
            return out;
        };
        if let Some(reason) = choice.get("finish_reason").and_then(|v| v.as_str()) {
            self.finish_reason = Some(reason.to_string());
        }
        let Some(delta) = choice.get("delta") else {
            return out;
        };

        if self.native {
            if let Some(t) = delta.get("content").and_then(|v| v.as_str()) {
                if !t.is_empty() {
                    out.push(ProviderEvent::Text(t.to_string()));
                }
            }
            if let Some(calls) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                for c in calls {
                    let idx = c.get("index").and_then(|v| v.as_u64()).unwrap_or(0);
                    let acc = self.tools_by_idx.entry(idx).or_default();
                    if let Some(id) = c.get("id").and_then(|v| v.as_str()) {
                        if acc.id.is_empty() {
                            acc.id = id.to_string();
                        }
                    }
                    if let Some(f) = c.get("function") {
                        if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                            if acc.name.is_empty() {
                                // Reverse the `.` → `__` mangling applied on
                                // the way out so dispatch finds the dotted
                                // tool name.
                                acc.name = demangle_tool_name(n);
                            }
                        }
                        if let Some(a) = f.get("arguments").and_then(|v| v.as_str()) {
                            acc.args.push_str(a);
                            if !acc.started {
                                acc.started = true;
                                out.push(ProviderEvent::ToolUseStart {
                                    id: acc.id.clone(),
                                    name: acc.name.clone(),
                                });
                            }
                            out.push(ProviderEvent::ToolUseDelta {
                                id: acc.id.clone(),
                                json_delta: a.to_string(),
                            });
                        }
                    }
                }
            }
        } else if let Some(t) = delta.get("content").and_then(|v| v.as_str()) {
            out.extend(self.splitter.feed(t));
        }

        out
    }

    /// Drain tool calls / buffered text and emit the terminal `Usage` (with
    /// a pricing-derived `estimated_cost_usd`) and `Stop`.
    pub fn finish(mut self) -> Vec<ProviderEvent> {
        let mut out = Vec::new();

        let had_tool_calls = if self.native {
            let had = !self.tools_by_idx.is_empty();
            // BTreeMap iterates in key (index) order.
            for (_, acc) in std::mem::take(&mut self.tools_by_idx) {
                let parsed = if acc.args.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(&acc.args).unwrap_or_else(|_| json!({}))
                };
                out.push(ProviderEvent::ToolUseEnd {
                    id: acc.id,
                    full_input: parsed,
                });
            }
            had
        } else {
            out.extend(self.splitter.flush());
            self.splitter.had_tool_calls()
        };

        let stop = if had_tool_calls {
            StopReason::ToolUse
        } else {
            match self.finish_reason.as_deref() {
                Some("tool_calls") => StopReason::ToolUse,
                Some("length") => StopReason::MaxTokens,
                Some("stop") => StopReason::EndTurn,
                _ => StopReason::EndTurn,
            }
        };

        let mut usage = UsageReport {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            ..Default::default()
        };
        usage.estimated_cost_usd = pricing::cost_usd(&self.provider_id, &self.model, &usage);
        out.push(ProviderEvent::Usage(usage));
        out.push(ProviderEvent::Stop(stop));
        out
    }
}

/// Pure, HTTP-free translation of a full SSE body (newline-separated
/// `data:` lines, optionally terminated by `data: [DONE]`) into the event
/// sequence the live stream would produce. Used by the wire tests.
pub fn parse_openai_sse(
    raw: &str,
    native: bool,
    provider_id: &str,
    model: &str,
) -> Vec<ProviderEvent> {
    let mut decoder = OpenAiDecoder::new(native, provider_id, model);
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if let Some(data) = line.strip_prefix("data:") {
            let data = data.trim();
            if data == "[DONE]" {
                continue;
            }
            out.extend(decoder.push(data));
        }
    }
    out.extend(decoder.finish());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_text(evs: &[ProviderEvent]) -> String {
        let mut s = String::new();
        for e in evs {
            if let ProviderEvent::Text(t) = e {
                s.push_str(t);
            }
        }
        s
    }

    #[test]
    fn parses_text_then_stop_and_usage() {
        let raw = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":3}}\n",
            "data: [DONE]\n",
        );
        let evs = parse_openai_sse(raw, true, "openai", "gpt-4o");
        assert_eq!(collect_text(&evs), "Hello");
        let usage = evs
            .iter()
            .find_map(|e| match e {
                ProviderEvent::Usage(u) => Some(*u),
                _ => None,
            })
            .expect("usage");
        assert_eq!(usage.input_tokens, 11);
        assert_eq!(usage.output_tokens, 3);
        // gpt-4o: 11 in @2.5/M + 3 out @10/M.
        let expected = 11.0 * 2.5 / 1e6 + 3.0 * 10.0 / 1e6;
        assert!((usage.estimated_cost_usd - expected).abs() < 1e-12);
        assert!(matches!(
            evs.last(),
            Some(ProviderEvent::Stop(StopReason::EndTurn))
        ));
    }

    #[test]
    fn assembles_a_tool_call_across_deltas() {
        // Name + first arg fragment, then the rest, then finish_reason.
        let raw = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"proxy__list_requests\",\"arguments\":\"{\\\"lim\"}}]}}]}\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"it\\\":5}\"}}]}}]}\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n",
            "data: [DONE]\n",
        );
        let evs = parse_openai_sse(raw, true, "openai", "gpt-4o");

        let start = evs.iter().find_map(|e| match e {
            ProviderEvent::ToolUseStart { id, name } => Some((id.clone(), name.clone())),
            _ => None,
        });
        assert_eq!(
            start,
            Some(("call_1".to_string(), "proxy.list_requests".to_string())),
            "name must be demangled to dotted form"
        );

        let end = evs
            .iter()
            .find_map(|e| match e {
                ProviderEvent::ToolUseEnd { id, full_input } => {
                    Some((id.clone(), full_input.clone()))
                }
                _ => None,
            })
            .expect("tool use end");
        assert_eq!(end.0, "call_1");
        assert_eq!(end.1["limit"], 5);

        assert!(matches!(
            evs.last(),
            Some(ProviderEvent::Stop(StopReason::ToolUse))
        ));
    }

    #[test]
    fn length_finish_reason_maps_to_max_tokens() {
        let raw = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"},\"finish_reason\":\"length\"}]}\n",
            "data: [DONE]\n",
        );
        let evs = parse_openai_sse(raw, true, "openai", "gpt-4o");
        assert!(matches!(
            evs.last(),
            Some(ProviderEvent::Stop(StopReason::MaxTokens))
        ));
    }

    #[test]
    fn text_fallback_extracts_tool_call_and_sets_tooluse_stop() {
        // native == false: the model emits a <tool_call> block in prose.
        let raw = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"let me check \"}}]}\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"<tool_call>{\\\"id\\\":\\\"c1\\\",\\\"name\\\":\\\"proxy.status\\\",\\\"input\\\":{}}</tool_call>\"}}]}\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n",
            "data: [DONE]\n",
        );
        let evs = parse_openai_sse(raw, false, "openai-compat", "llama-3.1-70b");
        assert_eq!(collect_text(&evs), "let me check ");
        assert!(evs
            .iter()
            .any(|e| matches!(e, ProviderEvent::ToolUseStart { .. })));
        let name = evs.iter().find_map(|e| match e {
            ProviderEvent::ToolUseStart { name, .. } => Some(name.clone()),
            _ => None,
        });
        assert_eq!(name, Some("proxy.status".to_string()));
        assert!(evs
            .iter()
            .any(|e| matches!(e, ProviderEvent::ToolUseEnd { .. })));
        // A splitter-detected tool call overrides finish_reason=stop.
        assert!(matches!(
            evs.last(),
            Some(ProviderEvent::Stop(StopReason::ToolUse))
        ));
        // Local model is free.
        let usage = evs
            .iter()
            .find_map(|e| match e {
                ProviderEvent::Usage(u) => Some(*u),
                _ => None,
            })
            .unwrap();
        assert_eq!(usage.estimated_cost_usd, 0.0);
    }
}

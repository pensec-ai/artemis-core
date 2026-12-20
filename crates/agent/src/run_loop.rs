//! The ReAct run loop.
//!
//! [`CapabilitySet`] is the policy gate: for a call it marks `RequiresApproval`
//! the runner asks the *shared* `ApprovalGateway` (the same modal the MCP
//! adapter uses), then dispatches through the registry with an
//! `AutoAllowGateway` so the bus-level tier doesn't prompt a second time.

use std::sync::Arc;

use artemis_capability_bus::{
    ApprovalGateway, ApprovalRequest, ApprovalResponse, AutoAllowGateway, Tier, ToolRegistry,
};
use artemis_tools::AppDeps;
use futures::StreamExt;
use serde::Serialize;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

use crate::capability::{AgentTier, CapabilitySet, Decision};
use crate::provider::{
    AgentRequest, ContentBlock, LlmProvider, Message, ProviderEvent, Role, StopReason, ToolChoice,
    ToolSchema, UsageReport,
};
use crate::session::AgentSession;
use crate::tool_output;

/// Events the runner streams to the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentEvent {
    Text {
        text: String,
    },
    Thinking {
        text: String,
    },
    ToolCallStart {
        id: String,
        name: String,
        args: serde_json::Value,
        tier: String,
    },
    ToolCallNeedsApproval {
        id: String,
        name: String,
    },
    ToolCallResult {
        id: String,
        ok: bool,
        summary: String,
        structured: Option<serde_json::Value>,
    },
    Usage {
        input_tokens: u32,
        output_tokens: u32,
    },
    TurnEnd {
        reason: TurnEndReason,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnEndReason {
    Natural,
    ToolCallCapHit,
    MaxTokens,
    Cancelled,
    Denied,
}

/// Drives one session. Cheap to construct per turn; holds Arcs.
pub struct AgentRunner {
    pub session: Arc<Mutex<AgentSession>>,
    pub provider: Arc<dyn LlmProvider>,
    pub registry: Arc<ToolRegistry<AppDeps>>,
    pub deps: Arc<AppDeps>,
    pub gateway: Arc<dyn ApprovalGateway>,
    pub capability: Arc<CapabilitySet>,
    pub events: mpsc::Sender<AgentEvent>,
    pub cancel: CancellationToken,
    /// Tools advertised to the model, built from the registry at construction.
    pub tool_schemas: Vec<ToolSchema>,
    /// The chat session's id, cached so hot-path dispatch can pass it as the
    /// bus `client` without locking `self.session`. It scopes per-chat working
    /// memory (`notes.remember` / `notes.recall` key off `ctx.client`).
    pub session_id: String,
}

/// A tool call the model emitted, accumulated from the stream.
#[derive(Debug, Clone)]
struct ToolCall {
    id: String,
    name: String,
    input: serde_json::Value,
}

/// Give every tool call in the last assistant message a result. A turn that was
/// stopped or hit a limit can leave calls unanswered, and providers reject a
/// conversation that continues past one.
fn answer_open_calls(messages: &mut Vec<Message>) {
    let Some(last) = messages.iter().rposition(|m| m.role == Role::Assistant) else {
        return;
    };
    let answered = |id: &str| {
        messages[last + 1..]
            .iter()
            .flat_map(|m| &m.content)
            .any(|b| matches!(b, ContentBlock::ToolResult { tool_use_id, .. } if tool_use_id == id))
    };
    let open: Vec<Message> = messages[last]
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::ToolUse { id, .. } if !answered(id) => Some(Message::tool_result(
                id,
                "not run: the turn ended first",
                true,
            )),
            _ => None,
        })
        .collect();
    messages.extend(open);
}

impl AgentRunner {
    /// Build the tool-schema list from a registry (call once; pass into the
    /// runner). Kept as a free fn so ipc can build it without a runner.
    pub fn tool_schemas_from(registry: &ToolRegistry<AppDeps>) -> Vec<ToolSchema> {
        registry
            .list()
            .into_iter()
            .map(|info| ToolSchema {
                name: info.name.to_string(),
                description: info.description.to_string(),
                input_schema: serde_json::to_value(&info.input_schema)
                    .unwrap_or_else(|_| serde_json::json!({"type": "object"})),
            })
            .collect()
    }

    /// Run one user turn to completion.
    pub async fn run_turn(&self, user_text: String) -> Result<(), String> {
        {
            let mut s = self.session.lock().await;
            // A Stop applies to the turn it interrupted, not to the next one.
            s.kill_switch
                .store(false, std::sync::atomic::Ordering::Release);
            answer_open_calls(&mut s.messages);
            s.messages.push(Message::user_text(user_text));
        }

        let mut tool_calls_this_turn: u32 = 0;

        loop {
            if self.stopped().await {
                self.emit(AgentEvent::TurnEnd {
                    reason: TurnEndReason::Cancelled,
                })
                .await;
                return Ok(());
            }

            if self.ended_over_budget().await {
                return Ok(());
            }

            let req = self.build_request().await;
            let mut stream = match self.provider.stream(req, self.cancel.clone()).await {
                Ok(s) => s,
                Err(e) => {
                    self.emit(AgentEvent::Error {
                        message: e.to_string(),
                    })
                    .await;
                    return Err(e.to_string());
                }
            };

            let mut text_accum = String::new();
            let mut calls: Vec<ToolCall> = Vec::new();
            let mut cur_tool: Option<(String, String, String)> = None; // id, name, json buf
            let mut stop: Option<StopReason> = None;
            let mut usage = UsageReport::default();

            while let Some(ev) = stream.next().await {
                match ev {
                    ProviderEvent::Text(t) => {
                        text_accum.push_str(&t);
                        self.emit(AgentEvent::Text { text: t }).await;
                    }
                    ProviderEvent::ThinkingDelta(t) => {
                        self.emit(AgentEvent::Thinking { text: t }).await;
                    }
                    ProviderEvent::ThinkingEnd => {}
                    ProviderEvent::ToolUseStart { id, name } => {
                        cur_tool = Some((id, name, String::new()));
                    }
                    ProviderEvent::ToolUseDelta { json_delta, .. } => {
                        if let Some((_, _, buf)) = cur_tool.as_mut() {
                            buf.push_str(&json_delta);
                        }
                    }
                    ProviderEvent::ToolUseEnd { id, full_input } => {
                        // Prefer the complete input; fall back to the
                        // accumulated delta buffer.
                        let (cid, cname) = match cur_tool.take() {
                            Some((cid, cname, _)) => (cid, cname),
                            None => (id.clone(), String::new()),
                        };
                        calls.push(ToolCall {
                            id: if cid.is_empty() { id } else { cid },
                            name: cname,
                            input: full_input,
                        });
                    }
                    ProviderEvent::Usage(u) => {
                        usage = u;
                    }
                    ProviderEvent::Stop(r) => {
                        stop = Some(r);
                        break;
                    }
                    ProviderEvent::Error(e) => {
                        self.emit(AgentEvent::Error {
                            message: e.to_string(),
                        })
                        .await;
                        self.emit(AgentEvent::TurnEnd {
                            reason: TurnEndReason::Cancelled,
                        })
                        .await;
                        return Ok(());
                    }
                }
            }

            // Record usage (tokens + accumulated estimated cost) + emit.
            self.session.lock().await.budget.record(&usage);
            self.emit(AgentEvent::Usage {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
            })
            .await;

            // Persist the assistant message (text + tool_use blocks).
            let mut assistant_content: Vec<ContentBlock> = Vec::new();
            if !text_accum.is_empty() {
                assistant_content.push(ContentBlock::Text { text: text_accum });
            }
            for c in &calls {
                assistant_content.push(ContentBlock::ToolUse {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    input: c.input.clone(),
                });
            }
            if !assistant_content.is_empty() {
                self.session
                    .lock()
                    .await
                    .messages
                    .push(Message::assistant(assistant_content));
            }

            match stop {
                Some(StopReason::ToolUse) => {
                    if self.ended_over_budget().await {
                        return Ok(());
                    }
                    if tool_calls_this_turn + calls.len() as u32
                        > self.session.lock().await.max_tool_calls_per_turn
                    {
                        self.emit(AgentEvent::TurnEnd {
                            reason: TurnEndReason::ToolCallCapHit,
                        })
                        .await;
                        return Ok(());
                    }
                    let mut results: Vec<Message> = Vec::new();
                    for call in calls {
                        if self.stopped().await {
                            break;
                        }
                        let msg = self.dispatch_one(&call).await;
                        results.push(msg);
                        tool_calls_this_turn += 1;
                    }
                    let mut s = self.session.lock().await;
                    s.messages.extend(results);
                    // Calls skipped by a stop still need a result.
                    answer_open_calls(&mut s.messages);
                    // loop again — model continues with the results.
                }
                Some(StopReason::EndTurn) | Some(StopReason::StopSequence) => {
                    self.emit(AgentEvent::TurnEnd {
                        reason: TurnEndReason::Natural,
                    })
                    .await;
                    return Ok(());
                }
                Some(StopReason::MaxTokens) => {
                    self.emit(AgentEvent::TurnEnd {
                        reason: TurnEndReason::MaxTokens,
                    })
                    .await;
                    return Ok(());
                }
                Some(StopReason::Cancelled) => {
                    self.emit(AgentEvent::TurnEnd {
                        reason: TurnEndReason::Cancelled,
                    })
                    .await;
                    return Ok(());
                }
                None => {
                    self.emit(AgentEvent::Error {
                        message: "provider stream ended without a stop reason".into(),
                    })
                    .await;
                    return Err("stream terminated unexpectedly".into());
                }
            }
        }
    }

    /// End the turn if the chat has reached its token or cost cap. Caps are
    /// opt-in, so a chat without them is never affected.
    async fn ended_over_budget(&self) -> bool {
        let over = {
            let s = self.session.lock().await;
            s.budget.exhausted() || s.budget.cost_exceeded()
        };
        if over {
            self.emit(AgentEvent::Error {
                message: "This chat reached its budget. Raise the limit in Arti settings.".into(),
            })
            .await;
            self.emit(AgentEvent::TurnEnd {
                reason: TurnEndReason::Cancelled,
            })
            .await;
        }
        over
    }

    /// Dispatch one tool call: capability check → (approval) → bus dispatch.
    /// Always returns a tool-result `Message` to feed back to the model.
    async fn dispatch_one(&self, call: &ToolCall) -> Message {
        let declared = self
            .registry
            .list()
            .into_iter()
            .find(|t| t.name == call.name)
            .map(|t| t.tier);
        let tier = self.capability.tier_of(&call.name, declared);

        // Emit a ToolCallStart for EVERY attempted call, BEFORE the capability
        // check, so each attempt — allowed or denied — carries the tool name +
        // args the IPC audit forwarder needs; otherwise a hard-denied call
        // would be invisible in the hash-chained audit.
        self.emit(AgentEvent::ToolCallStart {
            id: call.id.clone(),
            name: call.name.clone(),
            args: call.input.clone(),
            tier: format!("{tier:?}").to_lowercase(),
        })
        .await;

        // Models sometimes make up tool names; there is nothing to approve.
        if declared.is_none() {
            let why = format!("unknown tool: {}", call.name);
            self.emit(AgentEvent::ToolCallResult {
                id: call.id.clone(),
                ok: false,
                summary: why.clone(),
                structured: None,
            })
            .await;
            return Message::tool_result(&call.id, why, true);
        }

        match self.capability.evaluate(tier) {
            Decision::Deny(reason) => {
                self.emit(AgentEvent::ToolCallResult {
                    id: call.id.clone(),
                    ok: false,
                    summary: format!("denied: {reason}"),
                    structured: None,
                })
                .await;
                return Message::tool_result(&call.id, format!("denied: {reason}"), true);
            }
            Decision::RequiresApproval => {
                self.emit(AgentEvent::ToolCallNeedsApproval {
                    id: call.id.clone(),
                    name: call.name.clone(),
                })
                .await;
                let request = self.gateway.request(ApprovalRequest {
                    tool: call.name.clone(),
                    tier: agent_tier_to_bus(tier),
                    source: "agent",
                    client: "copilot".to_string(),
                    args_preview: serde_json::to_string_pretty(&call.input).unwrap_or_default(),
                });
                // Dropping the request withdraws its prompt, so a stopped call
                // cannot be approved afterwards.
                let decision = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {
                        ApprovalResponse::Denied("stopped before approval".into())
                    }
                    decision = request => decision,
                };
                match decision {
                    ApprovalResponse::Granted => {}
                    ApprovalResponse::Denied(why) => {
                        self.emit(AgentEvent::ToolCallResult {
                            id: call.id.clone(),
                            ok: false,
                            summary: format!("denied: {why}"),
                            structured: None,
                        })
                        .await;
                        return Message::tool_result(&call.id, format!("denied: {why}"), true);
                    }
                    ApprovalResponse::Pending => {
                        self.emit(AgentEvent::ToolCallResult {
                            id: call.id.clone(),
                            ok: false,
                            summary: "approval pending; not run".into(),
                            structured: None,
                        })
                        .await;
                        return Message::tool_result(
                            &call.id,
                            "approval pending; the tool was not run".to_string(),
                            true,
                        );
                    }
                }
            }
            Decision::Allow => {}
        }

        // Bus-level gate is AutoAllow — the agent already gated above. The
        // session id goes in as the bus `client` so per-chat working memory
        // (`notes.remember` / `notes.recall`) is scoped to this chat.
        let run = self.registry.dispatch(
            &call.name,
            call.input.clone(),
            &self.deps,
            &AutoAllowGateway,
            "agent",
            &self.session_id,
        );
        let out = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {
                let why = "stopped; the tool may have partly run";
                self.emit(AgentEvent::ToolCallResult {
                    id: call.id.clone(),
                    ok: false,
                    summary: why.into(),
                    structured: None,
                })
                .await;
                return Message::tool_result(&call.id, why, true);
            }
            out = run => out,
        };

        match out {
            Ok(value) => {
                let summary = summarize(&value);
                self.emit(AgentEvent::ToolCallResult {
                    id: call.id.clone(),
                    ok: true,
                    summary,
                    structured: Some(value.clone()),
                })
                .await;
                // Tool output can embed attacker-controlled target bytes; wrap
                // it in a nonce-delimited untrusted envelope so injection in a
                // captured response can't impersonate operator/system input.
                let wrapped = tool_output::result_text(&call.name, value);
                Message::tool_result(&call.id, wrapped, false)
            }
            Err(e) => {
                let err = e.to_string();
                self.emit(AgentEvent::ToolCallResult {
                    id: call.id.clone(),
                    ok: false,
                    summary: err.clone(),
                    structured: None,
                })
                .await;
                // A tool ERROR can embed attacker-controlled bytes too (e.g. a
                // replay error echoing a captured response), so wrap it in the
                // same untrusted envelope as success output.
                let wrapped = tool_output::error_text(&call.name, &err);
                Message::tool_result(&call.id, wrapped, true)
            }
        }
    }

    async fn build_request(&self) -> AgentRequest {
        let s = self.session.lock().await;
        let mut messages = s.messages.clone();
        tool_output::trim_history(&mut messages);
        AgentRequest {
            model: s.model.clone(),
            system: Some(s.system_prompt.clone()),
            messages,
            tools: self.tool_schemas.clone(),
            tool_choice: ToolChoice::Auto,
            max_tokens: 4096,
            temperature: 1.0,
            thinking: None,
        }
    }

    async fn stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.session.lock().await.is_killed()
    }

    async fn emit(&self, ev: AgentEvent) {
        // A closed receiver (UI gone) is not fatal; the turn still runs.
        let _ = self.events.send(ev).await;
    }
}

/// Map the agent's richer tier onto the bus's 3-level tier for the
/// ApprovalRequest the gateway renders (Critical collapses to High).
fn agent_tier_to_bus(t: AgentTier) -> Tier {
    match t {
        AgentTier::Low => Tier::Low,
        AgentTier::Medium => Tier::Medium,
        AgentTier::High | AgentTier::Critical => Tier::High,
    }
}

/// One-line human summary of a tool result for the event stream.
fn summarize(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let keys: Vec<_> = map.keys().take(4).cloned().collect();
            format!("{{{}}}", keys.join(", "))
        }
        other => {
            let s = other.to_string();
            if s.len() > 80 {
                format!("{}…", tool_output::cut(&s, 80))
            } else {
                s
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_cuts_on_a_char_boundary() {
        // The opening quote puts byte 80 inside a two-byte character.
        let out = summarize(&serde_json::json!("é".repeat(60)));
        assert!(out.ends_with('…') && out.len() <= 83, "{out}");
    }
}

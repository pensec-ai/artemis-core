//! A scripted provider for deterministic agent-loop tests. No network, no API
//! key: hand it a `Vec<MockTurn>` and each `stream()` call replays the next
//! turn's event list.

use async_trait::async_trait;
use futures::stream::{self, BoxStream, StreamExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use super::{
    AgentRequest, Capabilities, LlmProvider, ProviderError, ProviderEvent, StopReason, UsageReport,
};

/// One scripted provider turn: the events `stream()` yields for that call.
#[derive(Clone)]
pub struct MockTurn {
    pub events: Vec<ProviderEvent>,
}

impl MockTurn {
    /// A turn that emits text then ends the turn naturally.
    pub fn final_text(text: impl Into<String>) -> Self {
        MockTurn {
            events: vec![
                ProviderEvent::Text(text.into()),
                ProviderEvent::Usage(UsageReport {
                    input_tokens: 100,
                    output_tokens: 20,
                    ..Default::default()
                }),
                ProviderEvent::Stop(StopReason::EndTurn),
            ],
        }
    }

    /// A turn that emits a single tool call and stops with `ToolUse`.
    pub fn tool_call(
        id: impl Into<String>,
        name: impl Into<String>,
        input: serde_json::Value,
    ) -> Self {
        let id = id.into();
        let name = name.into();
        MockTurn {
            events: vec![
                ProviderEvent::ToolUseStart {
                    id: id.clone(),
                    name: name.clone(),
                },
                ProviderEvent::ToolUseEnd {
                    id,
                    full_input: input,
                },
                ProviderEvent::Usage(UsageReport {
                    input_tokens: 150,
                    output_tokens: 40,
                    ..Default::default()
                }),
                ProviderEvent::Stop(StopReason::ToolUse),
            ],
        }
    }

    /// A fully custom event list.
    pub fn custom(events: Vec<ProviderEvent>) -> Self {
        MockTurn { events }
    }
}

/// Scripted provider. `stream()` advances through `turns` one per call.
pub struct MockProvider {
    turns: Vec<MockTurn>,
    cursor: Arc<AtomicUsize>,
    /// When true, the provider inserts a short yield between events so a
    /// cancellation test can interrupt mid-stream.
    slow: bool,
}

impl MockProvider {
    pub fn new(turns: Vec<MockTurn>) -> Self {
        MockProvider {
            turns,
            cursor: Arc::new(AtomicUsize::new(0)),
            slow: false,
        }
    }

    /// Insert a per-event delay so a `CancellationToken` can interrupt the
    /// stream partway through (for the cancellation test).
    pub fn slow(mut self) -> Self {
        self.slow = true;
        self
    }

    /// How many turns have been consumed so far.
    pub fn consumed(&self) -> usize {
        self.cursor.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl LlmProvider for MockProvider {
    fn id(&self) -> &str {
        "mock"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            native_tool_use: true,
            prompt_caching: false,
            max_input_tokens: 200_000,
            max_output_tokens: 8_192,
            supports_system: true,
            supports_streaming: true,
            supports_thinking: false,
        }
    }

    async fn stream(
        &self,
        _req: AgentRequest,
        cancel: CancellationToken,
    ) -> Result<BoxStream<'static, ProviderEvent>, ProviderError> {
        let idx = self.cursor.fetch_add(1, Ordering::SeqCst);
        let events = self
            .turns
            .get(idx)
            .map(|t| t.events.clone())
            .unwrap_or_else(|| {
                // Ran out of script — end the turn so a buggy loop can't spin.
                vec![ProviderEvent::Stop(StopReason::EndTurn)]
            });

        let slow = self.slow;
        let s = stream::iter(events).then(move |ev| {
            let cancel = cancel.clone();
            async move {
                if slow {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
                        _ = cancel.cancelled() => {
                            return ProviderEvent::Error(ProviderError::Cancelled);
                        }
                    }
                } else if cancel.is_cancelled() {
                    return ProviderEvent::Error(ProviderError::Cancelled);
                }
                ev
            }
        });

        Ok(s.boxed())
    }

    async fn smoke(&self, _model: &str) -> Result<(), ProviderError> {
        Ok(())
    }

    async fn list_models(&self) -> Result<Vec<String>, ProviderError> {
        Ok(vec![
            "mock-model".to_string(),
            "mock-model-mini".to_string(),
        ])
    }
}

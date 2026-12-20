//! Per-session agent state.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use crate::provider::{Message, UsageReport};

/// Running token/cost accounting for a session.
#[derive(Debug, Default)]
pub struct TokenBudget {
    pub input: AtomicU32,
    pub output: AtomicU32,
    /// Hard cap on output tokens for the whole session; 0 = unlimited.
    pub max_output: u32,
    /// Accumulated estimated cost for the session, in micro-dollars
    /// (1e-6 USD); summed from each [`UsageReport::estimated_cost_usd`].
    cost_micro_usd: AtomicU64,
    /// Optional hard cap on total estimated cost (USD). `None` = unlimited.
    pub max_cost_usd: Option<f64>,
}

impl TokenBudget {
    pub fn new(max_output: u32) -> Self {
        Self::with_caps(max_output, None)
    }

    /// Construct with both an output-token cap (0 = unlimited) and an
    /// optional USD cost cap.
    pub fn with_caps(max_output: u32, max_cost_usd: Option<f64>) -> Self {
        TokenBudget {
            input: AtomicU32::new(0),
            output: AtomicU32::new(0),
            max_output,
            cost_micro_usd: AtomicU64::new(0),
            max_cost_usd,
        }
    }

    pub fn record(&self, u: &UsageReport) {
        self.input.fetch_add(u.input_tokens, Ordering::Relaxed);
        self.output.fetch_add(u.output_tokens, Ordering::Relaxed);
        let micro = (u.estimated_cost_usd * 1_000_000.0).round().max(0.0) as u64;
        self.cost_micro_usd.fetch_add(micro, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u32, u32) {
        (
            self.input.load(Ordering::Relaxed),
            self.output.load(Ordering::Relaxed),
        )
    }

    /// Total accumulated estimated cost so far, in USD.
    pub fn total_cost_usd(&self) -> f64 {
        self.cost_micro_usd.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }

    /// True when the output cap (if any) has been exceeded.
    pub fn exhausted(&self) -> bool {
        self.max_output != 0 && self.output.load(Ordering::Relaxed) >= self.max_output
    }

    /// True when a USD cost cap is set and has been reached.
    pub fn cost_exceeded(&self) -> bool {
        match self.max_cost_usd {
            Some(cap) => self.total_cost_usd() >= cap,
            None => false,
        }
    }
}

/// One agent conversation. Holds the message history and the control knobs
/// the run loop reads each step.
pub struct AgentSession {
    pub id: uuid::Uuid,
    pub model: String,
    pub provider_id: String,
    pub system_prompt: String,
    pub messages: Vec<Message>,
    pub kill_switch: Arc<AtomicBool>,
    pub budget: Arc<TokenBudget>,
    pub max_tool_calls_per_turn: u32,
    /// Audit chain head (hex of the last `this_hash`). Starts as the hex of
    /// a zero hash.
    pub tip_hash: String,
}

impl AgentSession {
    pub fn new(
        model: impl Into<String>,
        provider_id: impl Into<String>,
        system_prompt: String,
    ) -> Self {
        AgentSession {
            id: uuid::Uuid::now_v7(),
            model: model.into(),
            provider_id: provider_id.into(),
            system_prompt,
            messages: Vec::new(),
            kill_switch: Arc::new(AtomicBool::new(false)),
            budget: Arc::new(TokenBudget::new(0)),
            max_tool_calls_per_turn: 25,
            tip_hash: "0".repeat(64),
        }
    }

    pub fn kill(&self) {
        self.kill_switch.store(true, Ordering::Release);
    }

    pub fn is_killed(&self) -> bool {
        self.kill_switch.load(Ordering::Acquire)
    }
}

//! Pipeline = ordered list of `Step`s, each step is one `DecoderOp` in one
//! direction. `run` produces per-step output so the UI can render Burp-style
//! stacked panels.

use crate::op::{Args, Direction, OpError};
use crate::registry::lookup;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    pub op_id: String,
    pub direction: Direction,
    #[serde(default)]
    pub args: Args,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pipeline {
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepOutput {
    pub op_id: String,
    pub direction: Direction,
    pub bytes: Vec<u8>,
    pub printable_ratio: f32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunResult {
    pub steps: Vec<StepOutput>,
    pub final_bytes: Vec<u8>,
}

/// Fraction of bytes in 0x09..=0x0D + 0x20..=0x7E. 1.0 = pure ASCII text.
pub fn printable_ratio(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 1.0;
    }
    let printable = bytes
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
        .count();
    printable as f32 / bytes.len() as f32
}

impl Pipeline {
    pub fn run(&self, input: &[u8]) -> RunResult {
        let mut current: Vec<u8> = input.to_vec();
        let mut steps_out = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            let op = match lookup(&step.op_id) {
                Some(op) => op,
                None => {
                    steps_out.push(StepOutput {
                        op_id: step.op_id.clone(),
                        direction: step.direction,
                        bytes: current.clone(),
                        printable_ratio: printable_ratio(&current),
                        error: Some(format!("unknown op {}", step.op_id)),
                    });
                    break;
                }
            };
            match op.apply(&current, step.direction, &step.args) {
                Ok(out) => {
                    current = out;
                    steps_out.push(StepOutput {
                        op_id: step.op_id.clone(),
                        direction: step.direction,
                        bytes: current.clone(),
                        printable_ratio: printable_ratio(&current),
                        error: None,
                    });
                }
                Err(e) => {
                    steps_out.push(StepOutput {
                        op_id: step.op_id.clone(),
                        direction: step.direction,
                        bytes: current.clone(),
                        printable_ratio: printable_ratio(&current),
                        error: Some(e.to_string()),
                    });
                    break;
                }
            }
        }
        RunResult {
            steps: steps_out,
            final_bytes: current,
        }
    }
}

/// Convenience: run a single op outside of a Pipeline. Used by the JWT tab
/// and Smart-decode harness.
pub fn run_one(
    op_id: &str,
    input: &[u8],
    direction: Direction,
    args: &Args,
) -> Result<Vec<u8>, OpError> {
    let op = lookup(op_id).ok_or_else(|| OpError::UnknownOp(op_id.into()))?;
    op.apply(input, direction, args)
}

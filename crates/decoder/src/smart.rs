//! Heuristic cascade: try plausible decoders in order, stop when no further
//! step improves the output's "looks like text" score by epsilon.

use crate::op::Direction;
use crate::pipeline::{printable_ratio, run_one, RunResult, Step, StepOutput};
use serde::Serialize;
use std::collections::BTreeMap;

const EPSILON: f32 = 0.10;
const MAX_STEPS: usize = 8;

#[derive(Debug, Clone, Serialize)]
pub struct SmartResult {
    pub steps: Vec<StepOutput>,
    pub final_bytes: Vec<u8>,
    pub recognised: Vec<String>,
}

fn looks_like_jwt(input: &[u8]) -> bool {
    let s = match std::str::from_utf8(input) {
        Ok(s) => s.trim(),
        Err(_) => return false,
    };
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return false;
    }
    s.starts_with("eyJ") && parts.iter().all(|p| !p.is_empty())
}

fn looks_like_gzip(input: &[u8]) -> bool {
    input.len() >= 3 && input[0] == 0x1F && input[1] == 0x8B && input[2] == 0x08
}

fn looks_like_zlib(input: &[u8]) -> bool {
    input.len() >= 2 && (input[0] & 0x0F) == 0x08 && {
        let cmf = input[0] as u16;
        let flg = input[1] as u16;
        ((cmf << 8) | flg).is_multiple_of(31)
    }
}

fn looks_like_zstd(input: &[u8]) -> bool {
    input.len() >= 4 && input[0] == 0x28 && input[1] == 0xB5 && input[2] == 0x2F && input[3] == 0xFD
}

fn looks_like_brotli(input: &[u8]) -> bool {
    // Brotli has no magic; only try if other compressors don't fit.
    !looks_like_gzip(input) && !looks_like_zlib(input) && !looks_like_zstd(input)
}

fn looks_like_hex(input: &[u8]) -> bool {
    let trimmed: Vec<u8> = input
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    !trimmed.is_empty()
        && trimmed.len().is_multiple_of(2)
        && trimmed.iter().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_b64(input: &[u8]) -> bool {
    let s: Vec<u8> = input
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if s.len() < 4 {
        return false;
    }
    s.iter().all(|&b| {
        b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'-' || b == b'_' || b == b'='
    }) && (s.len().is_multiple_of(4) || s.iter().any(|&b| b == b'-' || b == b'_'))
}

fn looks_like_url_encoded(input: &[u8]) -> bool {
    let s = match std::str::from_utf8(input) {
        Ok(s) => s,
        Err(_) => return false,
    };
    s.contains('%')
        && s.as_bytes()
            .windows(3)
            .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

fn looks_like_html_entity(input: &[u8]) -> bool {
    let s = match std::str::from_utf8(input) {
        Ok(s) => s,
        Err(_) => return false,
    };
    s.contains('&')
        && (s.contains(';')
            && (s.contains("&#")
                || s.contains("&amp")
                || s.contains("&lt")
                || s.contains("&gt")
                || s.contains("&quot")))
}

/// One pass: pick the best applicable transform and apply it. Returns
/// `Some((op_id, output))` if it found one, `None` to stop the cascade.
fn try_one(input: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let args: BTreeMap<String, String> = BTreeMap::new();
    if looks_like_jwt(input) {
        if let Ok(out) = run_one("jwt", input, Direction::Decode, &args) {
            return Some(("jwt", out));
        }
    }
    if looks_like_gzip(input) {
        if let Ok(out) = run_one("gzip", input, Direction::Decode, &args) {
            return Some(("gzip", out));
        }
    }
    if looks_like_zstd(input) {
        if let Ok(out) = run_one("zstd", input, Direction::Decode, &args) {
            return Some(("zstd", out));
        }
    }
    if looks_like_zlib(input) {
        if let Ok(out) = run_one("zlib", input, Direction::Decode, &args) {
            return Some(("zlib", out));
        }
    }
    if looks_like_url_encoded(input) {
        if let Ok(out) = run_one("url", input, Direction::Decode, &args) {
            // Only accept if decoding actually changed the bytes.
            if out.as_slice() != input {
                return Some(("url", out));
            }
        }
    }
    if looks_like_html_entity(input) {
        if let Ok(out) = run_one("html-entities", input, Direction::Decode, &args) {
            if out.as_slice() != input {
                return Some(("html-entities", out));
            }
        }
    }
    if looks_like_b64(input) {
        if let Ok(out) = run_one("base64", input, Direction::Decode, &args) {
            if !out.is_empty() {
                return Some(("base64", out));
            }
        }
    }
    if looks_like_hex(input) {
        if let Ok(out) = run_one("hex", input, Direction::Decode, &args) {
            if !out.is_empty() {
                return Some(("hex", out));
            }
        }
    }
    let _ = looks_like_brotli; // silence dead-code warning until promoted
    None
}

fn next_step_recognises(output: &[u8]) -> bool {
    looks_like_jwt(output)
        || looks_like_gzip(output)
        || looks_like_zstd(output)
        || looks_like_zlib(output)
}

/// Run the cascade until either no candidate matches, the printable ratio
/// drops noticeably, or we hit `MAX_STEPS`.
pub fn smart_decode(input: &[u8]) -> SmartResult {
    let mut current: Vec<u8> = input.to_vec();
    let mut steps_out: Vec<StepOutput> = Vec::new();
    let mut recognised: Vec<String> = Vec::new();
    let mut prev_ratio = printable_ratio(&current);
    while steps_out.len() < MAX_STEPS {
        let next = match try_one(&current) {
            Some(p) => p,
            None => break,
        };
        let (op_id, output) = next;
        let new_ratio = printable_ratio(&output);
        // For text→text stages (url decode, html entities, hex) we expect the
        // printable ratio to stay high. For wrapping stages (base64, jwt) we
        // accept a drop if the resulting bytes are themselves recognised as
        // another known wrapping (e.g. base64 of gzip).
        let is_text_stage = matches!(op_id, "url" | "html-entities" | "hex");
        if is_text_stage && new_ratio + EPSILON < prev_ratio {
            break;
        }
        if matches!(op_id, "base64" | "base64-url" | "base64-nopad")
            && new_ratio + EPSILON < prev_ratio
            && !next_step_recognises(&output)
        {
            break;
        }
        recognised.push(op_id.into());
        current = output;
        steps_out.push(StepOutput {
            op_id: op_id.into(),
            direction: Direction::Decode,
            bytes: current.clone(),
            printable_ratio: new_ratio,
            error: None,
        });
        prev_ratio = new_ratio;
    }
    SmartResult {
        steps: steps_out,
        final_bytes: current,
        recognised,
    }
}

/// Build a `Pipeline` matching what `smart_decode` did, so the UI can drop the
/// chain into the manual editor.
pub fn smart_to_pipeline(result: &SmartResult) -> Vec<Step> {
    result
        .steps
        .iter()
        .map(|s| Step {
            op_id: s.op_id.clone(),
            direction: Direction::Decode,
            args: BTreeMap::new(),
        })
        .collect()
}

/// Convert the smart-decode output into the same shape `Pipeline::run` would
/// produce, for the UI to render uniformly.
pub fn as_run_result(result: SmartResult) -> RunResult {
    RunResult {
        steps: result.steps,
        final_bytes: result.final_bytes,
    }
}

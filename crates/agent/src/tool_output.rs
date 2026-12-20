//! Shapes tool results for the model: readable text instead of base64, and
//! bounded sizes. A result is resent on every request of the chat, so one
//! large body would otherwise fill the context window for good.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{Map, Value};

use crate::provider::{ContentBlock, Message};

/// Largest single string in a result. A multiple of 4, so base64 cut here
/// still decodes.
const MAX_FIELD: usize = 12 * 1024;
/// Largest whole result.
const MAX_RESULT: usize = 32 * 1024;
/// Base64 up to this size is kept next to its decoded text, so the model can
/// pass a request back to a tool unchanged.
const MAX_ECHOED_B64: usize = 4 * 1024;
/// Total tool output kept in one request; the oldest results go first.
const MAX_HISTORY: usize = 256 * 1024;

const REMOVED: &str = "[Old tool result removed to save space. Call the tool again if needed.]";

/// The longest prefix of `s` within `max` bytes that ends on a char boundary.
pub(crate) fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Wrap a tool's JSON result for the model.
pub(crate) fn result_text(tool: &str, value: Value) -> String {
    let mut shortened = false;
    let text = shape(value, &mut shortened).to_string();
    envelope(tool, &text, shortened)
}

/// Wrap a tool's error for the model.
pub(crate) fn error_text(tool: &str, err: &str) -> String {
    envelope(tool, err, false)
}

fn envelope(tool: &str, text: &str, shortened: bool) -> String {
    let kept = cut(text, MAX_RESULT);
    let mut out = crate::context::wrap_untrusted(tool, kept);
    // Outside the envelope, where target bytes cannot forge it.
    if shortened || kept.len() < text.len() {
        out.push_str("\n[Result truncated: it was too large to include in full.]");
    }
    out
}

fn shape(value: Value, shortened: &mut bool) -> Value {
    match value {
        Value::String(s) if s.len() > MAX_FIELD => {
            *shortened = true;
            Value::String(format!(
                "{}[truncated, {} bytes in total]",
                cut(&s, MAX_FIELD),
                s.len()
            ))
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(|v| shape(v, shortened)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, v) in map {
                if let (Some(name), Some(b64)) = (key.strip_suffix("_b64"), v.as_str()) {
                    if let Some(text) = decode_text(b64) {
                        let echo = b64.len() <= MAX_ECHOED_B64;
                        out.insert(
                            format!("{name}_text"),
                            shape(Value::String(text), shortened),
                        );
                        if !echo {
                            continue;
                        }
                    }
                }
                out.insert(key, shape(v, shortened));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Decode base64 that holds readable UTF-8; `None` for binary data.
fn decode_text(b64: &str) -> Option<String> {
    let mut bytes = STANDARD.decode(b64).ok()?;
    if let Err(e) = std::str::from_utf8(&bytes) {
        // A tool's own size cap can split the last character.
        if e.error_len().is_some() {
            return None;
        }
        let valid = e.valid_up_to();
        bytes.truncate(valid);
    }
    let text = String::from_utf8(bytes).ok()?;
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))
        .then_some(text)
}

/// Replace the oldest tool results once their total passes [`MAX_HISTORY`].
/// This also recovers stored chats that hold oversized results.
pub(crate) fn trim_history(messages: &mut [Message]) {
    let mut total = 0usize;
    for block in messages
        .iter_mut()
        .rev()
        .flat_map(|m| m.content.iter_mut().rev())
    {
        if let ContentBlock::ToolResult { text, .. } = block {
            total = total.saturating_add(text.len());
            if total > MAX_HISTORY {
                *text = REMOVED.to_string();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn large_text_body_is_sent_as_truncated_text() {
        let body = format!("HTTP/1.1 200 OK\r\n\r\n{}", "é".repeat(500_000));
        let out = result_text(
            "proxy.get_exchange",
            json!({ "response_b64": STANDARD.encode(&body) }),
        );
        assert!(out.len() < MAX_RESULT + 1024, "{} bytes", out.len());
        assert!(out.contains("HTTP/1.1 200 OK"));
        assert!(!out.contains("response_b64"));
        assert!(out.ends_with("[Result truncated: it was too large to include in full.]"));
    }

    #[test]
    fn small_request_keeps_its_base64_and_binary_stays_base64() {
        let req = STANDARD.encode("GET / HTTP/1.1\r\n\r\n");
        let bin = STANDARD.encode([0u8, 159, 146, 150]);
        let mut shortened = false;
        let out = shape(
            json!({ "request_b64": req, "icon_b64": bin }),
            &mut shortened,
        );
        assert_eq!(
            out,
            json!({
                "request_text": "GET / HTTP/1.1\r\n\r\n",
                "request_b64": req,
                "icon_b64": bin,
            })
        );
        assert!(!shortened);
    }

    #[test]
    fn many_small_rows_and_errors_are_capped_too() {
        let rows: Vec<_> = (0..20_000).map(|i| json!({ "id": i })).collect();
        for out in [
            result_text("t", json!(rows)),
            error_text("t", &"é".repeat(MAX_RESULT)),
        ] {
            assert!(out.len() < MAX_RESULT + 1024);
            assert!(out.contains("[Result truncated"));
        }
    }

    #[test]
    fn oldest_results_are_dropped_first() {
        let big = "x".repeat(MAX_HISTORY / 2);
        let mut messages: Vec<Message> = ["a", "b", "c"]
            .iter()
            .map(|id| Message::tool_result(*id, big.clone(), false))
            .collect();
        trim_history(&mut messages);
        let removed: Vec<bool> = messages
            .iter()
            .map(|m| {
                matches!(&m.content[0], ContentBlock::ToolResult { text, .. } if text == REMOVED)
            })
            .collect();
        assert_eq!(removed, [true, false, false]);
    }
}

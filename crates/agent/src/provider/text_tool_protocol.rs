//! Tool-use fallback for OpenAI-compat servers whose model doesn't reliably
//! emit native tool calls. When `CompatFlags.native_tool_use == false` the
//! model is asked (see [`system_prompt_appendix`]) to emit calls as a JSON
//! object on its own line inside a `<tool_call>` … `</tool_call>` block, which
//! [`TextToolSplitter`] extracts from the streaming text.

use super::{ProviderEvent, ToolSchema};
use uuid::Uuid;

/// Longest prefix of `tag` that `buf` ends with (used to hold back a
/// partial open-tag that might complete on the next chunk). Returns the
/// index up to which `buf` is safe to flush as plain text.
fn safe_yield_end(buf: &str, tag: &str) -> usize {
    let max_check = buf.len().min(tag.len().saturating_sub(1));
    for k in (1..=max_check).rev() {
        if buf.as_bytes()[buf.len() - k..] == tag.as_bytes()[..k] {
            return buf.len() - k;
        }
    }
    buf.len()
}

#[derive(Default)]
pub struct TextToolSplitter {
    buf: String,
    in_tool: bool,
    tool_buf: String,
    had: bool,
}

const OPEN: &str = "<tool_call>";
const CLOSE: &str = "</tool_call>";

impl TextToolSplitter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn had_tool_calls(&self) -> bool {
        self.had
    }

    /// Feed one streaming text chunk; return any events it completes.
    pub fn feed(&mut self, chunk: &str) -> Vec<ProviderEvent> {
        let mut out = Vec::new();
        self.buf.push_str(chunk);
        loop {
            if !self.in_tool {
                if let Some(idx) = self.buf.find(OPEN) {
                    let pre: String = self.buf.drain(..idx).collect();
                    if !pre.is_empty() {
                        out.push(ProviderEvent::Text(pre));
                    }
                    self.buf.drain(..OPEN.len());
                    self.in_tool = true;
                    self.tool_buf.clear();
                } else {
                    // Hold back any suffix of `buf` that could still grow
                    // into a `<tool_call>` open tag once more bytes arrive.
                    let safe_until = safe_yield_end(&self.buf, OPEN);
                    if safe_until > 0 {
                        let body: String = self.buf.drain(..safe_until).collect();
                        out.push(ProviderEvent::Text(body));
                    }
                    return out;
                }
            } else if let Some(idx) = self.buf.find(CLOSE) {
                let body: String = self.buf.drain(..idx).collect();
                self.buf.drain(..CLOSE.len());
                self.tool_buf.push_str(&body);
                self.in_tool = false;
                out.extend(self.finalize_tool_block());
            } else {
                let body = std::mem::take(&mut self.buf);
                self.tool_buf.push_str(&body);
                return out;
            }
        }
    }

    /// Drain any buffered trailing text at end of stream.
    pub fn flush(&mut self) -> Vec<ProviderEvent> {
        let mut out = Vec::new();
        if !self.buf.is_empty() && !self.in_tool {
            // A trailing, never-closed "<tool_call>" is swallowed.
            out.push(ProviderEvent::Text(std::mem::take(&mut self.buf)));
        }
        out
    }

    fn finalize_tool_block(&mut self) -> Vec<ProviderEvent> {
        let body = self.tool_buf.trim().to_string();
        self.tool_buf.clear();
        let parsed: serde_json::Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => return vec![],
        };
        let id = parsed
            .get("id")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| format!("call_{}", Uuid::now_v7()));
        let name = match parsed.get("name").and_then(|v| v.as_str()) {
            Some(n) => n.to_string(),
            None => return vec![],
        };
        let input = parsed
            .get("input")
            .or_else(|| parsed.get("arguments"))
            .cloned()
            .unwrap_or(serde_json::json!({}));
        self.had = true;
        vec![
            ProviderEvent::ToolUseStart {
                id: id.clone(),
                name,
            },
            ProviderEvent::ToolUseEnd {
                id,
                full_input: input,
            },
        ]
    }
}

/// One call in the form the model is asked to emit, for replaying history.
pub fn render_call(id: &str, name: &str, input: &serde_json::Value) -> String {
    let call = serde_json::json!({ "id": id, "name": name, "input": input });
    format!("\n{OPEN}\n{call}\n{CLOSE}")
}

/// A tool's output, sent back as an ordinary message.
pub fn render_result(id: &str, text: &str) -> String {
    format!("Result of tool call {id}:\n{text}")
}

/// System-prompt appendix: the text tool-call protocol and the tools on offer.
pub fn system_prompt_appendix(tools: &[ToolSchema]) -> String {
    let mut out = "\n\n# Tool calls\n\
You can call tools. To call one, emit a block exactly like this on its own \
line and nothing else inside it:\n\
<tool_call>\n\
{\"id\":\"call-1\",\"name\":\"<tool_name>\",\"input\":{ ... }}\n\
</tool_call>\n\
Use the tool's canonical dotted name (e.g. proxy.list_requests). Put the \
arguments object under \"input\". Emit normal prose outside these blocks; \
after a tool result is returned, continue.\n\n\
# Tools\n\
Each line is a tool name, what it does, and the JSON schema of its input.\n"
        .to_string();
    for t in tools {
        out.push_str(&format!(
            "- {}: {} {}\n",
            t.name, t.description, t.input_schema
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(events: &[ProviderEvent]) -> String {
        let mut s = String::new();
        for e in events {
            if let ProviderEvent::Text(t) = e {
                s.push_str(t);
            }
        }
        s
    }

    #[test]
    fn passthrough_text() {
        let mut s = TextToolSplitter::new();
        let mut all = Vec::new();
        all.extend(s.feed("hello "));
        all.extend(s.feed("world"));
        all.extend(s.flush());
        assert_eq!(texts(&all), "hello world");
        assert!(!s.had_tool_calls());
    }

    #[test]
    fn extracts_tool_call_with_surrounding_text() {
        let mut s = TextToolSplitter::new();
        let mut all = Vec::new();
        all.extend(s.feed("ok "));
        all.extend(
            s.feed(r#"<tool_call>{"id":"x","name":"a.b","input":{"k":1}}</tool_call> done"#),
        );
        all.extend(s.flush());
        assert!(s.had_tool_calls());
        // Surrounding text is preserved.
        assert_eq!(texts(&all), "ok  done");
        let starts = all
            .iter()
            .filter(|e| matches!(e, ProviderEvent::ToolUseStart { .. }))
            .count();
        assert_eq!(starts, 1);
        let ends: Vec<_> = all
            .iter()
            .filter(|e| matches!(e, ProviderEvent::ToolUseEnd { .. }))
            .collect();
        assert_eq!(ends.len(), 1);
        if let ProviderEvent::ToolUseEnd { id, full_input } = ends[0] {
            assert_eq!(id, "x");
            assert_eq!(full_input["k"], 1);
        }
    }

    #[test]
    fn start_carries_tool_name() {
        let mut s = TextToolSplitter::new();
        let all = s.feed(r#"<tool_call>{"name":"proxy.status","input":{}}</tool_call>"#);
        let start = all
            .iter()
            .find_map(|e| match e {
                ProviderEvent::ToolUseStart { name, .. } => Some(name.clone()),
                _ => None,
            })
            .expect("a ToolUseStart");
        assert_eq!(start, "proxy.status");
    }

    #[test]
    fn handles_chunked_open_tag() {
        let mut s = TextToolSplitter::new();
        let mut all = Vec::new();
        all.extend(s.feed("ok <tool"));
        all.extend(s.feed("_call>"));
        all.extend(s.feed(r#"{"name":"a","input":{}}</tool_call>"#));
        all.extend(s.flush());
        assert_eq!(texts(&all), "ok ");
        assert!(s.had_tool_calls());
    }
}

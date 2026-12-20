//! Regression: `ContentBlock::Text` must serialize.
//!
//! It was a `#[serde(tag = "kind")]` enum with a newtype variant
//! `Text(String)`. serde cannot represent an internally-tagged newtype that
//! wraps a scalar, so `serde_json::to_string` returned an error — which the
//! persistence layer swallowed with `unwrap_or_default()`, storing `""` for
//! every text message and blanking agent history on reload. The variant is
//! now a struct variant `Text { text }`; these tests pin that it round-trips
//! and matches the `{ "kind": "text", "text": … }` shape the UI restores.

use artemis_agent::provider::{ContentBlock, Message, Role};

#[test]
fn text_block_serializes_and_round_trips() {
    let block = ContentBlock::Text {
        text: "hello there".into(),
    };
    let json = serde_json::to_value(&block).expect("text block must serialize");
    assert_eq!(json["kind"], "text");
    assert_eq!(json["text"], "hello there");

    let back: ContentBlock = serde_json::from_value(json).unwrap();
    match back {
        ContentBlock::Text { text } => assert_eq!(text, "hello there"),
        other => panic!("round-trip changed the variant: {other:?}"),
    }
}

#[test]
fn message_content_vec_with_text_serializes_nonempty() {
    // This is exactly what the persistence layer does
    // (`serde_json::to_string(&msg.content)`); it must not error or empty out.
    let msg = Message::user_text("remember this");
    let s = serde_json::to_string(&msg.content).expect("content vec must serialize");
    assert!(s.contains("\"kind\":\"text\""), "got: {s}");
    assert!(s.contains("remember this"), "got: {s}");

    let back: Vec<ContentBlock> = serde_json::from_str(&s).unwrap();
    assert_eq!(back.len(), 1);
    assert!(matches!(msg.role, Role::User));
}

#[test]
fn mixed_content_with_tool_use_still_serializes() {
    let content = vec![
        ContentBlock::Text {
            text: "calling a tool".into(),
        },
        ContentBlock::ToolUse {
            id: "t1".into(),
            name: "proxy.status".into(),
            input: serde_json::json!({}),
        },
    ];
    let s = serde_json::to_string(&content).expect("mixed content must serialize");
    let back: Vec<ContentBlock> = serde_json::from_str(&s).unwrap();
    assert_eq!(back.len(), 2);
}

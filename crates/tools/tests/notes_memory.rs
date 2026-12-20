//! Working-memory isolation for `notes.remember` / `notes.recall`.
//!
//! These tools key their storage bucket off `ctx.client` (see
//! `crates/tools/src/notes.rs::session_key`). The in-app agent now passes the
//! chat **session id** as the bus `client`, so each chat gets its own bucket.
//! This test dispatches through the registry exactly as production does, with
//! two different `client` ids, and proves the two buckets never see each
//! other's notes.

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{notes, AppDeps};
use serde_json::json;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    reg.register(notes::NotesRemember);
    reg.register(notes::NotesRecall);
    reg
}

/// Recall all notes for a given `client`, returning their `content` strings.
async fn recall_contents(reg: &ToolRegistry<AppDeps>, deps: &AppDeps, client: &str) -> Vec<String> {
    let out = reg
        .dispatch(
            "notes.recall",
            json!({}),
            deps,
            &AutoAllowGateway,
            "agent",
            client,
        )
        .await
        .expect("notes.recall");
    out["items"]
        .as_array()
        .expect("items array")
        .iter()
        .map(|i| i["content"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn two_client_ids_get_isolated_memory() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Two chat sessions (= two different bus `client` ids) each pin a note.
    reg.dispatch(
        "notes.remember",
        json!({ "kind": "fact", "content": "session-A secret" }),
        &h.deps,
        &AutoAllowGateway,
        "agent",
        "session-A",
    )
    .await
    .expect("remember A");

    reg.dispatch(
        "notes.remember",
        json!({ "kind": "fact", "content": "session-B secret" }),
        &h.deps,
        &AutoAllowGateway,
        "agent",
        "session-B",
    )
    .await
    .expect("remember B");

    // Each session recalls ONLY its own note.
    let a = recall_contents(&reg, &h.deps, "session-A").await;
    assert_eq!(
        a,
        vec!["session-A secret".to_string()],
        "A sees only its own"
    );

    let b = recall_contents(&reg, &h.deps, "session-B").await;
    assert_eq!(
        b,
        vec!["session-B secret".to_string()],
        "B sees only its own"
    );

    // A third, never-written session sees nothing.
    let c = recall_contents(&reg, &h.deps, "session-C").await;
    assert!(c.is_empty(), "an unused session has an empty bucket");
}

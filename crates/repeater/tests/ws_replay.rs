//! Integration tests for the outbound WebSocket frame replay.
//!
//! Stands up an in-process `tokio-tungstenite` echo server, replays a text
//! frame with an allow-all scope, and asserts the echoed S2C frame is
//! persisted in `WsFrameStore`. Also asserts an out-of-scope target is refused
//! at connect (before any socket is opened).

use std::sync::Arc;

use artemis_history::{BlobStore, IngestActor, WsFrameStore};
use artemis_repeater::{ws_replay, WsOpcode, WsOutFrame, WsReplay};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use tokio::net::TcpListener;

fn scope(rules: Vec<ScopeRule>) -> ScopeGuard {
    let compiled = CompiledScope::compile(&ScopeConfig { rules }).expect("compile scope");
    ScopeGuard::new(compiled)
}

fn allow_all() -> Vec<ScopeRule> {
    vec![ScopeRule {
        include: true,
        host_suffix: Some(String::new()),
        host_regex: None,
        path_prefix: None,
        https_only: false,
    }]
}

fn only_host(suffix: &str) -> Vec<ScopeRule> {
    vec![ScopeRule {
        include: true,
        host_suffix: Some(suffix.into()),
        host_regex: None,
        path_prefix: None,
        https_only: false,
    }]
}

fn frame_store() -> (WsFrameStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (actor, _ingest, pool) =
        IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
    // Keep the ingest actor alive on the runtime so the mpsc channel it owns
    // doesn't close under us (mirrors the WsFrameStore unit tests' setup).
    tokio::spawn(async move {
        let _ = actor.run().await;
    });
    let blobs = Arc::new(BlobStore::open(dir.path().join("blobs")).unwrap());
    (WsFrameStore::new(pool, blobs), dir)
}

/// Bind an echo server on an ephemeral port. Returns the chosen port; every
/// text/binary frame received on a connection is echoed back verbatim.
async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_close() {
                        break;
                    }
                    if msg.is_text() || msg.is_binary() {
                        let _ = ws.send(msg).await;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn replay_text_frame_is_echoed_and_persisted() {
    let port = spawn_echo_server().await;
    let (store, _dir) = frame_store();
    let scope = scope(allow_all());

    let replay = WsReplay {
        scheme: "ws".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        frames: vec![WsOutFrame {
            opcode: WsOpcode::Text,
            payload: b"replay-me".to_vec(),
        }],
    };

    // allow_private = true: the test server is on 127.0.0.1 (the SSRF guard
    // rejects loopback otherwise), mirroring how the lab/self-hosted path opts in.
    let exchange_id = ws_replay(&scope, &store, replay, true)
        .await
        .expect("ws_replay should succeed in scope");

    let frames = store.list_frames(&exchange_id, None, 1000).unwrap();

    // The sent frame is persisted C2S.
    let sent: Vec<_> = frames.iter().filter(|f| f.direction == "c2s").collect();
    assert_eq!(sent.len(), 1, "exactly one sent frame");
    assert_eq!(
        sent[0].bytes.as_ref().unwrap(),
        &Bytes::from_static(b"replay-me")
    );

    // The echoed frame is captured S2C.
    let received: Vec<_> = frames.iter().filter(|f| f.direction == "s2c").collect();
    assert!(
        received
            .iter()
            .any(|f| f.bytes.as_ref().map(|b| b.as_ref()) == Some(b"replay-me".as_ref())),
        "echoed S2C frame must be persisted, got: {received:?}"
    );
    // Text opcode round-trips.
    assert!(received.iter().all(|f| f.opcode == 1));
}

#[tokio::test]
async fn out_of_scope_target_is_refused_before_connect() {
    // A live echo server exists, but the scope excludes it: the refusal must
    // come from scope gating, not from a transport error.
    let port = spawn_echo_server().await;
    let (store, _dir) = frame_store();
    let scope = scope(only_host("example.com"));

    let replay = WsReplay {
        scheme: "ws".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        frames: vec![WsOutFrame {
            opcode: WsOpcode::Text,
            payload: b"nope".to_vec(),
        }],
    };

    let err = ws_replay(&scope, &store, replay, true)
        .await
        .expect_err("out-of-scope target must be refused");
    assert!(
        err.to_string().contains("out of scope"),
        "refusal should be the scope gate, got: {err}"
    );
}

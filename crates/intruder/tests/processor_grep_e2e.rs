//! End-to-end: payload processors and grep rules drive a full attack and
//! the results carry the expected processed bodies + grep columns.

use artemis_intruder::{
    attack, AttackConfig, AttackType, B64Flavour, ExtractRule, GrepConfig, IntruderStore,
    MatchRule, PayloadSet, ProcessorConfig, Scope,
};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;

async fn start_test_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let svc = service_fn(echo_handler);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn echo_handler(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // Echo path + Set a synthetic Set-Cookie header keyed off the path so
    // grep extract has something to find.
    let path = req.uri().path().to_string();
    let last = path.rsplit('/').next().unwrap_or("").to_string();
    let body = if last.contains("admin") {
        format!("{{\"role\":\"admin\",\"path\":\"{path}\"}}")
    } else {
        format!("{{\"role\":\"user\",\"path\":\"{path}\"}}")
    };
    Ok(Response::builder()
        .status(200)
        .header("set-cookie", format!("session=token{last}"))
        .header("content-length", body.len().to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

fn allow_all_scope() -> Arc<ScopeGuard> {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            include: true,
            host_suffix: Some(String::new()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }],
    };
    Arc::new(ScopeGuard::new(CompiledScope::compile(&cfg).unwrap()))
}

#[tokio::test]
async fn skip_if_matches_drops_rows() {
    let addr = start_test_server().await;
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());

    let template = format!(
        "GET /api/§p§ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from(template.into_bytes()),
        opaque_body: Bytes::new(),
        attack_type: AttackType::Sniper,
        payload_sets: vec![PayloadSet::List {
            values: vec!["a".into(), "b".into(), "admin".into(), "c".into()],
        }],
        concurrency: Some(2),
        timeout_ms: Some(5_000),
        auto_content_length: true,
        processor_configs: vec![ProcessorConfig::SkipIfMatches {
            pattern: "admin".into(),
        }],
        grep_config: None,
    };

    let id = attack::drain_to_completion(store.clone(), engine, cfg)
        .await
        .unwrap();
    let attack_state = store.get(id).expect("attack persisted");
    let rows = attack_state.results_page(0, 100);

    // 4 inputs minus the "admin" skip = 3 rows hit the wire.
    assert_eq!(rows.len(), 3, "rows: {rows:?}");
    assert!(rows.iter().all(|r| !r.payload_preview.contains("admin")));
}

#[tokio::test]
async fn grep_match_and_extract_populate_columns() {
    let addr = start_test_server().await;
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());

    let template = format!(
        "GET /api/§p§ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from(template.into_bytes()),
        opaque_body: Bytes::new(),
        attack_type: AttackType::Sniper,
        payload_sets: vec![PayloadSet::List {
            values: vec![
                "alice".into(),
                "admin1".into(),
                "bob".into(),
                "admin2".into(),
            ],
        }],
        concurrency: Some(2),
        timeout_ms: Some(5_000),
        auto_content_length: true,
        processor_configs: vec![],
        grep_config: Some(GrepConfig {
            match_rule: Some(MatchRule {
                pattern: "\"role\":\"admin\"".into(),
                scope: Scope::BodyOnly,
                negate: false,
                case_insensitive: false,
            }),
            extract_rules: vec![ExtractRule {
                name: "session".into(),
                pattern: "session=([a-zA-Z0-9]+)".into(),
                scope: Scope::HeadersOnly,
                group: 1,
                case_insensitive: false,
            }],
        }),
    };

    let id = attack::drain_to_completion(store.clone(), engine, cfg)
        .await
        .unwrap();
    let attack_state = store.get(id).expect("attack persisted");
    let rows = attack_state.results_page(0, 100);
    assert_eq!(rows.len(), 4);

    let matched_count = rows.iter().filter(|r| r.grep_matched).count();
    assert_eq!(matched_count, 2, "rows: {rows:?}");

    for r in &rows {
        assert_eq!(r.extracted.len(), 1);
        let session = r.extracted[0].as_deref().unwrap_or("");
        assert!(
            session.starts_with("token"),
            "row {} extracted={:?}",
            r.seq,
            r.extracted
        );
    }
    assert_eq!(attack_state.extracted_columns, vec!["session".to_string()]);
}

#[tokio::test]
async fn base64_encode_processor_emits_correct_content_length() {
    let addr = start_test_server().await;
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());

    // POST template — recompute_content_length must run AFTER the
    // base64-encode processor so the on-the-wire body length matches the
    // header.
    let template = format!(
        "POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n§p§",
        addr.port()
    );
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from(template.into_bytes()),
        opaque_body: Bytes::new(),
        attack_type: AttackType::Sniper,
        payload_sets: vec![PayloadSet::List {
            values: vec!["short".into(), "muchlongerstring".into()],
        }],
        concurrency: Some(1),
        timeout_ms: Some(5_000),
        auto_content_length: true,
        processor_configs: vec![ProcessorConfig::Base64Encode {
            flavour: B64Flavour::Standard,
        }],
        grep_config: None,
    };

    let id = attack::drain_to_completion(store.clone(), engine, cfg)
        .await
        .unwrap();
    let attack_state = store.get(id).expect("attack persisted");
    // Both rows should land successfully (no truncated framing → no
    // hyper "expected more body" error → status 200).
    let rows = attack_state.results_page(0, 100);
    assert_eq!(rows.len(), 2);
    for r in &rows {
        assert_eq!(
            r.status, 200,
            "row {} payload {} status {}",
            r.seq, r.payload_preview, r.status
        );
    }
}

#[tokio::test]
async fn grep_reads_compressed_and_chunked_bodies() {
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"role=admin token=abc123").unwrap();
    let gz = gz.finish().unwrap();
    let mut gzip_chunked =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for part in gz.chunks(9) {
        gzip_chunked.extend(format!("{:x}\r\n", part.len()).bytes());
        gzip_chunked.extend(part);
        gzip_chunked.extend(b"\r\n");
    }
    gzip_chunked.extend(b"0\r\n\r\n");
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    7\r\nrole=ad\r\n10\r\nmin token=abc123\r\n0\r\n\r\n"
        .to_vec();

    for wire in [gzip_chunked, chunked] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let wire_len = wire.len();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.read(&mut [0u8; 4096]).await;
                let _ = s.write_all(&wire).await;
            }
        });
        let store = Arc::new(IntruderStore::new());
        let id = attack::drain_to_completion(
            store.clone(),
            SendEngine::new(allow_all_scope()).allow_private_targets(true),
            AttackConfig {
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port,
                raw_template: Bytes::from("GET /§p§ HTTP/1.1\r\nHost: t\r\n\r\n"),
                payload_sets: vec![PayloadSet::List {
                    values: vec!["a".into()],
                }],
                grep_config: Some(GrepConfig {
                    match_rule: Some(MatchRule {
                        pattern: "role=admin".into(),
                        scope: Scope::BodyOnly,
                        case_insensitive: false,
                        negate: false,
                    }),
                    extract_rules: vec![
                        ExtractRule {
                            name: "token".into(),
                            pattern: "token=(\\w+)".into(),
                            scope: Scope::BodyOnly,
                            group: 1,
                            case_insensitive: false,
                        },
                        ExtractRule {
                            name: "framing".into(),
                            pattern: "Transfer-Encoding: (\\w+)".into(),
                            scope: Scope::HeadersOnly,
                            group: 1,
                            case_insensitive: false,
                        },
                    ],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let attack = store.get(id).unwrap();
        let rows = attack.rows.lock();
        assert!(rows[0].grep_matched);
        assert_eq!(
            rows[0].extracted,
            [Some("abc123".to_string()), Some("chunked".to_string())]
        );
        assert_eq!(rows[0].response_length, wire_len as u64);
    }
}

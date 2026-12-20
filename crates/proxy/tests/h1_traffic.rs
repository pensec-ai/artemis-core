//! What a browser needs from the proxy over HTTP/1.1, on real sockets.

mod common;

use artemis_proxy::{RewriteDirection, RewriteTarget};
use common::*;
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::{Message, Role};
use tokio_tungstenite::WebSocketStream;

const MIB: usize = 1024 * 1024;

/// Serve `response` to every request, then close without a TLS close_notify.
async fn canned(alpn: Option<&[u8]>, response: Vec<u8>) -> std::net::SocketAddr {
    let response = Arc::new(response);
    serve(alpn, move |mut conn| {
        let response = response.clone();
        async move {
            read_head(&mut conn).await;
            let _ = conn.write_all(&response).await;
            let _ = conn.flush().await;
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_downloads_are_byte_exact_and_capture_is_capped() {
    let data = noise(20 * MIB);
    let length = format!("Content-Length: {}\r\n", data.len());
    for (headers, body) in [
        (length.as_str(), data.clone()),
        ("Transfer-Encoding: chunked\r\n", chunked(&data, 70_000)),
        ("", data.clone()),
    ] {
        let mut response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n").into_bytes();
        response.extend_from_slice(&body);
        for tls in [false, true] {
            // With responses intercepted, the proxy starts buffering and has to
            // fall back to streaming.
            for intercept in [false, true] {
                let alpn = tls.then_some(&b"http/1.1"[..]);
                let server = canned(alpn, response.clone()).await;
                let proxy = Proxy::start().await;
                if intercept {
                    proxy.intercept_responses();
                }
                let mut client: Conn = if tls {
                    proxy.h1_tls(server).await
                } else {
                    Box::new(proxy.connect().await)
                };
                let origin = if tls {
                    String::new()
                } else {
                    format!("http://{server}")
                };
                let req = format!(
                    "GET {origin}/big HTTP/1.1\r\nHost: {server}\r\nConnection: close\r\n\r\n"
                );
                send(&mut client, req).await;
                let got = read_to_end(&mut client).await;
                let case = format!("{headers:?} tls={tls} intercept={intercept}");
                assert_eq!(got.len(), response.len(), "{case}");
                assert!(got == response, "{case}: bytes differ");
                let stored = proxy.recorded_response().await;
                assert_eq!(stored.len(), 8 * MIB, "{case}");
                assert!(response.starts_with(&stored), "{case}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_uploads_arrive_and_are_recorded_in_full() {
    let data = noise(20 * MIB);
    for (framing, body) in [
        (format!("Content-Length: {}", data.len()), data.clone()),
        ("Transfer-Encoding: chunked".into(), chunked(&data, 50_000)),
    ] {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let size = body.len();
        let server = serve(None, move |mut conn| {
            let tx = tx.clone();
            async move {
                read_head(&mut conn).await;
                let got = read_n(&mut conn, size).await;
                send(
                    &mut conn,
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
                let _ = tx.send(got).await;
            }
        })
        .await;
        let proxy = Proxy::start().await;
        let mut client = proxy.connect().await;
        let head =
            format!("POST http://{server}/up HTTP/1.1\r\nHost: {server}\r\n{framing}\r\n\r\n");
        send(&mut client, head).await;
        send(&mut client, &body).await;
        assert!(read_head(&mut client).await.contains("201"));
        assert!(rx.recv().await.unwrap() == body, "{framing}: bytes differ");
        assert!(proxy.recorded_request().await.ends_with(&body), "{framing}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_answer_to_an_unfinished_upload_is_delivered() {
    let server = serve(None, |mut conn| async move {
        read_head(&mut conn).await;
        send(
            &mut conn,
            "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig",
        )
        .await;
    })
    .await;
    let proxy = Proxy::start().await;
    let client = proxy.connect().await;
    let (mut read, mut write) = client.into_split();
    let head = format!(
        "POST http://{server}/ HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        100 * MIB
    );
    send(&mut write, head).await;
    let upload = tokio::spawn(async move {
        let block = vec![0; MIB];
        for _ in 0..8 {
            let _ = write.write_all(&block).await;
        }
        write
    });
    assert!(read_head(&mut read).await.contains("413"));
    assert_eq!(read_n(&mut read, 3).await, b"big");
    upload.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_streams_flow_while_open_even_with_rules_and_interception() {
    for busy in [false, true] {
        let server = serve(Some(b"http/1.1"), |mut conn| async move {
            read_head(&mut conn).await;
            send(
                &mut conn,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await;
            for i in 0..3 {
                send(&mut conn, format!("9\r\ndata: {i}\n\n\r\n")).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Never finishes.
            std::future::pending::<()>().await;
        })
        .await;
        let proxy = Proxy::start().await;
        if busy {
            proxy.intercept_responses();
            proxy.rewrite(RewriteDirection::Response, RewriteTarget::Body, "data", "X");
        }
        let mut client = proxy.h1_tls(server).await;
        send(&mut client, "GET /events HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
        let events = b"9\r\ndata: 0\n\n\r\n9\r\ndata: 1\n\n\r\n9\r\ndata: 2\n\n\r\n";
        assert_eq!(read_n(&mut client, events.len()).await, events);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_the_client_closes_is_recorded_with_its_status() {
    let server = serve(None, |mut conn| async move {
        read_head(&mut conn).await;
        send(
            &mut conn,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
        )
        .await;
        while conn.write_all(b"data: tick\n\n").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.connect().await;
    send(
        &mut client,
        format!("GET http://{server}/e HTTP/1.1\r\nHost: x\r\n\r\n"),
    )
    .await;
    read_head(&mut client).await;
    read_n(&mut client, 12).await;
    drop(client);
    assert_eq!(proxy.rows(1).await[0].status_code, Some(200));
    assert!(proxy.recorded_response().await.ends_with(b"data: tick\n\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_continue_works_streaming_and_buffered() {
    for buffered in [false, true] {
        let server = serve(None, |mut conn| async move {
            let head = read_head(&mut conn).await;
            assert!(head.contains("Expect: 100-continue"));
            send(&mut conn, "HTTP/1.1 100 Continue\r\n\r\n").await;
            let body = read_n(&mut conn, 5).await;
            send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n").await;
            send(&mut conn, body).await;
        })
        .await;
        let proxy = Proxy::start().await;
        if buffered {
            proxy.rewrite(RewriteDirection::Request, RewriteTarget::Body, "none", "x");
        }
        let mut client = proxy.connect().await;
        send(
            &mut client,
            format!(
                "PUT http://{server}/ HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(
            read_head(&mut client).await,
            "HTTP/1.1 100 Continue\r\n\r\n"
        );
        send(&mut client, "hello").await;
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{buffered}: {head}");
        assert_eq!(read_n(&mut client, 5).await, b"hello");
        assert!(proxy.recorded_request().await.ends_with(b"\r\n\r\nhello"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_hints_precede_the_final_response() {
    let server = canned(
        None,
        b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            .to_vec(),
    )
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.connect().await;
    send(
        &mut client,
        format!("GET http://{server}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
    )
    .await;
    assert!(read_head(&mut client).await.contains("Link: </a.css>"));
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
    assert_eq!(read_n(&mut client, 2).await, b"ok");
    assert_eq!(proxy.rows(1).await[0].status_code, Some(200));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodyless_responses_keep_the_connection_usable() {
    for tls in [false, true] {
        // The server never closes, so only correct framing ends a response.
        let alpn = tls.then_some(&b"http/1.1"[..]);
        let server = serve(alpn, |mut conn| async move {
            loop {
                let head = read_head(&mut conn).await;
                let reply = match head.split(' ').nth(1) {
                    Some("/head") => "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n",
                    Some("/204") => "HTTP/1.1 204 No Content\r\n\r\n",
                    Some("/304") => "HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
                    Some(_) => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlast",
                    None => return,
                };
                send(&mut conn, reply).await;
            }
        })
        .await;
        let proxy = Proxy::start().await;
        let (mut client, origin): (Conn, _) = if tls {
            (proxy.h1_tls(server).await, String::new())
        } else {
            (Box::new(proxy.connect().await), format!("http://{server}"))
        };
        for (method, path, status) in [
            ("HEAD", "/head", "200"),
            ("GET", "/204", "204"),
            ("GET", "/304", "304"),
            ("GET", "/last", "200"),
        ] {
            let req = format!("{method} {origin}{path} HTTP/1.1\r\nHost: x\r\n\r\n");
            send(&mut client, req).await;
            let head = read_head(&mut client).await;
            assert!(head.contains(status), "tls={tls} {path}: {head:?}");
        }
        assert_eq!(read_n(&mut client, 4).await, b"last");
        assert_eq!(proxy.rows(4).await[3].path, "/last");
    }
}

fn upgrade(server: std::net::SocketAddr) -> String {
    format!(
        "GET http://{server}/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_offers_no_compression_and_keeps_frames_sent_with_the_101() {
    let server = serve(None, |mut conn| async move {
        read_head(&mut conn).await;
        // An unmasked text frame "hi" in the same write as the handshake.
        send(
            &mut conn,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi",
        )
        .await;
        let mut ws = WebSocketStream::from_raw_socket(conn, Role::Server, None).await;
        while let Some(Ok(msg)) = ws.next().await {
            let _ = ws.send(msg).await;
        }
    })
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.connect().await;
    // The client's first frame may also arrive with its handshake.
    let mut hello = upgrade(server).into_bytes();
    hello.extend_from_slice(b"\x81\x82\0\0\0\0yo");
    send(&mut client, hello).await;
    assert!(read_head(&mut client).await.contains("101"));
    let mut ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
    for expected in ["hi", "yo"] {
        let got = tokio::time::timeout(Duration::from_secs(5), ws.next()).await;
        assert_eq!(
            got.unwrap().unwrap().unwrap(),
            Message::Text(expected.into())
        );
    }
    let request = String::from_utf8(proxy.recorded_request().await).unwrap();
    assert!(request.starts_with("GET /ws HTTP/1.1\r\n"), "{request}");
    assert!(!request.contains("Extensions"), "{request}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_websocket_is_an_ordinary_response() {
    let server = canned(
        None,
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied".to_vec(),
    )
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.connect().await;
    send(&mut client, upgrade(server)).await;
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 403"));
    assert_eq!(read_n(&mut client, 6).await, b"denied");
    assert_eq!(proxy.rows(1).await[0].status_code, Some(403));
    assert!(proxy.recorded_response().await.ends_with(b"denied"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_chunk_sizes_only_end_that_response() {
    let proxy = Proxy::start().await;
    for size in [
        "ffffffffffffffff",
        "7fffffffffffffff",
        "1ffffffffffffffff",
        "-1",
    ] {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let server = canned(None, format!("{head}{size}\r\nhello").into_bytes()).await;
        let mut client = proxy.connect().await;
        send(
            &mut client,
            format!("GET http://{server}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await;
        assert!(read_to_end(&mut client).await.starts_with(head.as_bytes()));
    }
    proxy.rows(4).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_request_survives_a_short_server_idle_timeout() {
    let server = serve(Some(b"http/1.1"), |mut conn| async move {
        let idle = Duration::from_millis(200);
        if tokio::time::timeout(idle, read_head(&mut conn))
            .await
            .is_ok()
        {
            send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        }
    })
    .await;
    let proxy = Proxy::start().await;
    proxy.interceptor.set_enabled(true);
    let mut client = proxy.h1_tls(server).await;
    send(&mut client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    proxy.wait_paused(1).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    proxy.release().await;
    proxy.release().await; // the response pauses too
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_messages_leave_the_queue_when_the_client_goes_away() {
    let server = canned(
        None,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;
    let proxy = Proxy::start().await;
    proxy.interceptor.set_enabled(true);
    for at_response in [false, true] {
        let mut client = proxy.connect().await;
        send(
            &mut client,
            format!("GET http://{server}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await;
        proxy.wait_paused(1).await;
        if at_response {
            proxy.release().await;
            while proxy
                .interceptor
                .list()
                .first()
                .map(|p| p.direction.as_str())
                != Some("response")
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        drop(client);
        proxy.wait_paused(0).await;
    }
    // Only the second request was ever sent.
    proxy.rows(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_and_form_rules_resize_requests() {
    let form = || RewriteTarget::FormParam { name: "pw".into() };
    for (target, chunk) in [
        (RewriteTarget::Body, false),
        (RewriteTarget::Body, true),
        (form(), false),
        (form(), true),
    ] {
        let server = serve(None, |mut conn| async move {
            let head = read_head(&mut conn).await;
            assert!(head.contains("Content-Length: 22\r\n"), "{head}");
            assert!(!head.contains("Transfer-Encoding"), "{head}");
            let body = read_n(&mut conn, 22).await;
            send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\n").await;
            send(&mut conn, body).await;
        })
        .await;
        let proxy = Proxy::start().await;
        proxy.rewrite(RewriteDirection::Request, target, "old", "much-longer");
        let mut client = proxy.connect().await;
        let (framing, body) = if chunk {
            ("Transfer-Encoding: chunked", chunked(b"u=1&pw=old&z=1", 3))
        } else {
            ("Content-Length: 14", b"u=1&pw=old&z=1".to_vec())
        };
        let head = format!("POST http://{server}/ HTTP/1.1\r\nHost: x\r\n{framing}\r\n\r\n");
        send(&mut client, head).await;
        send(&mut client, body).await;
        assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
        assert_eq!(read_n(&mut client, 22).await, b"u=1&pw=much-longer&z=1");
        let recorded = proxy.recorded_request().await;
        assert!(recorded.ends_with(b"\r\n\r\nu=1&pw=much-longer&z=1"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_rule_on_a_chunked_response_keeps_it_well_framed() {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    response.extend(chunked(b"a secret here", 4));
    let server = canned(None, response).await;
    let proxy = Proxy::start().await;
    proxy.rewrite(
        RewriteDirection::Response,
        RewriteTarget::Body,
        "secret",
        "x",
    );
    let mut client = proxy.connect().await;
    send(
        &mut client,
        format!("GET http://{server}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
    )
    .await;
    let head = read_head(&mut client).await;
    assert!(head.contains("Content-Length: 8\r\n"), "{head}");
    assert!(!head.contains("chunked"), "{head}");
    assert_eq!(read_n(&mut client, 8).await, b"a x here");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_scope_over_https_records_only_matching_requests() {
    let server = serve(Some(b"http/1.1"), |mut conn| async move {
        let head = read_head(&mut conn).await;
        let n = head.len();
        send(
            &mut conn,
            format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{head}"),
        )
        .await;
    })
    .await;
    let proxy = Proxy::with_scope(vec![include(Some("/app"))]).await;
    proxy.rewrite(
        RewriteDirection::Request,
        RewriteTarget::HeaderName,
        "X-Test",
        "X-Changed",
    );
    proxy.interceptor.set_enabled(true);
    let mut client = proxy.h1_tls(server).await;

    let outside = "GET /static/a.js HTTP/1.1\r\nHost: x\r\nX-Test: 1\r\n\r\n";
    send(&mut client, outside).await;
    read_head(&mut client).await;
    assert_eq!(read_n(&mut client, outside.len()).await, outside.as_bytes());

    send(
        &mut client,
        "GET /app/1 HTTP/1.1\r\nHost: x\r\nX-Test: 1\r\n\r\n",
    )
    .await;
    proxy.release().await;
    proxy.release().await;
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
    let rows = proxy.rows(1).await;
    assert_eq!(rows[0].path, "/app/1");
    let sent = String::from_utf8(proxy.recorded_request().await).unwrap();
    assert!(sent.contains("X-Changed: 1"), "{sent}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_server_name_is_scope_checked_but_never_dialled() {
    let server = serve(Some(b"http/1.1"), |mut conn| async move {
        read_head(&mut conn).await;
        send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    })
    .await;
    let mut excluded = include(None);
    excluded.include = false;
    excluded.host_suffix = Some("private.test".into());
    let proxy = Proxy::with_scope(vec![include(None), excluded]).await;
    // Neither name resolves; the CONNECT address is what must be dialled.
    for name in ["private.test", "public.test"] {
        let mut client = proxy.tls(&server.to_string(), name, b"http/1.1").await;
        // An excluded name is relayed untouched, so the server's own
        // self-signed certificate comes through.
        let certs = client.get_ref().1.peer_certificates().unwrap().len();
        assert_eq!(certs == 1, name == "private.test", "{name}");
        send(&mut client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
    }
    assert_eq!(proxy.rows(1).await[0].host, "127.0.0.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_literals_work_plain_and_tunnelled() {
    let handler = |mut conn: Conn| async move {
        read_head(&mut conn).await;
        send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    };
    let proxy = Proxy::start().await;
    let plain = serve_on(TcpListener::bind("[::1]:0").await.unwrap(), None, handler);
    let mut client = proxy.connect().await;
    send(
        &mut client,
        format!("GET http://{plain}/ HTTP/1.1\r\nHost: {plain}\r\n\r\n"),
    )
    .await;
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));

    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let secure = serve_on(listener, Some(b"http/1.1"), handler);
    let mut client = proxy.tls(&secure.to_string(), "::1", b"http/1.1").await;
    send(&mut client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
    assert!(proxy.rows(2).await.iter().all(|r| r.host == "[::1]"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headers_for_the_proxy_stay_at_the_proxy() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let server = serve(None, move |mut conn| {
        let tx = tx.clone();
        async move {
            let head = read_head(&mut conn).await;
            send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
            let _ = tx.send(head).await;
        }
    })
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.connect().await;
    let req = format!(
        "GET http://{server}/ HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\n\
         Proxy-Authorization: Basic c2VjcmV0\r\nAccept: */*\r\n\r\n"
    );
    send(&mut client, req).await;
    assert!(read_head(&mut client).await.contains("200"));
    let got = rx.recv().await.unwrap();
    assert!(got.contains("Accept: */*"), "{got}");
    assert!(!got.contains("Proxy-"), "{got}");
}

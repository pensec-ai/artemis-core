//! What a browser needs from the proxy over HTTP/2, on real sockets.

mod common;

use artemis_proxy::{RewriteDirection, RewriteTarget};
use bytes::Bytes;
use common::*;
use h2::RecvStream;
use http::{Request, Response};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const H1: Option<&[u8]> = Some(b"http/1.1");

fn get(uri: String) -> Request<()> {
    Request::builder().uri(uri).body(()).unwrap()
}

async fn response(fut: h2::client::ResponseFuture) -> Response<RecvStream> {
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .expect("timed out waiting for a response")
        .unwrap()
}

async fn next_data(body: &mut RecvStream) -> Option<Result<Bytes, h2::Error>> {
    let data = tokio::time::timeout(Duration::from_secs(10), body.data())
        .await
        .expect("timed out waiting for data");
    if let Some(Ok(data)) = &data {
        let _ = body.flow_control().release_capacity(data.len());
    }
    data
}

async fn read_all(mut body: RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(data) = next_data(&mut body).await {
        out.extend_from_slice(&data.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunked_h1_response_is_unframed() {
    for rule in [false, true] {
        let server = serve(H1, |mut conn| async move {
            let head = read_head(&mut conn).await.to_ascii_lowercase();
            assert!(head.contains("cookie: a=1; b=2\r\n"), "{head}");
            assert!(head.contains("host: shop.test:8443\r\n"), "{head}");
            let mut reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n".to_string();
            for i in 0..100 {
                reply.push_str(&format!("X-{i}: 1\r\n"));
            }
            reply.push_str("\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n");
            send(&mut conn, reply).await;
            // Keep-alive: only the framing ends the response.
            read_head(&mut conn).await;
        })
        .await;
        let proxy = Proxy::start().await;
        if rule {
            proxy.rewrite(
                RewriteDirection::Response,
                RewriteTarget::Body,
                "world",
                "there",
            );
        }
        let mut client = proxy.h2(server).await;
        let mut req = get("https://shop.test:8443/x".into());
        req.headers_mut().append("cookie", "a=1".parse().unwrap());
        req.headers_mut().append("cookie", "b=2".parse().unwrap());
        for i in 0..100 {
            let name = http::HeaderName::try_from(format!("x-{i}")).unwrap();
            req.headers_mut().append(name, "1".parse().unwrap());
        }
        let resp = response(client.send_request(req, true).unwrap().0).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["x-99"], "1");
        let expected: &[u8] = if rule { b"hello there" } else { b"hello world" };
        assert_eq!(read_all(resp.into_body()).await, expected);
        assert!(proxy.recorded_response().await.ends_with(expected));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_bodies_pass_in_both_directions() {
    let data = noise(20 * 1024 * 1024);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let reply = data.clone();
    // Without a content-length, the upload reaches the server chunked.
    let server = serve(H1, move |mut conn| {
        let (tx, reply) = (tx.clone(), reply.clone());
        async move {
            let head = read_head(&mut conn).await;
            assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
            let mut got = Vec::new();
            loop {
                let mut line = read_until_crlf(&mut conn).await;
                line.truncate(line.len() - 2);
                let size = usize::from_str_radix(&line, 16).unwrap();
                got.extend(read_n(&mut conn, size).await);
                read_n(&mut conn, 2).await;
                if size == 0 {
                    break;
                }
            }
            tx.send(got).await.unwrap();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", reply.len());
            send(&mut conn, head).await;
            let _ = conn.write_all(&reply).await;
            let _ = conn.flush().await;
        }
    })
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.h2(server).await;
    let mut req = get("https://x/up".into());
    *req.method_mut() = http::Method::POST;
    let (resp, mut upload) = client.send_request(req, false).unwrap();
    upload.send_data(Bytes::from(data.clone()), true).unwrap();
    let resp = response(resp).await;
    assert!(rx.recv().await.unwrap() == data, "upload differs");
    assert!(read_all(resp.into_body()).await == data, "download differs");
    assert_eq!(proxy.recorded_response().await.len(), 8 * 1024 * 1024);
}

async fn read_until_crlf(conn: &mut Conn) -> String {
    let mut line = String::new();
    while !line.ends_with("\r\n") {
        line.push(read_n(conn, 1).await[0] as char);
    }
    line
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_streams_flow_while_open() {
    let h1 = serve(H1, |mut conn| async move {
        read_head(&mut conn).await;
        send(
            &mut conn,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n",
        )
        .await;
        std::future::pending::<()>().await;
    })
    .await;
    let h2 = serve(Some(b"h2"), |conn| async move {
        let mut conn = h2::server::handshake(conn).await.unwrap();
        let mut streams = Vec::new();
        while let Some(Ok((_, mut respond))) = conn.accept().await {
            let head = Response::builder().header("content-type", "text/event-stream");
            let mut body = respond
                .send_response(head.body(()).unwrap(), false)
                .unwrap();
            body.send_data("data: 1\n\n".into(), false).unwrap();
            streams.push(body);
        }
    })
    .await;
    for server in [h1, h2] {
        let proxy = Proxy::start().await;
        let mut client = proxy.h2(server).await;
        let (resp, _) = client
            .send_request(get("https://x/e".into()), true)
            .unwrap();
        let mut body = response(resp).await.into_body();
        assert_eq!(next_data(&mut body).await.unwrap().unwrap(), "data: 1\n\n");
        // Cancelling the stream ends the exchange and records it.
        drop(body);
        assert_eq!(proxy.rows(1).await[0].status_code, Some(200));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_server_sees_the_authority_and_its_trailers_pass() {
    let server = serve(Some(b"h2"), |conn| async move {
        let mut conn = h2::server::handshake(conn).await.unwrap();
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            assert_eq!(req.uri().authority().unwrap(), "api.test:8443");
            let mut body = respond.send_response(Response::new(()), false).unwrap();
            body.send_data("ok".into(), false).unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            body.send_trailers(trailers).unwrap();
        }
    })
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.h2(server).await;
    let req = get("https://api.test:8443/call".into());
    let mut body = response(client.send_request(req, true).unwrap().0)
        .await
        .into_body();
    assert_eq!(next_data(&mut body).await.unwrap().unwrap(), "ok");
    assert!(next_data(&mut body).await.is_none());
    assert_eq!(body.trailers().await.unwrap().unwrap()["grpc-status"], "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_failure_is_answered_and_recorded() {
    // Accepts the request, then closes without answering.
    let server = serve(H1, |mut conn| async move {
        read_head(&mut conn).await;
    })
    .await;
    let proxy = Proxy::start().await;
    let mut client = proxy.h2(server).await;
    let req = get("https://x/gone".into());
    let resp = response(client.send_request(req, true).unwrap().0).await;
    assert_eq!(resp.status(), 502);
    let rows = proxy.rows(1).await;
    assert_eq!(
        (rows[0].status_code, rows[0].path.as_str()),
        (Some(502), "/gone")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_stream_leaves_the_intercept_queue() {
    let server = serve(H1, |_| async {}).await;
    let proxy = Proxy::start().await;
    proxy.interceptor.set_enabled(true);
    let mut client = proxy.h2(server).await;
    let (resp, _) = client.send_request(get("https://x/".into()), true).unwrap();
    proxy.wait_paused(1).await;
    drop(resp);
    proxy.wait_paused(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_scope_records_only_matching_streams() {
    let server = serve(H1, |mut conn| async move {
        read_head(&mut conn).await;
        send(&mut conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    })
    .await;
    let proxy = Proxy::with_scope(vec![include(Some("/app"))]).await;
    let mut client = proxy.h2(server).await;
    for path in ["/static", "/app/1"] {
        let req = get(format!("https://x{path}"));
        let resp = response(client.send_request(req, true).unwrap().0).await;
        assert_eq!(read_all(resp.into_body()).await, b"ok");
    }
    assert_eq!(proxy.rows(1).await[0].path, "/app/1");
}

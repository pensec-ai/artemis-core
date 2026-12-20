//! In-process exercise of the server listeners + poll API. Fires a real
//! HTTP GET, a minimal SMTP transaction, and a UDP DNS query at the
//! listeners, then asserts each interaction is recorded and served by the
//! poll API — and that the poll API rejects a bad bearer token.
//!
//! Only built with `--features server`.
#![cfg(feature = "server")]

use std::net::SocketAddr;
use std::time::Duration;

use artemis_collaborator::server::{
    dns::build_query, serve_dns, serve_http_recorder, serve_poll_api, serve_smtp, Shared,
};
use artemis_collaborator::{Interaction, InteractionKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const DOMAIN: &str = "oast.example.net";
const TOKEN: &str = "s3cr3t-token";

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn poll(poll_addr: SocketAddr, token: &str) -> reqwest::Response {
    reqwest::Client::new()
        .get(format!("http://{poll_addr}/poll"))
        .query(&[("cursor", "")])
        .bearer_auth(token)
        .send()
        .await
        .expect("poll request")
}

/// Poll until at least `want` interactions are available (listeners record
/// asynchronously), returning them.
async fn poll_until(poll_addr: SocketAddr, want: usize) -> Vec<Interaction> {
    for _ in 0..40 {
        let resp = poll(poll_addr, TOKEN).await;
        assert!(resp.status().is_success());
        let batch: Vec<Interaction> = resp.json().await.expect("json");
        if batch.len() >= want {
            return batch;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {want} interactions");
}

#[tokio::test]
async fn http_smtp_dns_recorded_and_polled() {
    let shared = Shared::new(DOMAIN, TOKEN);

    let (http_addr, _h) = serve_http_recorder(loopback(), shared.clone())
        .await
        .expect("http");
    let (smtp_addr, _s) = serve_smtp(loopback(), shared.clone()).await.expect("smtp");
    let (dns_addr, _d) = serve_dns(loopback(), shared.clone()).await.expect("dns");
    let (poll_addr, _p) = serve_poll_api(loopback(), shared.clone())
        .await
        .expect("poll");

    // --- HTTP callback: GET /<cid> ---
    let http_cid = "httpcid234";
    let resp = reqwest::Client::new()
        .get(format!("http://{http_addr}/{http_cid}"))
        .send()
        .await
        .expect("http callback");
    assert!(resp.status().is_success());

    // --- SMTP callback: a minimal transaction to <cid@domain> ---
    let smtp_cid = "smtpcid567";
    smtp_transaction(smtp_addr, &format!("{smtp_cid}@{DOMAIN}")).await;

    // --- DNS callback: an A query for <cid>.<domain> ---
    let dns_cid = "dnscid890";
    dns_query(dns_addr, &format!("{dns_cid}.{DOMAIN}")).await;

    // All three should be recorded and served by the poll API.
    let batch = poll_until(poll_addr, 3).await;
    let find = |cid: &str, kind: InteractionKind| {
        batch
            .iter()
            .find(|i| i.cid == cid && i.kind == kind)
            .unwrap_or_else(|| panic!("missing {cid} / {kind:?}"))
    };

    let http = find(http_cid, InteractionKind::Http);
    assert!(http.raw_request_b64.is_some());
    assert!(!http.remote_addr.is_empty());

    let smtp = find(smtp_cid, InteractionKind::Smtp);
    assert!(smtp.raw_request_b64.is_some());

    let dns = find(dns_cid, InteractionKind::Dns);
    assert_eq!(dns.query.as_deref(), Some("dnscid890.oast.example.net"));

    // Monotonic ids are distinct.
    let mut ids: Vec<&str> = batch.iter().map(|i| i.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), batch.len(), "interaction ids are unique");
}

#[tokio::test]
async fn poll_rejects_bad_token() {
    let shared = Shared::new(DOMAIN, TOKEN);
    let (poll_addr, _p) = serve_poll_api(loopback(), shared).await.expect("poll");

    let resp = poll(poll_addr, "wrong-token").await;
    assert_eq!(resp.status().as_u16(), 401);

    // The correct token is accepted.
    let ok = poll(poll_addr, TOKEN).await;
    assert!(ok.status().is_success());
}

/// Run a minimal SMTP transaction against the recorder.
async fn smtp_transaction(addr: SocketAddr, rcpt: &str) {
    let mut stream = TcpStream::connect(addr).await.expect("smtp connect");
    read_reply(&mut stream).await; // 220 greeting

    for cmd in [
        "EHLO tester\r\n".to_string(),
        "MAIL FROM:<attacker@evil.test>\r\n".to_string(),
        format!("RCPT TO:<{rcpt}>\r\n"),
        "DATA\r\n".to_string(),
    ] {
        stream.write_all(cmd.as_bytes()).await.expect("write");
        read_reply(&mut stream).await;
    }
    // Message body + terminator.
    stream
        .write_all(b"Subject: hi\r\n\r\nbody\r\n.\r\n")
        .await
        .expect("write body");
    read_reply(&mut stream).await; // 250 queued
    stream.write_all(b"QUIT\r\n").await.expect("write quit");
    read_reply(&mut stream).await; // 221 bye
}

async fn read_reply(stream: &mut TcpStream) {
    let mut buf = [0u8; 1024];
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
}

/// Fire a single A query at the DNS responder and wait for the reply.
async fn dns_query(addr: SocketAddr, name: &str) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("udp bind");
    sock.send_to(&build_query(0x4242, name), addr)
        .await
        .expect("send query");
    let mut buf = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await;
}

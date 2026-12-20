//! Per-connection dispatcher.

use crate::exchange::{bare_host, Shared, Target};
use crate::http1::{read_more, without_headers, Buffered, MAX_HEAD};
use crate::transfer::{next_request, proxy_request, serve_h1};
use crate::transfer_h2::serve_h2;
use crate::upstream;
use anyhow::{anyhow, Result};
use artemis_core::{ExchangeId, ProxyEvent};
use artemis_history::IngestRecord;
use artemis_tls_ca::LeafMinter;
use bytes::Bytes;
use rustls::server::Acceptor;
use rustls::ServerConfig;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

/// Top-level dispatcher for one accepted client connection. A client may send
/// any number of plain requests, for any hosts, and may end with a CONNECT.
pub(crate) async fn handle_connection(
    stream: TcpStream,
    minter: Arc<LeafMinter>,
    shared: Shared,
) -> Result<()> {
    let mut conn = Buffered::new(stream);
    while let Some((head, req)) = next_request(&mut conn).await? {
        if req.method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = parse_authority(&req.target)?;
            return tunnel(conn, host, port, minter, shared).await;
        }
        // Plain HTTP. Target is absolute-form (http://host/...).
        let url = url::Url::parse(&req.target)
            .map_err(|e| anyhow!("malformed plain-HTTP request URL {:?}: {e}", req.target))?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("no host"))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let target = Target::new(false, host, port);
        if !target.in_scope(&shared.scope, &req.target) {
            tracing::debug!(host = %target.host, port, "out-of-scope http; refusing");
            let body = format!(
                "Artemis: this request to {} is not in scope. Change the rules in the Scope tab.\n",
                target.host
            );
            let reply = format!(
                "HTTP/1.1 403 Forbidden\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n\
                 {body}",
                body.len(),
            );
            conn.write_all(reply.as_bytes()).await?;
            return Ok(());
        }
        // Meant for this proxy, not for the server.
        let head = without_headers(&head, &["proxy-connection", "proxy-authorization"]).freeze();
        if !proxy_request(&shared, &mut conn, &target, head, req, true).await? {
            return Ok(());
        }
    }
    Ok(())
}

/// Serve a CONNECT tunnel. Hosts with nothing in scope are relayed blindly: no
/// interception, no logging.
async fn tunnel(
    mut conn: Buffered<TcpStream>,
    host: String,
    port: u16,
    minter: Arc<LeafMinter>,
    shared: Shared,
) -> Result<()> {
    conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    let scope = &shared.scope;
    if !scope.is_host_in_scope("https", &host) {
        tracing::debug!(%host, port, "out-of-scope https; blind tunnel");
        return blind_tunnel(conn, host, port).await;
    }

    // Chrome (and others) tunnel `ws://` over CONNECT, so the inner stream may
    // be plain HTTP. A ClientHello always begins with the handshake content
    // type, 0x16, which no HTTP method does.
    if conn.buf.is_empty() && read_more(&mut conn.io, &mut conn.buf).await? == 0 {
        return Ok(());
    }
    if conn.buf[0] != 0x16 {
        if !scope.is_host_in_scope("http", &host) {
            return blind_tunnel(conn, host, port).await;
        }
        return serve_h1(&shared, conn, &Target::new(false, host, port)).await;
    }

    let mut target = Target::new(true, host, port);
    // Read the server name without consuming the handshake, so a connection
    // for an out-of-scope name can still be relayed untouched.
    if let Some(sni) = client_server_name(&mut conn).await {
        if !scope.is_host_in_scope("https", &sni) {
            tracing::debug!(%sni, "out-of-scope server name; blind tunnel");
            return blind_tunnel(conn, target.host, port).await;
        }
        target.server_name = sni;
    }

    let tls = match accept_tls(conn, &target, &minter).await {
        Ok(tls) => tls,
        Err(e) => {
            // Record the failed MITM attempt so the operator sees the request
            // in history with a clear cause — almost always a missing CA trust
            // anchor in the client.
            log_connect_failure(&shared, &target, &e.to_string());
            return Err(e);
        }
    };
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        return serve_h2(tls, target, shared).await;
    }
    serve_h1(&shared, Buffered::new(tls), &target).await
}

/// The SNI of the ClientHello at the start of `conn`, which stays buffered.
async fn client_server_name(conn: &mut Buffered<TcpStream>) -> Option<String> {
    let mut acceptor = Acceptor::default();
    let mut fed = 0;
    loop {
        while fed < conn.buf.len() {
            fed += acceptor.read_tls(&mut &conn.buf[fed..]).ok()?;
            if let Some(accepted) = acceptor.accept().ok()? {
                return accepted.client_hello().server_name().map(str::to_string);
            }
        }
        if conn.buf.len() > MAX_HEAD || read_more(&mut conn.io, &mut conn.buf).await.ok()? == 0 {
            return None;
        }
    }
}

/// Complete the client's TLS handshake with a leaf minted from the root CA.
async fn accept_tls(
    conn: Buffered<TcpStream>,
    target: &Target,
    minter: &LeafMinter,
) -> Result<TlsStream<Buffered<TcpStream>>> {
    let leaf = minter.for_host(bare_host(&target.server_name)).await?;
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.as_ref().clone(), (*leaf.key).clone_key())
        .map_err(|e| anyhow!("server cert: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
        .accept(conn)
        .await
        .map_err(|e| anyhow!("client tls handshake: {e}"))
}

/// Split `host:port`. IPv6 literals come back bracketed, as in a URL.
fn parse_authority(s: &str) -> Result<(String, u16)> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("CONNECT target missing port: {s:?}"))?;
    let port: u16 = port.parse().map_err(|_| anyhow!("bad port"))?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok((host, port))
}

async fn blind_tunnel(mut client: Buffered<TcpStream>, host: String, port: u16) -> Result<()> {
    let (mut upstream, _) = upstream::connect(&Target::new(false, host, port), &[]).await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Log a MITM failure as an error row so the user can see the request in
/// history and diagnose the cause (most often a missing root CA).
fn log_connect_failure(shared: &Shared, target: &Target, msg: &str) {
    let Target { host, port, .. } = target;
    let id = ExchangeId::new();
    let body = format!(
        "HTTP/1.1 502 Artemis MITM Failed\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Connection: close\r\n\
         \r\n\
         Artemis could not MITM this TLS connection to {host}:{port}.\n\
         Cause: {msg}\n\
         \n\
         If this is the first time you've seen this host, install the Artemis root CA\n\
         in the operating system / browser trust store. See Settings → CA Certificate.\n",
    );
    let _ = shared.events.send(ProxyEvent::ExchangeError {
        id,
        message: format!("tls mitm failed: {msg}"),
    });
    let _ = shared.ingest.submit(IngestRecord {
        id,
        ts: time::OffsetDateTime::now_utc(),
        method: "CONNECT".into(),
        scheme: "https".into(),
        host: host.clone(),
        port: *port,
        path: "/".into(),
        request_body: Bytes::from(format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        )),
        status_code: Some(502),
        response_body: Bytes::from(body),
        latency_ms: Some(0),
        tool_source: "proxy-error".into(),
        ..Default::default()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities_split_into_host_and_port() {
        let parse = |s| parse_authority(s).unwrap();
        assert_eq!(parse("example.com:443"), ("example.com".into(), 443));
        assert_eq!(parse("[::1]:8443"), ("[::1]".into(), 8443));
        assert_eq!(parse("::1:8443"), ("[::1]".into(), 8443));
        assert!(parse_authority("example.com").is_err());
    }
}

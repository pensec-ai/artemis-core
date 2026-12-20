use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use data_encoding::BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::payload::parse_cid_from_qname;
use crate::{
    CollabClient, CollabHealth, CollabMode, Correlator, FindingHint, Interaction, InteractionKind,
    Payload, Recorder,
};

/// Default correlation TTL for payloads minted by the client.
const DEFAULT_TTL: Duration = Duration::from_secs(600);

/// Cap on how many bytes of an inbound loopback request we read + record.
const MAX_CAPTURE: usize = 64 * 1024;

/// Why `LocalOnly` cannot catch DNS callbacks. Surfaced in docs / UI.
pub const LOCAL_DNS_NOTE: &str =
    "LocalOnly mode has no DNS responder: binding 127.0.0.1:53 is privileged \
     and requires pointing the OS resolver at it. Run bin/collaborator-server \
     (the `server` feature) for DNS capture.";

/// The loopback fallback client.
pub struct LocalCollab {
    mode: CollabMode,
    correlator: Arc<Correlator>,
    recorder: Arc<Recorder>,
    /// The loopback port the HTTP listener is bound to.
    port: u16,
    /// Monotonic poll cursor over the in-memory [`Recorder`].
    cursor: std::sync::Mutex<String>,
}

impl LocalCollab {
    /// Bind a loopback HTTP listener on an ephemeral port and start
    /// recording inbound requests. The accept loop runs as a detached
    /// task for the lifetime of the process.
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let recorder = Arc::new(Recorder::new());

        let rec = recorder.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        let rec = rec.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_conn(stream, peer, &rec).await {
                                tracing::debug!(error = %e, "loopback capture failed");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "loopback accept failed");
                        break;
                    }
                }
            }
        });

        Ok(LocalCollab {
            mode: CollabMode::LocalOnly,
            correlator: Arc::new(Correlator::new()),
            recorder,
            port,
            cursor: std::sync::Mutex::new(String::new()),
        })
    }

    /// The loopback port the listener is bound to (useful for tests and for
    /// building same-host payload URLs).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Shared correlator — the scan driver registers `cid -> hint` here and
    /// consumes it on a callback.
    pub fn correlator(&self) -> &Arc<Correlator> {
        &self.correlator
    }
}

#[async_trait]
impl CollabClient for LocalCollab {
    fn mode(&self) -> &CollabMode {
        &self.mode
    }

    fn generate(&self, hint: FindingHint) -> Payload {
        let cid = crate::payload::mint_cid();
        // Same-host payloads point back at our own loopback listener; the
        // path carries the cid so a bare GET correlates.
        let base = format!("127.0.0.1:{}", self.port);
        let payload = Payload {
            http_url: format!("http://{base}/{cid}"),
            host: base.clone(),
            smtp_addr: format!("{cid}@{base}"),
            cid: cid.clone(),
            issued_at: now(),
        };
        self.correlator.register(cid, hint, DEFAULT_TTL);
        payload
    }

    async fn poll(&self) -> Result<Vec<Interaction>> {
        let cursor = self.cursor.lock().expect("cursor mutex").clone();
        let batch = self.recorder.since(&cursor);
        if let Some(last) = batch.last() {
            *self.cursor.lock().expect("cursor mutex") = last.id.clone();
        }
        Ok(batch)
    }

    async fn health(&self) -> CollabHealth {
        CollabHealth::Local
    }
}

/// Read the request head + a bounded body off a loopback connection, record
/// it as an [`Interaction`], and reply `200 OK`.
async fn handle_conn(mut stream: TcpStream, peer: SocketAddr, rec: &Recorder) -> Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    // Read until the client stops sending or we hit the cap. A loopback
    // callback is tiny; this is just belt-and-braces against a stuck peer.
    loop {
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await;
        match read {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= MAX_CAPTURE || head_complete(&buf) {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e.into()),
        }
    }

    let cid = request_cid(&buf).unwrap_or_default();
    rec.record(
        cid,
        InteractionKind::Http,
        peer.ip().to_string(),
        None,
        Some(BASE64.encode(&buf)),
    );

    let body = b"ok";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// Whether the buffer contains a complete request head (CRLF CRLF). We only
/// record the head + whatever body bytes arrived with it, which is ample for
/// correlation.
fn head_complete(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n")
}

/// Pull the cid out of a raw HTTP request: first from the request-target's
/// leading path segment (`GET /<cid> ...`), falling back to the `Host:`
/// header's leftmost label.
fn request_cid(buf: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(buf);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    // "GET /<cid> HTTP/1.1"
    if let Some(target) = request_line.split_whitespace().nth(1) {
        let seg = target.trim_start_matches('/');
        let seg = seg.split(['/', '?', '#']).next().unwrap_or("");
        if !seg.is_empty() {
            return Some(seg.to_ascii_lowercase());
        }
    }
    for line in lines {
        if let Some(host) = line
            .strip_prefix("Host:")
            .or_else(|| line.strip_prefix("host:"))
        {
            return parse_cid_from_qname(host.split(':').next().unwrap_or("").trim());
        }
    }
    None
}

fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_callback_is_caught() {
        let local = LocalCollab::start().await.expect("start");
        assert!(matches!(local.health().await, CollabHealth::Local));
        assert_eq!(local.mode(), &CollabMode::LocalOnly);

        let payload = local.generate(FindingHint {
            rule_id: "ssrf-oob".into(),
            host_target: "127.0.0.1".into(),
            port: 80,
            path: "/fetch".into(),
            insertion_point: Some("url".into()),
        });
        assert!(payload.http_url.starts_with("http://127.0.0.1:"));
        assert!(local.correlator().contains(&payload.cid));

        // Fire a same-host callback at the minted URL.
        let resp = reqwest::Client::new()
            .get(&payload.http_url)
            .send()
            .await
            .expect("callback");
        assert!(resp.status().is_success());

        // Poll picks it up and correlates by cid.
        let mut found = Vec::new();
        for _ in 0..20 {
            found = local.poll().await.expect("poll");
            if !found.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(found.len(), 1, "same-host callback caught");
        assert_eq!(found[0].cid, payload.cid);
        assert_eq!(found[0].kind, InteractionKind::Http);
        assert!(local.correlator().take(&payload.cid).is_some());

        // Cursor advanced: a second poll returns nothing new.
        assert!(local.poll().await.expect("poll2").is_empty());
    }
}

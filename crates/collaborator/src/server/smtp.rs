//! Not a real MTA: it never relays, stores, or delivers mail — the SMTP
//! transaction exists only so a target's email-injection sink produces an
//! observable OAST interaction.

use std::net::SocketAddr;

use anyhow::Result;
use data_encoding::BASE64;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::Shared;
use crate::payload::parse_cid_from_rcpt;
use crate::InteractionKind;

/// Cap on the recorded transcript size.
const MAX_TRANSCRIPT: usize = 256 * 1024;

/// Bind the SMTP recorder on `addr`. Returns the bound address and a handle
/// to the accept loop.
pub async fn serve_smtp(
    addr: SocketAddr,
    shared: Shared,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let domain = shared.domain.clone();
    let handle = tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "smtp accept failed");
                    break;
                }
            };
            let shared = shared.clone();
            let domain = domain.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_session(stream, peer, &shared, &domain).await {
                    tracing::debug!(error = %e, "smtp session error");
                }
            });
        }
    });
    Ok((bound, handle))
}

async fn handle_session(
    stream: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
    domain: &str,
) -> Result<()> {
    let (read_half, mut write) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    write
        .write_all(format!("220 {domain} ESMTP artemis-collaborator\r\n").as_bytes())
        .await?;

    let mut transcript = String::new();
    let mut cid: Option<String> = None;
    let mut line = String::new();
    let mut in_data = false;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break; // client hung up
        }
        if transcript.len() < MAX_TRANSCRIPT {
            transcript.push_str(&line);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);

        if in_data {
            if trimmed == "." {
                in_data = false;
                write.write_all(b"250 2.0.0 Ok: queued\r\n").await?;
            }
            continue;
        }

        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("HELO") || upper.starts_with("EHLO") {
            write
                .write_all(format!("250 {domain}\r\n").as_bytes())
                .await?;
        } else if upper.starts_with("MAIL FROM") {
            write.write_all(b"250 2.1.0 Ok\r\n").await?;
        } else if upper.starts_with("RCPT TO") {
            // RCPT TO:<cid@domain>
            if let Some((_, arg)) = trimmed.split_once(':') {
                if let Some(parsed) = parse_cid_from_rcpt(arg) {
                    cid = Some(parsed);
                }
            }
            write.write_all(b"250 2.1.5 Ok\r\n").await?;
        } else if upper.starts_with("DATA") {
            in_data = true;
            write
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
        } else if upper.starts_with("QUIT") {
            write.write_all(b"221 2.0.0 Bye\r\n").await?;
            break;
        } else if upper.starts_with("RSET") {
            cid = None;
            write.write_all(b"250 2.0.0 Ok\r\n").await?;
        } else if upper.starts_with("NOOP") {
            write.write_all(b"250 2.0.0 Ok\r\n").await?;
        } else if trimmed.is_empty() {
            // ignore stray blank lines
        } else {
            write.write_all(b"250 2.0.0 Ok\r\n").await?;
        }
    }

    if let Some(cid) = cid {
        shared.record(
            cid,
            InteractionKind::Smtp,
            peer.ip().to_string(),
            None,
            Some(BASE64.encode(transcript.as_bytes())),
        );
    }
    Ok(())
}

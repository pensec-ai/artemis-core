use std::net::SocketAddr;

use anyhow::Result;
use tokio::net::UdpSocket;

use super::Shared;
use crate::payload::parse_cid_from_qname;
use crate::InteractionKind;

/// TTL (seconds) advertised on the synthesized `A` answer.
const ANSWER_TTL: u32 = 30;

/// Bind the UDP DNS responder on `addr`. Returns the bound address and a
/// handle to the serve loop.
pub async fn serve_dns(
    addr: SocketAddr,
    shared: Shared,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = UdpSocket::bind(addr).await?;
    let bound = socket.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "dns recv failed");
                    break;
                }
            };
            if let Some((qname, reply)) = handle_query(&buf[..n], shared.resolve_ip.octets()) {
                let cid = parse_cid_from_qname(&qname).unwrap_or_default();
                shared.record(
                    cid,
                    InteractionKind::Dns,
                    peer.ip().to_string(),
                    Some(qname),
                    None,
                );
                if let Err(e) = socket.send_to(&reply, peer).await {
                    tracing::debug!(error = %e, "dns reply failed");
                }
            }
        }
    });
    Ok((bound, handle))
}

/// Parse a DNS query packet and build an `A`-record reply.
///
/// Returns `(qname, reply_bytes)` on a well-formed single-question query, or
/// `None` if the packet is malformed / not a standard query. Public so the
/// qname-parse path can be unit-tested without a socket.
pub fn handle_query(packet: &[u8], answer_ip: [u8; 4]) -> Option<(String, Vec<u8>)> {
    if packet.len() < 12 {
        return None;
    }
    // Header: only a standard query (QR=0, opcode=0) with >=1 question.
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qr = flags >> 15;
    let opcode = (flags >> 11) & 0x0f;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qr != 0 || opcode != 0 || qdcount == 0 {
        return None;
    }

    // Parse the first question's qname starting at offset 12.
    let (qname, after_name) = parse_qname(packet, 12)?;
    // QTYPE + QCLASS follow (4 bytes).
    if after_name + 4 > packet.len() {
        return None;
    }
    let question_end = after_name + 4;

    // Build the reply: echo id, set response flags, 1 question, 1 answer.
    let mut reply = Vec::with_capacity(packet.len() + 16);
    reply.extend_from_slice(&packet[0..2]); // id
                                            // QR=1, Opcode=0, AA=1, TC=0, RD=(copied), RA=0, Z=0, RCODE=0
    let rd = flags & 0x0100; // preserve recursion-desired bit
    let out_flags: u16 = 0x8000 | 0x0400 | rd;
    reply.extend_from_slice(&out_flags.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    // Echo the original question verbatim.
    reply.extend_from_slice(&packet[12..question_end]);

    // Answer: name pointer to the question (0xC00C), A/IN, TTL, RDLENGTH 4.
    reply.extend_from_slice(&[0xC0, 0x0C]);
    reply.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    reply.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    reply.extend_from_slice(&ANSWER_TTL.to_be_bytes());
    reply.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    reply.extend_from_slice(&answer_ip);

    Some((qname, reply))
}

/// Parse a (non-compressed) qname starting at `offset`, returning the dotted
/// name and the offset just past the terminating zero byte.
fn parse_qname(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(offset)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        // Compression pointers don't appear in a query's question section;
        // reject them rather than mis-parse.
        if len & 0xC0 != 0 {
            return None;
        }
        let end = offset + len;
        let label = packet.get(offset..end)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        offset = end;
    }
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), offset))
}

/// Encode a dotted name as a DNS QNAME (length-prefixed labels + zero
/// terminator). Helper for building test query packets.
pub fn encode_qname(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// Build a minimal DNS `A` query packet for `name`. Helper for tests.
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1, standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    pkt.extend_from_slice(&encode_qname(name));
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qname_and_builds_answer() {
        let pkt = build_query(0x1234, "abc123.oast.example.net");
        let (qname, reply) = handle_query(&pkt, [10, 0, 0, 1]).expect("well-formed");
        assert_eq!(qname, "abc123.oast.example.net");
        assert_eq!(parse_cid_from_qname(&qname), Some("abc123".into()));

        // Reply echoes the id, flags QR+AA, one answer, and our IP in RDATA.
        assert_eq!(&reply[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1); // ANCOUNT
        assert_eq!(&reply[reply.len() - 4..], &[10, 0, 0, 1]);
    }

    #[test]
    fn rejects_malformed() {
        assert!(handle_query(&[0u8; 4], [0, 0, 0, 0]).is_none());
        // A response packet (QR=1) is not a query.
        let mut resp = build_query(1, "x.y");
        resp[2] |= 0x80;
        assert!(handle_query(&resp, [0, 0, 0, 0]).is_none());
    }
}

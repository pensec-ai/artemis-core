use data_encoding::BASE32_NOPAD;
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// Number of random bytes behind a `cid`. 10 bytes → 16 base32 chars, which
/// is comfortably under the 63-char DNS label limit and gives 80 bits of
/// entropy — collision-free in practice across any realistic scan.
const CID_BYTES: usize = 10;

/// A minted OAST payload: the bundle of a hostname, a URL and an email
/// address that all carry the same `cid` and will correlate back to one
/// check × insertion-point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    /// Correlation id = the leftmost DNS label, `base32(rand)`.
    pub cid: String,
    /// `"<cid>.<domain>"` — splice into a `Host:` header, a URL host, a
    /// hostname parameter, a DNS-resolving sink, …
    pub host: String,
    /// `"https://<cid>.<domain>/<cid>"` — the full callback URL. The path
    /// also carries the `cid` so a bare HTTP hit (no `Host`) still
    /// correlates.
    pub http_url: String,
    /// `"<cid>@<domain>"` — for SMTP / email-header injection sinks.
    pub smtp_addr: String,
    /// When the payload was issued (unix `seconds.millis`).
    pub issued_at: String,
}

impl Payload {
    /// Mint a fresh payload for `domain` with a newly-minted `cid`.
    pub fn mint(domain: &str) -> Self {
        Self::for_cid(&mint_cid(), domain)
    }

    /// Build a payload for a specific `cid` and `domain`. Pure / testable.
    pub fn for_cid(cid: &str, domain: &str) -> Self {
        Payload {
            cid: cid.to_string(),
            host: format!("{cid}.{domain}"),
            http_url: format!("https://{cid}.{domain}/{cid}"),
            smtp_addr: format!("{cid}@{domain}"),
            issued_at: now(),
        }
    }
}

/// Mint a fresh correlation id: base32 (lowercase, unpadded) of
/// [`CID_BYTES`] random bytes.
pub fn mint_cid() -> String {
    let mut buf = [0u8; CID_BYTES];
    rand::thread_rng().fill_bytes(&mut buf);
    BASE32_NOPAD.encode(&buf).to_ascii_lowercase()
}

/// Parse the `cid` out of a DNS qname: the leftmost label, lowercased.
///
/// Handles a trailing root dot and is case-insensitive (DNS is). Returns
/// `None` for an empty name.
///
/// ```
/// # use artemis_collaborator::payload::parse_cid_from_qname;
/// assert_eq!(parse_cid_from_qname("ABC123.oast.example.net."), Some("abc123".into()));
/// ```
pub fn parse_cid_from_qname(qname: &str) -> Option<String> {
    let trimmed = qname.trim().trim_end_matches('.');
    let label = trimmed.split('.').next()?;
    if label.is_empty() {
        None
    } else {
        Some(label.to_ascii_lowercase())
    }
}

/// Parse the `cid` out of an SMTP recipient.
///
/// Accepts the raw `RCPT TO` argument (`<cid@domain>` or `cid@domain`). The
/// local part is the `cid`; with plus-style sub-addressing
/// (`base+cid@domain`) the segment after the last `+` is the `cid`.
///
/// ```
/// # use artemis_collaborator::payload::parse_cid_from_rcpt;
/// assert_eq!(parse_cid_from_rcpt("<abc123@oast.example.net>"), Some("abc123".into()));
/// assert_eq!(parse_cid_from_rcpt("inbox+abc123@oast.example.net"), Some("abc123".into()));
/// ```
pub fn parse_cid_from_rcpt(rcpt: &str) -> Option<String> {
    let addr = rcpt
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    let local = addr.split('@').next()?;
    let cid = match local.rsplit_once('+') {
        Some((_, sub)) => sub,
        None => local,
    };
    if cid.is_empty() {
        None
    } else {
        Some(cid.to_ascii_lowercase())
    }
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
    use std::collections::HashSet;

    #[test]
    fn cid_is_unique_and_lowercase_base32() {
        let mut seen = HashSet::new();
        for _ in 0..10_000 {
            let cid = mint_cid();
            assert_eq!(cid.len(), 16, "10 bytes base32 → 16 chars");
            assert!(
                cid.chars()
                    .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)),
                "cid {cid} is lowercase base32"
            );
            assert!(seen.insert(cid), "cids must be unique");
        }
    }

    #[test]
    fn formatting_host_url_smtp() {
        let p = Payload::for_cid("abc123", "oast.example.net");
        assert_eq!(p.host, "abc123.oast.example.net");
        assert_eq!(p.http_url, "https://abc123.oast.example.net/abc123");
        assert_eq!(p.smtp_addr, "abc123@oast.example.net");
    }

    #[test]
    fn mint_uses_the_payload_domain() {
        let p = Payload::mint("oast.example.net");
        assert!(p.host.ends_with(".oast.example.net"));
        assert_eq!(parse_cid_from_qname(&p.host), Some(p.cid.clone()));
        assert_eq!(parse_cid_from_rcpt(&p.smtp_addr), Some(p.cid));
    }

    #[test]
    fn qname_roundtrip_and_edge_cases() {
        let p = Payload::for_cid("zz7xyz", "oast.example.net");
        assert_eq!(parse_cid_from_qname(&p.host), Some("zz7xyz".into()));
        // trailing dot + uppercase
        assert_eq!(
            parse_cid_from_qname("ZZ7XYZ.oast.example.net."),
            Some("zz7xyz".into())
        );
        assert_eq!(parse_cid_from_qname(""), None);
        assert_eq!(parse_cid_from_qname("."), None);
        // no dots: the whole thing is the label
        assert_eq!(parse_cid_from_qname("solo"), Some("solo".into()));
    }

    #[test]
    fn rcpt_roundtrip_and_subaddressing() {
        assert_eq!(
            parse_cid_from_rcpt("abc123@oast.example.net"),
            Some("abc123".into())
        );
        assert_eq!(
            parse_cid_from_rcpt("<ABC123@oast.example.net>"),
            Some("abc123".into())
        );
        assert_eq!(
            parse_cid_from_rcpt("inbox+abc123@oast.example.net"),
            Some("abc123".into())
        );
        assert_eq!(parse_cid_from_rcpt("@oast.example.net"), None);
        assert_eq!(parse_cid_from_rcpt(""), None);
    }
}

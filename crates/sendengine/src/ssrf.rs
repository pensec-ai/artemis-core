//! SSRF guard for the egress chokepoint.
//!
//! Scope authorises a *host name*; this module makes sure the name actually
//! resolves to an externally-routable address before we connect, and pins the
//! connection to that validated IP. That closes two gaps the name-only scope
//! check leaves open:
//!
//! * **Internal/metadata access** — a name (or raw-IP target) that resolves to
//!   loopback, link-local (incl. the `169.254.169.254` cloud-metadata
//!   endpoint), RFC1918 private, CGNAT, or unspecified/multicast space is
//!   rejected unless the operator explicitly opts in.
//! * **DNS rebinding** — because we resolve once, validate, and connect to the
//!   resulting [`SocketAddr`], an in-scope name cannot be rebound to an
//!   internal address between the scope check and the connect.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{anyhow, Result};

/// True when an address must not be contacted by default (internal/local).
pub fn ip_is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => match embedded_ipv4(v6) {
            // Any IPv6 form that carries an embedded IPv4 address
            // (IPv4-mapped `::ffff:a.b.c.d`, IPv4-compatible `::a.b.c.d`, or
            // the NAT64 well-known prefix `64:ff9b::a.b.c.d`) is validated as
            // its embedded IPv4 — otherwise `169.254.169.254` / RFC1918 could
            // slip through dressed up as IPv6.
            Some(v4) => v4_blocked(v4),
            None => v6_blocked(v6),
        },
    }
}

fn v4_blocked(ip: Ipv4Addr) -> bool {
    ip.is_loopback()            // 127.0.0.0/8
        || ip.is_private()      // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()   // 169.254.0.0/16 (incl. cloud metadata)
        // 0.0.0.0/8 "this network" — is_unspecified() only catches 0.0.0.0,
        // but the whole /8 is non-routable and on Linux 0.x.y.z aliases the
        // local host, so block the entire block.
        || ip.octets()[0] == 0
        || ip.is_broadcast()    // 255.255.255.255
        || ip.is_multicast()    // 224.0.0.0/4
        || ip.is_documentation()
        // 100.64.0.0/10 carrier-grade NAT
        || matches!(ip.octets(), [100, b, _, _] if (64..=127).contains(&b))
        // 192.0.0.0/24 IETF protocol assignments
        || matches!(ip.octets(), [192, 0, 0, _])
        // 198.18.0.0/15 benchmarking
        || matches!(ip.octets(), [198, 18 | 19, _, _])
}

/// Extract an embedded IPv4 address from the IPv6 forms that carry one, so the
/// IPv4 denylist can be applied. Returns `None` for genuine IPv6 addresses.
///
/// Handles three embeddings that all end in a 32-bit IPv4 value:
/// * IPv4-mapped `::ffff:a.b.c.d` (`::ffff:0:0/96`)
/// * IPv4-compatible `::a.b.c.d` (`::/96`, deprecated but still parseable)
/// * NAT64 well-known prefix `64:ff9b::a.b.c.d` (`64:ff9b::/96`)
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    // IPv4-mapped (::ffff:0:0/96).
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let seg = ip.segments();
    let o = ip.octets();
    let last_v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    // NAT64 well-known prefix 64:ff9b::/96.
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        return Some(last_v4);
    }
    // IPv4-compatible ::/96 (first 96 bits zero). `::` and `::1` are left to
    // v6_blocked; any other embedded value (e.g. ::169.254.169.254) is checked
    // as IPv4.
    if seg[0..6] == [0, 0, 0, 0, 0, 0]
        && !last_v4.is_unspecified()
        && last_v4 != Ipv4Addr::new(0, 0, 0, 1)
    {
        return Some(last_v4);
    }
    None
}

fn v6_blocked(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // unique local addresses fc00::/7
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        // link-local unicast fe80::/10
        || (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// `host` without the brackets of an IPv6 literal (`[::1]`).
pub fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Resolve `host:port` and return the externally-routable socket addresses.
/// With `allow_private = false` (the default), addresses that point at the
/// local host or internal networks are filtered out, and an error is returned
/// if nothing routable remains.
pub async fn resolve_validated(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare_host(host), port))
        .await
        .map_err(|e| anyhow!("dns resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(anyhow!("no addresses for {host}:{port}"));
    }
    let allowed = permitted(addrs, allow_private);
    if allowed.is_empty() {
        return Err(anyhow!(
            "refusing to connect: {host}:{port} resolves only to internal/loopback/link-local \
             addresses (possible SSRF); enable allow-private-targets to permit internal testing"
        ));
    }
    Ok(allowed)
}

/// The addresses a connection may be tried on.
fn permitted(addrs: Vec<SocketAddr>, allow_private: bool) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .filter(|sa| allow_private || !ip_is_blocked(sa.ip()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_internal_ipv4() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254", // cloud metadata
            "0.0.0.0",
            "100.64.0.1",
            "198.18.0.1",
            "255.255.255.255",
        ] {
            assert!(ip_is_blocked(s.parse().unwrap()), "{s} should be blocked");
        }
    }

    #[test]
    fn blocks_whole_zero_slash_eight() {
        // Not just 0.0.0.0 — the entire 0.0.0.0/8 "this network" block is
        // non-routable and, on Linux, aliases the local host.
        for s in ["0.0.0.0", "0.0.0.1", "0.1.2.3", "0.255.255.255"] {
            assert!(ip_is_blocked(s.parse().unwrap()), "{s} should be blocked");
        }
        // The /8 boundary is respected: 1.x is public.
        assert!(!ip_is_blocked("1.0.0.1".parse().unwrap()));
    }

    #[test]
    fn blocks_nat64_and_compat_embedded_internal_ipv4() {
        // The NAT64 well-known prefix (64:ff9b::/96) and the IPv4-compatible
        // form (::/96) both carry an embedded IPv4 that must be denylisted the
        // same as the bare IPv4 — otherwise metadata/RFC1918 targets could be
        // reached via an IPv6 literal.
        for s in [
            "64:ff9b::a9fe:a9fe",     // NAT64 of 169.254.169.254 (cloud metadata)
            "64:ff9b::0a00:0001",     // NAT64 of 10.0.0.1
            "64:ff9b::7f00:0001",     // NAT64 of 127.0.0.1
            "::a9fe:a9fe",            // IPv4-compatible 169.254.169.254
            "::ffff:169.254.169.254", // IPv4-mapped metadata
        ] {
            assert!(
                ip_is_blocked(s.parse().unwrap()),
                "{s} should be blocked (embedded internal IPv4)"
            );
        }
        // A NAT64-embedded *public* IPv4 (8.8.8.8) stays allowed, so the
        // unwrap doesn't over-block.
        assert!(!ip_is_blocked("64:ff9b::808:808".parse().unwrap()));
    }

    #[test]
    fn allows_public_ipv4() {
        for s in ["8.8.8.8", "1.1.1.1", "93.184.216.34"] {
            assert!(!ip_is_blocked(s.parse().unwrap()), "{s} should be allowed");
        }
    }

    #[test]
    fn blocks_internal_ipv6_and_mapped() {
        for s in [
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(ip_is_blocked(s.parse().unwrap()), "{s} should be blocked");
        }
        assert!(!ip_is_blocked("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn resolve_rejects_loopback_literal() {
        assert!(resolve_validated("127.0.0.1", 80, false).await.is_err());
        assert!(resolve_validated("127.0.0.1", 80, true).await.is_ok());
    }

    #[tokio::test]
    async fn bracketed_ipv6_literals_resolve_and_are_checked() {
        let addrs = resolve_validated("[::1]", 80, true).await.unwrap();
        assert_eq!(addrs, ["[::1]:80".parse().unwrap()]);
        assert!(resolve_validated("[::1]", 80, false).await.is_err());
    }

    #[test]
    fn every_fallback_address_is_checked() {
        let addrs: Vec<SocketAddr> = ["8.8.8.8:80", "127.0.0.1:80", "[::1]:80", "1.1.1.1:80"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        assert_eq!(permitted(addrs.clone(), false), [addrs[0], addrs[3]]);
        assert_eq!(permitted(addrs.clone(), true), addrs);
    }
}

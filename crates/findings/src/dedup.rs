/// Compute the dedup fingerprint (hex blake3).
pub fn fingerprint(
    rule_id: &str,
    host: &str,
    port: u16,
    path: &str,
    insertion_point: Option<&str>,
) -> String {
    let norm = normalize_path(path);
    let canonical = format!(
        "{rule_id}|{host}|{port}|{norm}|{}",
        insertion_point.unwrap_or("")
    );
    format!("b3:{}", blake3::hash(canonical.as_bytes()).to_hex())
}

/// Collapse volatile path segments to `{id}` so near-identical URLs group.
pub fn normalize_path(path: &str) -> String {
    // Strip a query string if present; it's covered by insertion_point.
    let path = path.split('?').next().unwrap_or(path);
    let mut out = String::with_capacity(path.len());
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        if seg.is_empty() {
            continue;
        }
        if is_volatile_segment(seg) {
            out.push_str("{id}");
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// A segment is "volatile" if it looks like an identifier that varies
/// between otherwise-equivalent requests: all digits, a UUID, or a long
/// hex/base-ish token.
fn is_volatile_segment(seg: &str) -> bool {
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // uuid-ish: 8-4-4-4-12 hex with dashes
    if seg.len() == 36 && looks_like_uuid(seg) {
        return true;
    }
    // long hex token (>= 16 hex chars) — session ids, hashes
    if seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    false
}

fn looks_like_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let expect_dash = matches!(i, 8 | 13 | 18 | 23);
        if expect_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_ids_normalize() {
        assert_eq!(normalize_path("/user/1/posts/42"), "/user/{id}/posts/{id}");
        assert_eq!(
            fingerprint("x", "h", 80, "/user/1", None),
            fingerprint("x", "h", 80, "/user/2", None)
        );
    }

    #[test]
    fn uuid_segments_normalize() {
        assert_eq!(
            normalize_path("/o/550e8400-e29b-41d4-a716-446655440000/x"),
            "/o/{id}/x"
        );
    }

    #[test]
    fn long_hex_normalizes_short_stays() {
        assert_eq!(normalize_path("/t/deadbeefdeadbeef"), "/t/{id}");
        assert_eq!(normalize_path("/t/abc"), "/t/abc"); // short, kept
    }

    #[test]
    fn query_string_is_dropped() {
        assert_eq!(normalize_path("/search?q=1&p=2"), "/search");
    }

    #[test]
    fn hex_token_length_boundary() {
        // >= 16 hex chars is volatile; 15 is kept.
        assert_eq!(normalize_path("/t/0123456789abcdef"), "/t/{id}"); // 16 hex
        assert_eq!(
            normalize_path("/t/0123456789abcde"),
            "/t/0123456789abcde" // 15 hex, kept
        );
        // Long but not all hex -> kept (has a non-hex char).
        assert_eq!(normalize_path("/t/zzzzzzzzzzzzzzzz"), "/t/zzzzzzzzzzzzzzzz");
    }

    #[test]
    fn near_uuid_without_dashes_is_not_collapsed() {
        // 36 chars but wrong shape (no dashes at the right spots) is not a uuid;
        // and because it is all hex-or-dash... dashes are not hex so it stays.
        let almost = "550e8400e29b41d4a716446655440000xxxx"; // 36 chars, not uuid
        assert_eq!(
            normalize_path(&format!("/o/{almost}/x")),
            format!("/o/{almost}/x")
        );
    }

    #[test]
    fn mixed_volatile_and_stable_segments() {
        assert_eq!(
            normalize_path("/api/v2/users/12345/comments"),
            "/api/v2/users/{id}/comments"
        );
    }

    #[test]
    fn empty_segments_are_preserved_not_collapsed() {
        // Each `/`-delimited slot still emits its separator, so empty segments
        // (double slashes, a trailing slash) are kept verbatim rather than
        // collapsed. A caller that wants `/a//b/` and `/a/b` to dedup together
        // must canonicalise the path itself first.
        assert_eq!(normalize_path("/a//b/"), "/a//b/");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path(""), "");
    }

    #[test]
    fn root_and_empty_paths_differ() {
        // "/" normalises to "/" while "" normalises to "", so their
        // fingerprints are distinct.
        assert_ne!(
            fingerprint("r", "h", 80, "/", None),
            fingerprint("r", "h", 80, "", None)
        );
    }

    #[test]
    fn different_rule_or_point_differ() {
        assert_ne!(
            fingerprint("xss", "h", 80, "/a", Some("param:q")),
            fingerprint("sqli", "h", 80, "/a", Some("param:q"))
        );
        assert_ne!(
            fingerprint("xss", "h", 80, "/a", Some("param:q")),
            fingerprint("xss", "h", 80, "/a", Some("param:p"))
        );
    }
}

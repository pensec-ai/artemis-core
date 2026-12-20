//! Substitute a list of payload values into a cleaned template.
//!
//! Critical ordering detail: we splice **from the back forward**. If we
//! wrote left-to-right, the first splice would shift every byte offset
//! for the positions to its right and we'd have to re-compute every
//! subsequent range. Walking back-to-front means later-in-buffer
//! positions are substituted first, leaving earlier ranges untouched.

use bytes::{Bytes, BytesMut};
use std::ops::Range;

/// Splice `values[i]` into `template[positions[i]]` for every i; `None` keeps
/// the template's own text.
/// Panics in debug builds if the lengths disagree — callers upstream
/// (the substitution iterator) already guarantee this, so it's a
/// programmer-error invariant rather than runtime input.
pub fn apply(template: &[u8], positions: &[Range<usize>], values: &[Option<Bytes>]) -> Bytes {
    debug_assert_eq!(positions.len(), values.len());
    if positions.is_empty() {
        return Bytes::copy_from_slice(template);
    }
    // Sort by start offset descending — splice from the end so earlier
    // ranges stay valid.
    let mut ordered: Vec<(usize, &Range<usize>, &Bytes)> = positions
        .iter()
        .zip(values.iter())
        .enumerate()
        .filter_map(|(i, (r, v))| v.as_ref().map(|v| (i, r, v)))
        .collect();
    ordered.sort_by_key(|b| std::cmp::Reverse(b.1.start));

    let mut out = BytesMut::with_capacity(template.len() + 32);
    out.extend_from_slice(template);
    for (_, r, v) in &ordered {
        // `splice_range`: replace out[r.start..r.end] with v.
        let before = out.split_to(r.start).to_vec();
        let _removed = out.split_to(r.end - r.start);
        let rest = out.split_off(0);
        out.clear();
        out.extend_from_slice(&before);
        out.extend_from_slice(v);
        out.extend_from_slice(&rest);
    }
    out.freeze()
}

/// Rewrite the head section so every line separator is `\r\n`, even if
/// the caller gave us LF-only input. HTML `<textarea>` elements in the
/// browser strip `\r` silently, so the `raw` string we get from the
/// Intruder UI almost never has CRLFs — pushing LF-only bytes straight
/// onto the wire produces HTTP/1.1 requests that are technically
/// malformed, and Express/Node's body-parser then 400s or hangs
/// because the Content-Length it sees disagrees with what it reads.
///
/// The body is left untouched: binary payloads (images, protobuf, etc.)
/// may legitimately contain bare `\n` bytes that must not be rewritten.
///
/// The head boundary is found by searching for *either* `\r\n\r\n` or
/// `\n\n`, whichever comes first. If neither is present we return the
/// input unchanged.
pub fn normalise_head_line_endings(wire: &[u8]) -> Bytes {
    let (head, body_start) = match split_head(wire) {
        Some(p) => p,
        None => return Bytes::copy_from_slice(wire),
    };

    // Fast path: already CRLF throughout the head.
    let bare_lf_in_head =
        (0..head.len()).any(|i| head[i] == b'\n' && (i == 0 || head[i - 1] != b'\r'));
    if !bare_lf_in_head {
        return Bytes::copy_from_slice(wire);
    }

    let mut out: Vec<u8> = Vec::with_capacity(wire.len() + 16);
    for &b in head {
        if b == b'\n' {
            // If the previous emitted byte is already `\r`, don't double it.
            if out.last().copied() != Some(b'\r') {
                out.push(b'\r');
            }
            out.push(b'\n');
        } else {
            out.push(b);
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(&wire[body_start..]);
    Bytes::from(out)
}

/// Locate the head/body boundary. Returns `(head_slice, body_start_offset)`
/// where `head_slice` excludes the trailing terminator. Accepts either
/// `\r\n\r\n` or `\n\n` so we can cope with both well-formed wire bytes
/// and textarea-normalised ones.
fn split_head(wire: &[u8]) -> Option<(&[u8], usize)> {
    let crlf = wire.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = wire.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if c <= l => Some((&wire[..c], c + 4)),
        (Some(c), None) => Some((&wire[..c], c + 4)),
        (_, Some(l)) => Some((&wire[..l], l + 2)),
        (None, None) => None,
    }
}

/// If the head section of a request contains a `Content-Length:` header,
/// rewrite the value so it matches the actual body length. No-op when:
///   * the head terminator (`\r\n\r\n`) isn't present (shouldn't happen
///     with a parsed template, but defensive)
///   * there is no `Content-Length` header (e.g. GETs, or chunked
///     bodies where Transfer-Encoding controls framing)
///
/// Header-name matching is case-insensitive per RFC 7230. Other
/// occurrences of "Content-Length" inside the body are left alone — we
/// only touch the *first* one inside the head section.
///
/// **Precondition**: the head section uses CRLF line endings. Run
/// [`normalise_head_line_endings`] first if that's not guaranteed.
pub fn recompute_content_length(wire: &[u8]) -> Bytes {
    let Some(p) = wire.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Bytes::copy_from_slice(wire);
    };
    let head_end = p + 4; // index just past the \r\n\r\n
    let body_len = wire.len() - head_end;
    let head_no_term = &wire[..p]; // head bytes minus trailing \r\n\r\n

    let mut new_head: Vec<u8> = Vec::with_capacity(wire.len() + 8);
    let mut found = false;
    let mut start = 0;
    let mut i = 0;
    while i + 1 < head_no_term.len() {
        if head_no_term[i] == b'\r' && head_no_term[i + 1] == b'\n' {
            let line = &head_no_term[start..i];
            write_header_line(&mut new_head, line, body_len, &mut found);
            new_head.extend_from_slice(b"\r\n");
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    // Trailing line that didn't end in CRLF (well-formed heads always have
    // one, but tolerate the edge case so a single malformed input doesn't
    // erase the request).
    if start < head_no_term.len() {
        let line = &head_no_term[start..];
        write_header_line(&mut new_head, line, body_len, &mut found);
        new_head.extend_from_slice(b"\r\n");
    }

    if !found {
        return Bytes::copy_from_slice(wire);
    }
    new_head.extend_from_slice(b"\r\n");
    new_head.extend_from_slice(&wire[head_end..]);
    Bytes::from(new_head)
}

fn write_header_line(out: &mut Vec<u8>, line: &[u8], body_len: usize, found: &mut bool) {
    if !*found {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            if eq_ignore_ascii_case(&line[..colon], b"content-length") {
                out.extend_from_slice(b"Content-Length: ");
                out.extend_from_slice(body_len.to_string().as_bytes());
                *found = true;
                return;
            }
        }
    }
    out.extend_from_slice(line);
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitutes_in_reverse_order_preserving_ranges() {
        // Template: "ABCDEF" with positions at [1..2] and [4..5].
        // Substitute "xx" at [1..2] and "yy" at [4..5].
        let template = b"ABCDEF";
        let positions = vec![1..2, 4..5];
        let values = vec![
            Some(Bytes::from_static(b"xx")),
            Some(Bytes::from_static(b"yy")),
        ];
        let out = apply(template, &positions, &values);
        assert_eq!(&out[..], b"AxxCDyyF");
    }

    #[test]
    fn none_keeps_the_original_text() {
        let values = vec![None, Some(Bytes::from_static(b"yy"))];
        assert_eq!(&apply(b"ABCDEF", &[1..2, 4..5], &values)[..], b"ABCDyyF");
    }

    #[test]
    fn substitutes_single_position() {
        let template = b"GET /api/items/1 HTTP/1.1";
        // We really do want a Vec holding the single position range 15..16, not a range expanded into elements.
        #[allow(clippy::single_range_in_vec_init)]
        let positions = vec![15..16];
        let values = vec![Some(Bytes::from_static(b"42"))];
        let out = apply(template, &positions, &values);
        assert_eq!(&out[..], b"GET /api/items/42 HTTP/1.1");
    }

    #[test]
    fn three_positions_out_of_order_still_work() {
        // Positions listed in source order, not sort order.
        let template = b"---A---B---C---";
        let positions = vec![3..4, 7..8, 11..12];
        let values = vec![
            Some(Bytes::from_static(b"1")),
            Some(Bytes::from_static(b"22")),
            Some(Bytes::from_static(b"333")),
        ];
        let out = apply(template, &positions, &values);
        assert_eq!(&out[..], b"---1---22---333---");
    }

    #[test]
    fn zero_positions_is_passthrough() {
        let template = b"no markers";
        let out = apply(template, &[], &[]);
        assert_eq!(&out[..], template);
    }

    #[test]
    fn recompute_content_length_updates_existing_header() {
        let wire = b"POST /api/auth HTTP/1.1\r\n\
                     Host: localhost:4000\r\n\
                     Content-Length: 21\r\n\
                     Content-Type: application/json\r\n\
                     \r\n\
                     {\"authorization\":85}";
        // Body is 20 bytes; existing header says 21 (the bug).
        let out = recompute_content_length(wire);
        let s = String::from_utf8(out.to_vec()).unwrap();
        assert!(
            s.contains("Content-Length: 20\r\n"),
            "header not rewritten: {s:?}"
        );
        assert!(s.ends_with("{\"authorization\":85}"), "body changed: {s:?}");
        // Other headers untouched.
        assert!(s.contains("Host: localhost:4000\r\n"));
        assert!(s.contains("Content-Type: application/json\r\n"));
    }

    #[test]
    fn recompute_content_length_is_case_insensitive() {
        let wire = b"POST / HTTP/1.1\r\nHost: x\r\ncontent-length: 99\r\n\r\nABC";
        let out = recompute_content_length(wire);
        let s = String::from_utf8(out.to_vec()).unwrap();
        assert!(
            s.contains("Content-Length: 3\r\n"),
            "case-insensitive match failed: {s:?}"
        );
    }

    #[test]
    fn recompute_content_length_no_op_when_header_absent() {
        let wire = b"GET /api/items HTTP/1.1\r\nHost: x\r\n\r\n";
        let out = recompute_content_length(wire);
        // Identical bytes; we shouldn't synthesise a header GETs don't want.
        assert_eq!(&out[..], wire);
    }

    #[test]
    fn recompute_content_length_handles_zero_length_body() {
        let wire = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n";
        let out = recompute_content_length(wire);
        let s = String::from_utf8(out.to_vec()).unwrap();
        assert!(s.contains("Content-Length: 0\r\n"));
    }

    #[test]
    fn recompute_content_length_no_op_when_no_head_terminator() {
        // Defensive case — malformed input shouldn't blow up.
        let wire = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99\r\n";
        let out = recompute_content_length(wire);
        assert_eq!(&out[..], wire);
    }

    #[test]
    fn normalise_head_line_endings_rewrites_lf_only_head() {
        // The exact shape we get from a browser textarea: bare LF
        // throughout the head, plus LF between head and body.
        let wire = b"POST /api/auth HTTP/1.1\n\
                     Host: localhost:4000\n\
                     Content-Length: 21\n\
                     \n\
                     {\"authorization\":85}";
        let out = normalise_head_line_endings(wire);
        let s = String::from_utf8(out.to_vec()).unwrap();
        assert!(s.contains("POST /api/auth HTTP/1.1\r\n"));
        assert!(s.contains("Host: localhost:4000\r\n"));
        assert!(s.contains("Content-Length: 21\r\n"));
        assert!(s.ends_with("\r\n\r\n{\"authorization\":85}"));
        // No bare LF left inside the head.
        let head_end = s.find("\r\n\r\n").unwrap();
        let head = &s.as_bytes()[..head_end];
        for (i, &b) in head.iter().enumerate() {
            if b == b'\n' {
                assert!(
                    i > 0 && head[i - 1] == b'\r',
                    "bare LF at offset {i}: {s:?}"
                );
            }
        }
    }

    #[test]
    fn normalise_head_line_endings_leaves_clean_crlf_alone() {
        let wire = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let out = normalise_head_line_endings(wire);
        assert_eq!(&out[..], wire, "already-CRLF input was modified");
    }

    #[test]
    fn normalise_head_line_endings_preserves_body_bytes() {
        // Body contains a bare `\n` followed by non-text bytes — MUST
        // survive untouched so binary uploads aren't corrupted.
        let mut wire: Vec<u8> = b"POST / HTTP/1.1\nContent-Length: 5\n\n".to_vec();
        wire.extend_from_slice(&[0xDE, 0x0A, 0xAD, 0x0A, 0xBE]);
        let out = normalise_head_line_endings(&wire);
        // Body is the last 5 bytes of `out` and must equal the original.
        let body = &out[out.len() - 5..];
        assert_eq!(body, &[0xDE, 0x0A, 0xAD, 0x0A, 0xBE]);
    }

    #[test]
    fn recompute_content_length_after_normalise_fixes_textarea_input() {
        // End-to-end: textarea-style LF input flows through both steps
        // and produces a valid CRLF request with correct Content-Length.
        let wire = b"POST / HTTP/1.1\n\
                     Host: x\n\
                     Content-Length: 21\n\
                     \n\
                     {\"authorization\":85}";
        let cleaned = normalise_head_line_endings(wire);
        let fixed = recompute_content_length(&cleaned);
        let s = String::from_utf8(fixed.to_vec()).unwrap();
        assert!(
            s.contains("Content-Length: 20\r\n"),
            "rewrite failed: {s:?}"
        );
        assert!(s.contains("\r\n\r\n{\"authorization\":85}"));
    }
}

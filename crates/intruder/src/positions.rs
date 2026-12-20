//! Parse `§…§` payload-position markers out of a raw HTTP request template.
//!
//! Burp-compatible convention: a position is any span between a pair of
//! `§` (U+00A7). `GET /api/items/§1§ HTTP/1.1` has one position covering
//! the byte range of the inner `1`. Markers are always stripped from the
//! returned template — the positions list stores byte ranges into the
//! *cleaned* template, so substitution can splice payloads straight in.
//!
//! `§` encodes as two bytes in UTF-8 (0xC2 0xA7). We scan at byte level
//! and treat the two-byte sequence as the delimiter so the ranges we
//! return are valid byte offsets (not char offsets) into the cleaned
//! bytes.

use bytes::Bytes;
use std::ops::Range;

/// A single payload position in the cleaned template.
pub type Position = Range<usize>;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("unbalanced position markers: found {count} `§` markers (need an even number)")]
    Unbalanced { count: usize },
    #[error("empty position at byte offset {offset} (`§§` with nothing between)")]
    EmptyPosition { offset: usize },
}

/// The two UTF-8 bytes of `§`.
const MARKER: [u8; 2] = [0xC2, 0xA7];

#[derive(Debug, Clone)]
pub struct Parsed {
    /// Template with all `§` markers removed.
    pub template: Bytes,
    /// Byte ranges into `template`, one per position, in source order.
    pub positions: Vec<Position>,
}

/// Scan `raw` for `§...§` markers; return the cleaned template + ranges.
///
/// An odd number of markers is a parse error (unbalanced); an empty
/// pair `§§` is rejected because substituting into a zero-length range
/// has no well-defined meaning for the attack iterator.
pub fn parse(raw: &[u8]) -> Result<Parsed, ParseError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut positions = Vec::new();
    let mut open_at: Option<usize> = None;
    let mut marker_count = 0usize;

    let mut i = 0;
    while i < raw.len() {
        if i + 2 <= raw.len() && raw[i..i + 2] == MARKER {
            marker_count += 1;
            match open_at {
                None => {
                    // Opening marker: remember where the next payload
                    // starts in the cleaned buffer.
                    open_at = Some(out.len());
                }
                Some(start) => {
                    // Closing marker: `start..out.len()` is the byte span
                    // of the inner text.
                    let end = out.len();
                    if start == end {
                        return Err(ParseError::EmptyPosition { offset: start });
                    }
                    positions.push(start..end);
                    open_at = None;
                }
            }
            i += 2;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }

    if !marker_count.is_multiple_of(2) {
        return Err(ParseError::Unbalanced {
            count: marker_count,
        });
    }
    Ok(Parsed {
        template: Bytes::from(out),
        positions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &Parsed) -> String {
        String::from_utf8(p.template.to_vec()).unwrap()
    }

    #[test]
    fn parses_single_marker() {
        let raw = "GET /api/items/§1§ HTTP/1.1\r\n\r\n".as_bytes();
        let p = parse(raw).unwrap();
        assert_eq!(s(&p), "GET /api/items/1 HTTP/1.1\r\n\r\n");
        assert_eq!(p.positions.len(), 1);
        let r = p.positions[0].clone();
        assert_eq!(&p.template[r], b"1");
    }

    #[test]
    fn parses_multiple_markers() {
        let raw = "POST /§a§/§b§ HTTP/1.1\r\n\r\npayload=§c§".as_bytes();
        let p = parse(raw).unwrap();
        assert_eq!(s(&p), "POST /a/b HTTP/1.1\r\n\r\npayload=c");
        assert_eq!(p.positions.len(), 3);
        assert_eq!(&p.template[p.positions[0].clone()], b"a");
        assert_eq!(&p.template[p.positions[1].clone()], b"b");
        assert_eq!(&p.template[p.positions[2].clone()], b"c");
    }

    #[test]
    fn parses_zero_markers() {
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let p = parse(raw).unwrap();
        assert_eq!(&p.template[..], raw);
        assert!(p.positions.is_empty());
    }

    #[test]
    fn unbalanced_marker_is_error() {
        let raw = "GET /§unfinished HTTP/1.1\r\n\r\n".as_bytes();
        assert!(matches!(
            parse(raw),
            Err(ParseError::Unbalanced { count: 1 })
        ));
    }

    #[test]
    fn empty_position_is_error() {
        let raw = "GET /§§ HTTP/1.1\r\n\r\n".as_bytes();
        assert!(matches!(parse(raw), Err(ParseError::EmptyPosition { .. })));
    }
}

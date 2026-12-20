//! Split a raw HTTP/1.1 request or response into byte-range regions: the
//! start line, each header (one region per line, captured by name), and the
//! body. Tolerant of CRLF or LF terminators; the regions point back into the
//! input bytes for the diff to highlight.

use crate::model::ByteRange;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpRegion {
    StartLine,
    HeaderLine { name: String },
    Body,
}

#[derive(Debug, Clone)]
pub struct SplitDoc {
    pub regions: Vec<(HttpRegion, ByteRange)>,
}

impl SplitDoc {
    pub fn start_line(&self) -> Option<ByteRange> {
        self.regions.iter().find_map(|(r, range)| {
            if matches!(r, HttpRegion::StartLine) {
                Some(*range)
            } else {
                None
            }
        })
    }

    pub fn body(&self) -> Option<ByteRange> {
        self.regions.iter().find_map(|(r, range)| {
            if matches!(r, HttpRegion::Body) {
                Some(*range)
            } else {
                None
            }
        })
    }
}

fn next_line_end(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    // Returns (line_end_excl, next_start) — line_end is the byte before
    // the terminator; next_start is after the terminator.
    let mut i = from;
    while i < buf.len() {
        if buf[i] == b'\n' {
            let line_end = if i > 0 && buf[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            return Some((line_end, i + 1));
        }
        i += 1;
    }
    None
}

pub fn split_http(buf: &[u8]) -> SplitDoc {
    let mut regions = Vec::new();
    let mut pos = 0usize;
    // Start line.
    let Some((line_end, next)) = next_line_end(buf, pos) else {
        regions.push((
            HttpRegion::StartLine,
            ByteRange {
                start: 0,
                end: buf.len(),
            },
        ));
        return SplitDoc { regions };
    };
    regions.push((
        HttpRegion::StartLine,
        ByteRange {
            start: pos,
            end: line_end,
        },
    ));
    pos = next;
    // Headers until empty line or EOF.
    loop {
        if pos >= buf.len() {
            return SplitDoc { regions };
        }
        let Some((line_end, next)) = next_line_end(buf, pos) else {
            // Tail without a terminator — treat as a header line.
            let name = header_name(&buf[pos..buf.len()]).unwrap_or_default();
            regions.push((
                HttpRegion::HeaderLine { name },
                ByteRange {
                    start: pos,
                    end: buf.len(),
                },
            ));
            return SplitDoc { regions };
        };
        if line_end == pos {
            // Empty line — body starts after the terminator.
            if next < buf.len() {
                regions.push((
                    HttpRegion::Body,
                    ByteRange {
                        start: next,
                        end: buf.len(),
                    },
                ));
            }
            return SplitDoc { regions };
        }
        let name = header_name(&buf[pos..line_end]).unwrap_or_default();
        regions.push((
            HttpRegion::HeaderLine { name },
            ByteRange {
                start: pos,
                end: line_end,
            },
        ));
        pos = next;
    }
}

fn header_name(line: &[u8]) -> Option<String> {
    let colon = line.iter().position(|&b| b == b':')?;
    Some(std::str::from_utf8(&line[..colon]).ok()?.trim().to_string())
}

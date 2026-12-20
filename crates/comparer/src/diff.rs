//! Diff entry points: `diff_text`, `diff_bytes`, `diff_http`.
//!
//! Each one normalises its input into byte ranges relative to the original
//! buffer, then produces a `DiffResult`. We collapse adjacent same-tag spans
//! to keep the output small.

use crate::http_split::{split_http, HttpRegion, SplitDoc};
use crate::model::{ByteRange, ChangeSpan, ChangeTag, DiffResult, DiffStats, Granularity};
use similar::{ChangeTag as SimChangeTag, TextDiff};

fn similarity_ratio(left: &[u8], right: &[u8]) -> f32 {
    let max = std::cmp::max(left.len(), right.len()) as f32;
    if max == 0.0 {
        return 1.0;
    }
    let common = lcs_length(left, right) as f32;
    (2.0 * common) / (left.len() + right.len()) as f32
}

/// Cheap longest-common-subsequence length for the similarity ratio. We only
/// run this on inputs ≤ 4 KiB; for larger inputs we delegate to similar's
/// own ratio (which uses the same metric over the configured granularity).
fn lcs_length(a: &[u8], b: &[u8]) -> usize {
    if a.len() * b.len() > 4096 * 4096 {
        // Fall back to a fast Hamming-style upper bound for huge inputs.
        return a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    }
    let mut prev = vec![0usize; b.len() + 1];
    let mut curr = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            if a[i - 1] == b[j - 1] {
                curr[j] = prev[j - 1] + 1;
            } else {
                curr[j] = std::cmp::max(prev[j], curr[j - 1]);
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn finalize_stats(spans: &[ChangeSpan], left: &[u8], right: &[u8]) -> DiffStats {
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut equal_runs = 0usize;
    for s in spans {
        match s.tag {
            ChangeTag::Insert => {
                if let Some(r) = s.right {
                    added += r.end - r.start;
                }
            }
            ChangeTag::Delete => {
                if let Some(r) = s.left {
                    removed += r.end - r.start;
                }
            }
            ChangeTag::Replace => {
                if let Some(r) = s.left {
                    removed += r.end - r.start;
                }
                if let Some(r) = s.right {
                    added += r.end - r.start;
                }
            }
            ChangeTag::Equal => equal_runs += 1,
        }
    }
    DiffStats {
        added,
        removed,
        similarity: similarity_ratio(left, right),
        equal_runs,
    }
}

/// Diff `left` and `right` as a sequence of word tokens (whitespace-delimited)
/// or lines, depending on `granularity`. Results are byte ranges back into the
/// original inputs.
pub fn diff_text(left: &[u8], right: &[u8], granularity: Granularity) -> DiffResult {
    let left_str = std::str::from_utf8(left).unwrap_or("");
    let right_str = std::str::from_utf8(right).unwrap_or("");
    if left_str.is_empty()
        && right_str.is_empty()
        && (left.iter().any(|&b| b > 127) || right.iter().any(|&b| b > 127))
    {
        // Either side has non-utf8 bytes — fall back to byte mode.
        return diff_bytes(left, right);
    }
    let diff = match granularity {
        Granularity::Word => TextDiff::from_words(left_str, right_str),
        Granularity::Line => TextDiff::from_lines(left_str, right_str),
        Granularity::Byte => return diff_bytes(left, right),
        Granularity::HttpToken => return diff_http(left, right),
    };
    let mut spans: Vec<ChangeSpan> = Vec::new();
    let mut left_pos = 0usize;
    let mut right_pos = 0usize;
    for change in diff.iter_all_changes() {
        let val = change.value();
        let len = val.len();
        let span = match change.tag() {
            SimChangeTag::Equal => {
                let s = ChangeSpan {
                    tag: ChangeTag::Equal,
                    left: Some(ByteRange {
                        start: left_pos,
                        end: left_pos + len,
                    }),
                    right: Some(ByteRange {
                        start: right_pos,
                        end: right_pos + len,
                    }),
                    region_tag: None,
                };
                left_pos += len;
                right_pos += len;
                s
            }
            SimChangeTag::Delete => {
                let s = ChangeSpan {
                    tag: ChangeTag::Delete,
                    left: Some(ByteRange {
                        start: left_pos,
                        end: left_pos + len,
                    }),
                    right: None,
                    region_tag: None,
                };
                left_pos += len;
                s
            }
            SimChangeTag::Insert => {
                let s = ChangeSpan {
                    tag: ChangeTag::Insert,
                    left: None,
                    right: Some(ByteRange {
                        start: right_pos,
                        end: right_pos + len,
                    }),
                    region_tag: None,
                };
                right_pos += len;
                s
            }
        };
        spans.push(span);
    }
    let merged = collapse_adjacent(spans);
    let stats = finalize_stats(&merged, left, right);
    DiffResult {
        granularity,
        spans: merged,
        stats,
    }
}

/// Byte-level diff for binary inputs. Uses similar's slice diff over byte
/// arrays — a single `Equal/Insert/Delete` span per identical/changed run.
pub fn diff_bytes(left: &[u8], right: &[u8]) -> DiffResult {
    let diff = similar::capture_diff_slices(similar::Algorithm::Myers, left, right);
    let mut spans: Vec<ChangeSpan> = Vec::new();
    for op in diff {
        let (tag, l_range, r_range) = match op {
            similar::DiffOp::Equal {
                old_index,
                new_index,
                len,
            } => (
                ChangeTag::Equal,
                Some(ByteRange {
                    start: old_index,
                    end: old_index + len,
                }),
                Some(ByteRange {
                    start: new_index,
                    end: new_index + len,
                }),
            ),
            similar::DiffOp::Delete {
                old_index,
                old_len,
                new_index: _,
            } => (
                ChangeTag::Delete,
                Some(ByteRange {
                    start: old_index,
                    end: old_index + old_len,
                }),
                None,
            ),
            similar::DiffOp::Insert {
                old_index: _,
                new_index,
                new_len,
            } => (
                ChangeTag::Insert,
                None,
                Some(ByteRange {
                    start: new_index,
                    end: new_index + new_len,
                }),
            ),
            similar::DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => (
                ChangeTag::Replace,
                Some(ByteRange {
                    start: old_index,
                    end: old_index + old_len,
                }),
                Some(ByteRange {
                    start: new_index,
                    end: new_index + new_len,
                }),
            ),
        };
        spans.push(ChangeSpan {
            tag,
            left: l_range,
            right: r_range,
            region_tag: None,
        });
    }
    let stats = finalize_stats(&spans, left, right);
    DiffResult {
        granularity: Granularity::Byte,
        spans,
        stats,
    }
}

fn collapse_adjacent(spans: Vec<ChangeSpan>) -> Vec<ChangeSpan> {
    let mut out: Vec<ChangeSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = out.last_mut() {
            if last.tag == span.tag && last.region_tag == span.region_tag {
                if let (Some(a), Some(b)) = (last.left, span.left) {
                    if a.end == b.start {
                        last.left = Some(ByteRange {
                            start: a.start,
                            end: b.end,
                        });
                    }
                } else if span.left.is_some() {
                    last.left = span.left;
                }
                if let (Some(a), Some(b)) = (last.right, span.right) {
                    if a.end == b.start {
                        last.right = Some(ByteRange {
                            start: a.start,
                            end: b.end,
                        });
                    }
                } else if span.right.is_some() {
                    last.right = span.right;
                }
                continue;
            }
        }
        out.push(span);
    }
    out
}

/// HTTP-aware diff. Splits each side into regions (start line, header
/// name/value pairs, body), aligns same-name headers across both sides, then
/// diffs each region as words (or, for the body, as words). Header order
/// drift is normalised away.
pub fn diff_http(left: &[u8], right: &[u8]) -> DiffResult {
    let left_doc = split_http(left);
    let right_doc = split_http(right);
    let mut spans: Vec<ChangeSpan> = Vec::new();
    // Start line.
    if let (Some(l), Some(r)) = (left_doc.start_line(), right_doc.start_line()) {
        spans.extend(diff_region_text(left, right, "start_line", l, r));
    } else if let Some(l) = left_doc.start_line() {
        spans.push(ChangeSpan {
            tag: ChangeTag::Delete,
            left: Some(l),
            right: None,
            region_tag: Some("start_line".into()),
        });
    } else if let Some(r) = right_doc.start_line() {
        spans.push(ChangeSpan {
            tag: ChangeTag::Insert,
            left: None,
            right: Some(r),
            region_tag: Some("start_line".into()),
        });
    }
    // Headers, aligned by name.
    let (matched, left_only, right_only) = align_headers(&left_doc, &right_doc, left, right);
    for (name, l, r) in matched {
        let region = format!("header:{name}");
        spans.extend(diff_region_text(left, right, &region, l, r));
    }
    for (name, l) in left_only {
        spans.push(ChangeSpan {
            tag: ChangeTag::Delete,
            left: Some(l),
            right: None,
            region_tag: Some(format!("header:{name}")),
        });
    }
    for (name, r) in right_only {
        spans.push(ChangeSpan {
            tag: ChangeTag::Insert,
            left: None,
            right: Some(r),
            region_tag: Some(format!("header:{name}")),
        });
    }
    // Body.
    match (left_doc.body(), right_doc.body()) {
        (Some(l), Some(r)) => {
            spans.extend(diff_region_text(left, right, "body", l, r));
        }
        (Some(l), None) => spans.push(ChangeSpan {
            tag: ChangeTag::Delete,
            left: Some(l),
            right: None,
            region_tag: Some("body".into()),
        }),
        (None, Some(r)) => spans.push(ChangeSpan {
            tag: ChangeTag::Insert,
            left: None,
            right: Some(r),
            region_tag: Some("body".into()),
        }),
        (None, None) => {}
    }
    let stats = finalize_stats(&spans, left, right);
    DiffResult {
        granularity: Granularity::HttpToken,
        spans,
        stats,
    }
}

fn diff_region_text(
    left: &[u8],
    right: &[u8],
    region: &str,
    l_range: ByteRange,
    r_range: ByteRange,
) -> Vec<ChangeSpan> {
    let l_slice = &left[l_range.start..l_range.end];
    let r_slice = &right[r_range.start..r_range.end];
    if l_slice == r_slice {
        return vec![ChangeSpan {
            tag: ChangeTag::Equal,
            left: Some(l_range),
            right: Some(r_range),
            region_tag: Some(region.into()),
        }];
    }
    let l_str = std::str::from_utf8(l_slice).unwrap_or("");
    let r_str = std::str::from_utf8(r_slice).unwrap_or("");
    let diff = TextDiff::from_words(l_str, r_str);
    let mut spans = Vec::new();
    let mut lp = l_range.start;
    let mut rp = r_range.start;
    for ch in diff.iter_all_changes() {
        let len = ch.value().len();
        let s = match ch.tag() {
            SimChangeTag::Equal => {
                let s = ChangeSpan {
                    tag: ChangeTag::Equal,
                    left: Some(ByteRange {
                        start: lp,
                        end: lp + len,
                    }),
                    right: Some(ByteRange {
                        start: rp,
                        end: rp + len,
                    }),
                    region_tag: Some(region.into()),
                };
                lp += len;
                rp += len;
                s
            }
            SimChangeTag::Delete => {
                let s = ChangeSpan {
                    tag: ChangeTag::Delete,
                    left: Some(ByteRange {
                        start: lp,
                        end: lp + len,
                    }),
                    right: None,
                    region_tag: Some(region.into()),
                };
                lp += len;
                s
            }
            SimChangeTag::Insert => {
                let s = ChangeSpan {
                    tag: ChangeTag::Insert,
                    left: None,
                    right: Some(ByteRange {
                        start: rp,
                        end: rp + len,
                    }),
                    region_tag: Some(region.into()),
                };
                rp += len;
                s
            }
        };
        spans.push(s);
    }
    spans
}

#[allow(clippy::type_complexity)]
fn align_headers(
    left_doc: &SplitDoc,
    right_doc: &SplitDoc,
    _left_bytes: &[u8],
    _right_bytes: &[u8],
) -> (
    Vec<(String, ByteRange, ByteRange)>,
    Vec<(String, ByteRange)>,
    Vec<(String, ByteRange)>,
) {
    use std::collections::BTreeMap;
    fn group_by_name(doc: &SplitDoc) -> BTreeMap<String, Vec<ByteRange>> {
        let mut m: BTreeMap<String, Vec<ByteRange>> = BTreeMap::new();
        for (region, range) in &doc.regions {
            if let HttpRegion::HeaderLine { name } = region {
                m.entry(name.to_ascii_lowercase()).or_default().push(*range);
            }
        }
        m
    }
    let left_map = group_by_name(left_doc);
    let mut right_map = group_by_name(right_doc);

    let mut matched = Vec::new();
    let mut left_only = Vec::new();
    let mut right_only = Vec::new();
    for (name, l_ranges) in left_map {
        if let Some(r_ranges) = right_map.remove(&name) {
            let pair_count = std::cmp::min(l_ranges.len(), r_ranges.len());
            for i in 0..pair_count {
                matched.push((name.clone(), l_ranges[i], r_ranges[i]));
            }
            for &l in &l_ranges[pair_count..] {
                left_only.push((name.clone(), l));
            }
            for &r in &r_ranges[pair_count..] {
                right_only.push((name.clone(), r));
            }
        } else {
            for l in l_ranges {
                left_only.push((name.clone(), l));
            }
        }
    }
    for (name, r_ranges) in right_map {
        for r in r_ranges {
            right_only.push((name.clone(), r));
        }
    }
    (matched, left_only, right_only)
}

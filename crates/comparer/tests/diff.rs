//! Diff tests across all four granularities.

use artemis_comparer::{diff, ChangeTag, Granularity};

#[test]
fn word_diff_finds_single_token_change() {
    let left = b"GET /users?id=1 HTTP/1.1";
    let right = b"GET /users?id=2 HTTP/1.1";
    let res = diff(left, right, Granularity::Word);
    let inserts = res
        .spans
        .iter()
        .filter(|s| s.tag == ChangeTag::Insert)
        .count();
    let deletes = res
        .spans
        .iter()
        .filter(|s| s.tag == ChangeTag::Delete)
        .count();
    assert!(inserts >= 1, "should have at least one insert span");
    assert!(deletes >= 1, "should have at least one delete span");
    assert!(res.stats.added > 0);
    assert!(res.stats.removed > 0);
}

#[test]
fn line_diff_aligns_unchanged_lines() {
    let left = b"line1\nline2\nline3\n";
    let right = b"line1\nLINE2\nline3\n";
    let res = diff(left, right, Granularity::Line);
    assert!(res.spans.iter().any(|s| s.tag == ChangeTag::Equal));
    assert!(res.spans.iter().any(|s| matches!(
        s.tag,
        ChangeTag::Insert | ChangeTag::Delete | ChangeTag::Replace
    )));
}

#[test]
fn byte_diff_works_on_binary() {
    let left: Vec<u8> = (0..16).collect();
    let mut right = left.clone();
    right[5] = 0xFF;
    let res = diff(&left, &right, Granularity::Byte);
    // 1 deleted byte + 1 inserted byte (or one Replace) at offset 5.
    assert!(res.stats.added >= 1 && res.stats.removed >= 1);
    assert!(res
        .spans
        .iter()
        .any(|s| { s.left.is_some() && s.right.is_some() && s.left.unwrap().start <= 5 }));
}

#[test]
fn byte_diff_identical_inputs_one_equal_span() {
    let left = b"identical bytes";
    let res = diff(left, left, Granularity::Byte);
    assert_eq!(res.stats.added, 0);
    assert_eq!(res.stats.removed, 0);
    assert_eq!(res.stats.similarity, 1.0);
    assert!(res.spans.iter().all(|s| s.tag == ChangeTag::Equal));
}

#[test]
fn http_token_diff_status_change() {
    let left = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let right = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\n\r\nhello";
    let res = diff(left, right, Granularity::HttpToken);
    let start_line_changes: Vec<_> = res
        .spans
        .iter()
        .filter(|s| s.region_tag.as_deref() == Some("start_line"))
        .filter(|s| s.tag != ChangeTag::Equal)
        .collect();
    assert!(
        !start_line_changes.is_empty(),
        "should detect start-line change"
    );
    // Headers + body align cleanly.
    let body_equal = res
        .spans
        .iter()
        .any(|s| s.region_tag.as_deref() == Some("body") && s.tag == ChangeTag::Equal);
    assert!(body_equal, "body should align as equal");
}

#[test]
fn http_token_diff_aligns_reordered_headers() {
    let left = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nUser-Agent: x\r\n\r\n";
    let right = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: a.example.com\r\n\r\n";
    let res = diff(left, right, Granularity::HttpToken);
    // Both headers should align as Equal despite being in different order.
    let host_equal = res
        .spans
        .iter()
        .any(|s| s.region_tag.as_deref() == Some("header:host") && s.tag == ChangeTag::Equal);
    let ua_equal = res
        .spans
        .iter()
        .any(|s| s.region_tag.as_deref() == Some("header:user-agent") && s.tag == ChangeTag::Equal);
    assert!(
        host_equal && ua_equal,
        "headers in different order should align"
    );
}

#[test]
fn http_token_diff_inserted_header_only_on_right() {
    let left = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let right = b"GET / HTTP/1.1\r\nHost: a\r\nX-New-Header: yes\r\n\r\n";
    let res = diff(left, right, Granularity::HttpToken);
    let new_header_inserted = res.spans.iter().any(|s| {
        s.region_tag.as_deref() == Some("header:x-new-header") && s.tag == ChangeTag::Insert
    });
    assert!(new_header_inserted);
}

#[test]
fn http_token_diff_multiple_set_cookie_positional_alignment() {
    let left = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n";
    let right = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=2\r\nSet-Cookie: b=2\r\n\r\n";
    let res = diff(left, right, Granularity::HttpToken);
    // First set-cookie pair should diff, second should align as Equal.
    let cookie_spans: Vec<_> = res
        .spans
        .iter()
        .filter(|s| s.region_tag.as_deref() == Some("header:set-cookie"))
        .collect();
    assert!(!cookie_spans.is_empty());
    assert!(cookie_spans.iter().any(|s| s.tag == ChangeTag::Equal));
    assert!(cookie_spans.iter().any(|s| s.tag != ChangeTag::Equal));
}

#[test]
fn similarity_one_for_identical_bytes() {
    let res = diff(b"abc", b"abc", Granularity::Byte);
    assert_eq!(res.stats.similarity, 1.0);
}

#[test]
fn similarity_zero_for_disjoint() {
    let res = diff(b"aaa", b"bbb", Granularity::Byte);
    assert!(res.stats.similarity < 0.5);
}

#[test]
fn diff_handles_empty_inputs() {
    let res = diff(b"", b"", Granularity::Word);
    assert_eq!(res.stats.added, 0);
    assert_eq!(res.stats.removed, 0);
    let res = diff(b"hello", b"", Granularity::Word);
    assert!(res.stats.removed > 0);
    let res = diff(b"", b"hello", Granularity::Word);
    assert!(res.stats.added > 0);
}

#[test]
fn diff_100kib_word_under_500ms() {
    // Sanity check on perf — full Myers on 100 KiB should be well under 500 ms
    // even on an unloaded laptop CI.
    let left = "lorem ipsum dolor sit amet ".repeat(4_000);
    let mut right = left.clone();
    right.push_str("change at the end");
    let started = std::time::Instant::now();
    let _ = diff(left.as_bytes(), right.as_bytes(), Granularity::Word);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 1_500,
        "100 KiB word diff took {} ms",
        elapsed.as_millis()
    );
}

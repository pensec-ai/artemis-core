//! Smart-decode cascade tests. The cascade should recognise a JWT, gzip,
//! base64, and percent-encoded query strings.

use artemis_decoder::pipeline::run_one;
use artemis_decoder::{smart_decode, Direction};
use std::collections::BTreeMap;

#[test]
fn smart_recognises_jwt() {
    let token = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig";
    let res = smart_decode(token);
    assert!(
        res.recognised.iter().any(|s| s == "jwt"),
        "cascade: {:?}",
        res.recognised
    );
    let s = String::from_utf8(res.final_bytes).unwrap();
    assert!(s.contains("HS256"));
}

#[test]
fn smart_recognises_gzip_then_html() {
    // Build "<p>hi</p>" gzipped.
    let html = b"<p>hi</p>";
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    use std::io::Write;
    e.write_all(html).unwrap();
    let gzipped = e.finish().unwrap();
    let res = smart_decode(&gzipped);
    assert_eq!(res.recognised.first().map(|s| s.as_str()), Some("gzip"));
    let s = String::from_utf8(res.final_bytes).unwrap();
    assert!(s.contains("<p>"));
}

#[test]
fn smart_decodes_base64() {
    // "hello world" base64 = aGVsbG8gd29ybGQ=
    let res = smart_decode(b"aGVsbG8gd29ybGQ=");
    assert!(res.recognised.iter().any(|s| s == "base64"));
    assert_eq!(res.final_bytes, b"hello world");
}

#[test]
fn smart_decodes_url_encoded() {
    let res = smart_decode(b"hello%20world%21");
    assert!(res.recognised.iter().any(|s| s == "url"));
    assert_eq!(res.final_bytes, b"hello world!");
}

#[test]
fn smart_does_not_destroy_plaintext() {
    // No transformation should be applied to obvious plaintext.
    let res = smart_decode(b"plain old text");
    assert!(res.recognised.is_empty());
    assert_eq!(res.final_bytes, b"plain old text");
}

#[test]
fn smart_chains_layers() {
    // base64(gzip("inner text"))
    use std::io::Write;
    let inner = b"inner text inner text inner text";
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(inner).unwrap();
    let gz = e.finish().unwrap();
    let b64 = run_one("base64", &gz, Direction::Encode, &BTreeMap::new()).unwrap();
    let res = smart_decode(&b64);
    assert_eq!(res.recognised.len(), 2);
    assert_eq!(res.final_bytes, inner);
}

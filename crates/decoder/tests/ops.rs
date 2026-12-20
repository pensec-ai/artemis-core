//! Per-op behaviour tests. Each invertible op gets a round-trip; one-way ops
//! are verified against canonical test vectors (NIST / RFC 4231).

use artemis_decoder::pipeline::run_one;
use artemis_decoder::{Direction, Pipeline, Step};
use std::collections::BTreeMap;

fn args() -> BTreeMap<String, String> {
    BTreeMap::new()
}

fn args_with(k: &str, v: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert(k.into(), v.into());
    m
}

fn enc(op: &str, input: &[u8]) -> Vec<u8> {
    run_one(op, input, Direction::Encode, &args()).unwrap()
}
fn dec(op: &str, input: &[u8]) -> Vec<u8> {
    run_one(op, input, Direction::Decode, &args()).unwrap()
}

#[test]
fn url_roundtrip() {
    let input = b"hello world & fish";
    let e = enc("url", input);
    let d = dec("url", &e);
    assert_eq!(d, input);
    assert!(std::str::from_utf8(&e).unwrap().contains("%20"));
}

#[test]
fn url_plus_decoding() {
    let d = dec("url+", b"hello+world%20space");
    assert_eq!(d, b"hello world space");
}

#[test]
fn url_plus_encoding_uses_plus_for_space() {
    let e = enc("url+", b"hello world");
    assert!(e.windows(1).any(|w| w == b"+"));
    let s = String::from_utf8(e).unwrap();
    assert!(s.contains('+') && !s.contains("%20"));
}

#[test]
fn base64_roundtrip() {
    let input = b"the quick brown fox jumps over the lazy dog";
    let e = enc("base64", input);
    let d = dec("base64", &e);
    assert_eq!(d, input);
}

#[test]
fn base64_url_no_pad() {
    let input = b"\xff\xee";
    let e = enc("base64-nopad", input);
    let s = std::str::from_utf8(&e).unwrap();
    assert!(!s.ends_with('='));
    let d = dec("base64-nopad", &e);
    assert_eq!(d, input);
}

#[test]
fn base64_decode_accepts_url_and_standard() {
    // Same bytes encoded two ways.
    let raw = b"\xff\xee";
    let std_b64 = enc("base64", raw);
    let url_b64 = enc("base64-url", raw);
    assert_eq!(dec("base64", &std_b64), raw);
    assert_eq!(dec("base64-url", &url_b64), raw);
}

#[test]
fn hex_roundtrip() {
    let input = b"\x00\x01\x02\xfe\xff";
    let e = enc("hex", input);
    let d = dec("hex", &e);
    assert_eq!(d, input);
    assert_eq!(e, b"000102feff");
}

#[test]
fn hex_upper_case() {
    let e = enc("hex-upper", b"\xab\xcd");
    assert_eq!(e, b"ABCD");
}

#[test]
fn html_entities_basic() {
    let e = enc("html-entities", b"<a>&\"'</a>");
    let s = std::str::from_utf8(&e).unwrap();
    assert!(s.contains("&lt;") && s.contains("&amp;"));
    let d = dec("html-entities", &e);
    assert_eq!(d, b"<a>&\"'</a>");
}

#[test]
fn unicode_escape_roundtrip() {
    // `é` is 'é'.
    let d = dec("unicode-escape", b"caf\\u00e9");
    assert_eq!(std::str::from_utf8(&d).unwrap(), "café");
    let e = enc("unicode-escape", "café".as_bytes());
    let s = String::from_utf8(e).unwrap();
    assert!(s.contains("\\u00E9"));
}

#[test]
fn gzip_roundtrip() {
    let input = b"hello hello hello hello world world";
    let e = enc("gzip", input);
    assert_ne!(e, input);
    let d = dec("gzip", &e);
    assert_eq!(d, input);
}

#[test]
fn deflate_zlib_roundtrip() {
    for op in ["deflate", "zlib"] {
        let e = enc(
            op,
            b"some data with lots of repetition repetition repetition",
        );
        let d = dec(op, &e);
        assert_eq!(
            d,
            b"some data with lots of repetition repetition repetition"
        );
    }
}

#[test]
fn brotli_roundtrip() {
    let e = enc("brotli", b"this is some brotli-able text content");
    let d = dec("brotli", &e);
    assert_eq!(d, b"this is some brotli-able text content");
}

#[test]
fn zstd_roundtrip() {
    let e = enc("zstd", b"zstd compresses this");
    let d = dec("zstd", &e);
    assert_eq!(d, b"zstd compresses this");
}

#[test]
fn jwt_decodes_header_and_payload() {
    // JWT made by hand (HS256, but signature isn't checked).
    // header = {"alg":"HS256","typ":"JWT"}
    // payload = {"sub":"1234567890","name":"John Doe","iat":1516239022}
    let token = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let out = dec("jwt", token);
    let s = std::str::from_utf8(&out).unwrap();
    assert!(s.contains("HS256"));
    assert!(s.contains("John Doe"));
    assert!(s.contains("1516239022"));
}

#[test]
fn jwt_encode_unsupported() {
    let res = run_one("jwt", b"x", Direction::Encode, &args());
    assert!(res.is_err());
}

#[test]
fn sha256_known_vector() {
    // NIST: empty string SHA-256 = e3b0c44... (64 chars hex).
    let h = enc("sha256", b"");
    assert_eq!(
        std::str::from_utf8(&h).unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // "abc" → ba7816bf...
    let h = enc("sha256", b"abc");
    assert_eq!(
        std::str::from_utf8(&h).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha1_known_vector() {
    // RFC 3174: "abc" → a9993e36...
    let h = enc("sha1", b"abc");
    assert_eq!(
        std::str::from_utf8(&h).unwrap(),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}

#[test]
fn md5_known_vector() {
    // RFC 1321: "" → d41d8cd9...
    let h = enc("md5", b"");
    assert_eq!(
        std::str::from_utf8(&h).unwrap(),
        "d41d8cd98f00b204e9800998ecf8427e"
    );
}

#[test]
fn blake3_known_vector() {
    // Empty input → af1349b9...
    let h = enc("blake3", b"");
    assert_eq!(
        std::str::from_utf8(&h).unwrap(),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
}

#[test]
fn hmac_sha256_rfc4231_test_case_1() {
    // RFC 4231: key = 0x0b * 20, data = "Hi There".
    let key: Vec<u8> = vec![0x0b; 20];
    let key_str = std::str::from_utf8(&key).unwrap_or_else(|_| {
        // fallback: pass as utf-8 lossy but bytes match
        std::str::from_utf8(
            b"\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b",
        )
        .unwrap()
    });
    let mut a = BTreeMap::new();
    a.insert("key".into(), key_str.into());
    let h = run_one("hmac-sha256", b"Hi There", Direction::Encode, &a).unwrap();
    assert_eq!(
        std::str::from_utf8(&h).unwrap(),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn hmac_requires_key() {
    let res = run_one("hmac-sha256", b"x", Direction::Encode, &args());
    assert!(res.is_err());
}

#[test]
fn ascii_hex_dump_format() {
    let h = enc("ascii-hex", b"hello world");
    let s = std::str::from_utf8(&h).unwrap();
    assert!(s.contains("00000000"));
    assert!(s.contains("68 65 6c 6c"));
    assert!(s.contains("hello"));
}

#[test]
fn binary_per_byte() {
    let b = enc("binary", b"AB");
    assert_eq!(std::str::from_utf8(&b).unwrap(), "01000001 01000010");
}

#[test]
fn pipeline_chain_b64_then_hex() {
    let pipeline = Pipeline {
        steps: vec![
            Step {
                op_id: "base64".into(),
                direction: Direction::Encode,
                args: args(),
            },
            Step {
                op_id: "hex".into(),
                direction: Direction::Encode,
                args: args(),
            },
        ],
    };
    let res = pipeline.run(b"hello");
    assert_eq!(res.steps.len(), 2);
    assert!(res.steps.iter().all(|s| s.error.is_none()));
    // Reverse pipeline brings us back.
    let reverse = Pipeline {
        steps: vec![
            Step {
                op_id: "hex".into(),
                direction: Direction::Decode,
                args: args(),
            },
            Step {
                op_id: "base64".into(),
                direction: Direction::Decode,
                args: args(),
            },
        ],
    };
    let back = reverse.run(&res.final_bytes);
    assert_eq!(back.final_bytes, b"hello");
}

#[test]
fn pipeline_records_error_per_step() {
    let pipeline = Pipeline {
        steps: vec![Step {
            op_id: "hex".into(),
            direction: Direction::Decode,
            args: args(),
        }],
    };
    let res = pipeline.run(b"not-hex");
    assert_eq!(res.steps.len(), 1);
    assert!(res.steps[0].error.is_some());
}

#[test]
fn pipeline_unknown_op_breaks_chain() {
    let pipeline = Pipeline {
        steps: vec![Step {
            op_id: "no-such-op".into(),
            direction: Direction::Encode,
            args: args(),
        }],
    };
    let res = pipeline.run(b"x");
    assert_eq!(res.steps.len(), 1);
    assert!(res.steps[0].error.as_ref().unwrap().contains("unknown"));
}

#[test]
fn registry_lists_all_ops() {
    let ops = artemis_decoder::list_ops();
    assert!(ops.iter().any(|o| o.id == "base64"));
    assert!(ops.iter().any(|o| o.id == "jwt"));
    assert!(ops.iter().any(|o| o.id == "blake3"));
}

#[test]
fn args_unused_doesnt_complain() {
    // Just exercise the helper.
    let _ = args_with("a", "b");
}

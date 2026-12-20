//! Compression test: feed the raw byte stream through deflate and look at
//! the ratio. Random data is incompressible; redundant data shrinks. We
//! pass if the ratio is < 0.95 (the input shrunk by ≥ 5 %).
//!
//! Operates on bytes (not bits) because deflate is a byte-oriented codec
//! and looking at flat byte-level patterns is exactly what we want.

use crate::TestResult;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::io::Write;

pub fn run(bytes: &[u8]) -> TestResult {
    if bytes.len() < 64 {
        return TestResult {
            name: "Compression",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 64 bytes, got {}", bytes.len())),
        };
    }
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    let _ = enc.write_all(bytes);
    let compressed = match enc.finish() {
        Ok(v) => v,
        Err(_) => {
            return TestResult {
                name: "Compression",
                p_value: None,
                statistic: 0.0,
                passed: false,
                note: Some("deflate encoder failed".into()),
            };
        }
    };
    let ratio = compressed.len() as f64 / bytes.len() as f64;
    let passed = ratio >= 0.95;
    TestResult {
        name: "Compression",
        p_value: None,
        statistic: ratio,
        passed,
        note: Some(format!("deflate ratio = {ratio:.3}")),
    }
}

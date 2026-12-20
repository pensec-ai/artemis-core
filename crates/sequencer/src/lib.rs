//! Pure-compute token-randomness analysis (session / CSRF tokens, cookies).
//! The caller passes a list of token byte strings; runs a FIPS 140-2-style
//! battery (monobit, poker, runs, long runs, serial, spectral DFT,
//! autocorrelation, compression) plus Shannon entropy at bit / byte /
//! per-position granularity, and rolls the lot into a verdict. No I/O, no async.

use bytes::Bytes;
use serde::Serialize;

pub mod bitstream;
pub mod chi;
pub mod tests;

#[derive(Debug, Clone, Serialize)]
pub struct SequencerSession {
    pub n_tokens: usize,
    pub total_bits: usize,
    /// 0.0 — 1.0 (bits per bit)
    pub bit_entropy: f64,
    /// 0.0 — 8.0 (bits per byte)
    pub char_entropy: f64,
    /// One entropy value per token-byte-position. Length = max token length.
    pub per_position_entropy: Vec<f64>,
    pub fips_tests: Vec<TestResult>,
    pub overall: Verdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct TestResult {
    pub name: &'static str,
    pub p_value: Option<f64>,
    pub statistic: f64,
    pub passed: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Weak,
    Fail,
}

#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnalyzeError {
    #[error("no tokens provided")]
    EmptyInput,
    #[error("insufficient bits: need at least {need}, got {got}")]
    InsufficientBits { need: usize, got: usize },
}

/// Run the full battery + entropy summary on the input tokens.
pub fn analyze(tokens: &[Bytes]) -> Result<SequencerSession, AnalyzeError> {
    if tokens.is_empty() {
        return Err(AnalyzeError::EmptyInput);
    }
    let bits = bitstream::tokens_to_bits(tokens);
    if bits.len() < 100 {
        return Err(AnalyzeError::InsufficientBits {
            need: 100,
            got: bits.len(),
        });
    }
    let flat: Vec<u8> = tokens.iter().flat_map(|t| t.iter().copied()).collect();

    let bit_entropy = bitstream::bit_shannon(&bits);
    let char_entropy = bitstream::byte_shannon(&flat);
    let per_position_entropy = bitstream::per_position_entropy(tokens);

    let fips_tests = vec![
        tests::monobit::run(&bits),
        tests::poker::run(&bits),
        tests::runs::run(&bits),
        tests::long_runs::run(&bits),
        tests::serial::run(&bits),
        tests::spectral::run(&bits),
        tests::autocorrelation::run(&bits),
        tests::compression::run(&flat),
    ];

    let overall = aggregate(&fips_tests, bit_entropy);

    Ok(SequencerSession {
        n_tokens: tokens.len(),
        total_bits: bits.len(),
        bit_entropy,
        char_entropy,
        per_position_entropy,
        fips_tests,
        overall,
    })
}

fn aggregate(results: &[TestResult], bit_entropy: f64) -> Verdict {
    let total = results.len();
    let passed = results.iter().filter(|r| r.passed).count();
    let pass_ratio = passed as f64 / total as f64;
    if passed == total && bit_entropy >= 0.95 {
        Verdict::Pass
    } else if pass_ratio >= 0.8 && bit_entropy >= 0.85 {
        Verdict::Weak
    } else {
        Verdict::Fail
    }
}

#[cfg(test)]
mod public_api_tests {
    use super::*;

    #[test]
    fn empty_input_errors() {
        assert!(matches!(analyze(&[]), Err(AnalyzeError::EmptyInput)));
    }

    #[test]
    fn constant_tokens_fail() {
        // 100 copies of the same 32-byte token — zero entropy.
        let tok = Bytes::from_static(&[0u8; 32]);
        let toks = vec![tok; 100];
        let s = analyze(&toks).unwrap();
        assert_eq!(s.overall, Verdict::Fail);
        assert!(s.bit_entropy < 1e-9, "got {}", s.bit_entropy);
        // Compression test always fails on highly redundant input.
        let comp = s
            .fips_tests
            .iter()
            .find(|t| t.name == "Compression")
            .unwrap();
        assert!(!comp.passed);
        // Monobit should also fail on all-zeros.
        let mono = s.fips_tests.iter().find(|t| t.name == "Monobit").unwrap();
        assert!(!mono.passed);
    }
}

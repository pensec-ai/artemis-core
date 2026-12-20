//! Poker (4-bit) test from FIPS 140-2: divide the bitstream into
//! non-overlapping 4-bit blocks, count how often each of the 16 patterns
//! appears, and chi-squared the observed vs uniform distribution.

use crate::chi::p_value;
use crate::TestResult;
use bitvec::prelude::*;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    let n_blocks = bits.len() / 4;
    if n_blocks < 100 {
        return TestResult {
            name: "Poker (4-bit)",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 400 bits, got {}", bits.len())),
        };
    }
    let mut counts = [0u64; 16];
    for i in 0..n_blocks {
        let off = i * 4;
        let mut nibble = 0u8;
        for j in 0..4 {
            if bits[off + j] {
                nibble |= 1 << (3 - j);
            }
        }
        counts[nibble as usize] += 1;
    }
    let n = n_blocks as f64;
    // FIPS 140-2 closed form: X = (16/n) * Σ counts² − n.
    let sum_sq: f64 = counts.iter().map(|&c| (c as f64).powi(2)).sum();
    let stat = 16.0 / n * sum_sq - n;
    // df = 16 − 1 = 15
    let p = p_value(stat, 15.0);
    TestResult {
        name: "Poker (4-bit)",
        p_value: Some(p),
        statistic: stat,
        passed: p >= 0.01,
        note: None,
    }
}

//! Serial / bigram test: 2-bit pattern uniformity. Counts the four
//! overlapping bigrams (00, 01, 10, 11) and chi-squares against uniform.

use crate::chi::p_value;
use crate::TestResult;
use bitvec::prelude::*;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    if bits.len() < 100 {
        return TestResult {
            name: "Serial (2-bit)",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 100 bits, got {}", bits.len())),
        };
    }
    let mut counts = [0u64; 4];
    for i in 0..bits.len() - 1 {
        let idx = (bits[i] as usize) << 1 | (bits[i + 1] as usize);
        counts[idx] += 1;
    }
    let total: u64 = counts.iter().sum();
    let expected = total as f64 / 4.0;
    let stat: f64 = counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum();
    let p = p_value(stat, 3.0);
    TestResult {
        name: "Serial (2-bit)",
        p_value: Some(p),
        statistic: stat,
        passed: p >= 0.01,
        note: None,
    }
}

//! Monobit: equal frequency of 0 and 1 over the whole bitstream.
//!
//! Statistic: chi-squared with 1 degree of freedom over the
//! observed-vs-expected counts. Expected is `n / 2` for both bins.

use crate::chi::p_value;
use crate::TestResult;
use bitvec::prelude::*;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    let n = bits.len();
    if n < 100 {
        return TestResult {
            name: "Monobit",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 100 bits, got {n}")),
        };
    }
    let ones = bits.count_ones() as f64;
    let zeros = bits.count_zeros() as f64;
    let expected = n as f64 / 2.0;
    let stat = ((ones - expected).powi(2) + (zeros - expected).powi(2)) / expected;
    let p = p_value(stat, 1.0);
    TestResult {
        name: "Monobit",
        p_value: Some(p),
        statistic: stat,
        passed: p >= 0.01,
        note: None,
    }
}

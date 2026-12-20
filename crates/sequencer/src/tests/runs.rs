//! Runs test: the total number of runs (maximal blocks of consecutive
//! equal bits) should be close to the value expected for an i.i.d. half-
//! biased bitstream. Statistic per NIST SP 800-22.

use crate::chi::p_value_normal;
use crate::TestResult;
use bitvec::prelude::*;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    let n = bits.len();
    if n < 100 {
        return TestResult {
            name: "Runs",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 100 bits, got {n}")),
        };
    }
    let ones = bits.count_ones() as f64;
    let pi = ones / n as f64;
    // Pre-test: monobit-like ratio. SP 800-22 §2.3: if |π − 0.5| ≥ 2/√n
    // the runs test is meaningless, return 0 p-value.
    if (pi - 0.5).abs() >= 2.0 / (n as f64).sqrt() {
        return TestResult {
            name: "Runs",
            p_value: Some(0.0),
            statistic: pi,
            passed: false,
            note: Some("bitstream too biased; runs test pre-condition failed".into()),
        };
    }
    let mut v_obs = 1u64;
    for i in 1..n {
        if bits[i] != bits[i - 1] {
            v_obs += 1;
        }
    }
    let nf = n as f64;
    let numerator = (v_obs as f64 - 2.0 * nf * pi * (1.0 - pi)).abs();
    let denominator = 2.0 * (2.0 * nf).sqrt() * pi * (1.0 - pi);
    let z = if denominator == 0.0 {
        0.0
    } else {
        numerator / denominator
    };
    let p = p_value_normal(z);
    TestResult {
        name: "Runs",
        p_value: Some(p),
        statistic: z,
        passed: p >= 0.01,
        note: None,
    }
}

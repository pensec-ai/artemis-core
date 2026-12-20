//! Long runs: no run of identical bits longer than 25 (FIPS 140-2 calls
//! this "no run > 25"). Hard pass/fail — no p-value.

use crate::TestResult;
use bitvec::prelude::*;

const LIMIT: usize = 25;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    if bits.is_empty() {
        return TestResult {
            name: "Long Runs",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some("empty bitstream".into()),
        };
    }
    let mut max_run = 1usize;
    let mut current = 1usize;
    for i in 1..bits.len() {
        if bits[i] == bits[i - 1] {
            current += 1;
            if current > max_run {
                max_run = current;
            }
        } else {
            current = 1;
        }
    }
    let passed = max_run <= LIMIT;
    TestResult {
        name: "Long Runs",
        p_value: None,
        statistic: max_run as f64,
        passed,
        note: if passed {
            None
        } else {
            Some(format!("longest run was {max_run} bits (limit {LIMIT})"))
        },
    }
}

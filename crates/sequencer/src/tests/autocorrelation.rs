//! Autocorrelation: for each lag k in 1..=max_lag, count positions where
//! `bits[i] == bits[i+k]` and compare against the expected n/2.
//!
//! We collapse the series of per-lag p-values into the **minimum** —
//! a single weak lag flags the test. The statistic on the rolled-up
//! result is the lag at which it failed (0 if all lags passed).

use crate::chi::p_value_normal;
use crate::TestResult;
use bitvec::prelude::*;

const MAX_LAG: usize = 64;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    let n = bits.len();
    if n < 200 {
        return TestResult {
            name: "Autocorrelation",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 200 bits, got {n}")),
        };
    }

    let lag_cap = MAX_LAG.min(n / 4);
    let mut min_p = 1.0f64;
    let mut worst_lag = 0usize;
    let mut worst_z = 0.0f64;

    for k in 1..=lag_cap {
        let mut a = 0i64;
        let count = (n - k) as i64;
        for i in 0..(n - k) {
            // bits[i] XOR bits[i+k]; +1 if equal, -1 if different.
            if bits[i] == bits[i + k] {
                a += 1;
            } else {
                a -= 1;
            }
        }
        // Standardise: under H0 the sum is ~0 with variance n−k.
        let z = a as f64 / (count as f64).sqrt();
        let p = p_value_normal(z);
        if p < min_p {
            min_p = p;
            worst_lag = k;
            worst_z = z;
        }
    }

    TestResult {
        name: "Autocorrelation",
        p_value: Some(min_p),
        statistic: worst_z,
        passed: min_p >= 0.01,
        note: if min_p >= 0.01 {
            None
        } else {
            Some(format!("worst lag = {worst_lag}"))
        },
    }
}

//! Spectral (DFT) test: map bits to ±1, run a real FFT, count peaks below
//! a NIST-prescribed cutoff and compare to expected. Per SP 800-22 §2.6.

use crate::chi::p_value_normal;
use crate::TestResult;
use bitvec::prelude::*;
use rustfft::num_complex::Complex64;
use rustfft::FftPlanner;

pub fn run(bits: &BitSlice<u8, Msb0>) -> TestResult {
    let n = bits.len();
    if n < 1000 {
        return TestResult {
            name: "Spectral (DFT)",
            p_value: None,
            statistic: 0.0,
            passed: false,
            note: Some(format!("need ≥ 1000 bits, got {n}")),
        };
    }
    let mut signal: Vec<Complex64> = bits
        .iter()
        .map(|b| Complex64::new(if *b { 1.0 } else { -1.0 }, 0.0))
        .collect();
    let mut planner = FftPlanner::<f64>::new();
    let fft = planner.plan_fft_forward(n);
    fft.process(&mut signal);

    // T = sqrt(log(1/0.05) * n) ≈ 2.995732 * sqrt(n) is NIST's threshold.
    let t = ((1.0_f64 / 0.05).ln() * n as f64).sqrt();
    let half = n / 2;
    let mut n0 = 0u64;
    for sample in signal.iter().take(half) {
        if sample.norm() < t {
            n0 += 1;
        }
    }
    // Expected: 0.95 * (n / 2)
    let n1 = 0.95 * half as f64;
    let denom = (half as f64 * 0.95 * 0.05 / 4.0).sqrt();
    let d = (n0 as f64 - n1) / denom;
    let p = p_value_normal(d);
    TestResult {
        name: "Spectral (DFT)",
        p_value: Some(p),
        statistic: d,
        passed: p >= 0.01,
        note: None,
    }
}

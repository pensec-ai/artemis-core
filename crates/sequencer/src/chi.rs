//! Tiny wrapper around `statrs` for the chi-squared survival function. The
//! battery uses upper-tail probability ("p ≥ threshold means PASS"), so we
//! expose `p_value(x, df) = 1 − cdf(x, df)`.

use statrs::distribution::{ChiSquared, ContinuousCDF};

/// Upper-tail p-value for a chi-squared statistic with `df` degrees of
/// freedom. Returns 1.0 for non-finite or non-positive inputs (any of
/// those would otherwise blow up `statrs`).
pub fn p_value(statistic: f64, df: f64) -> f64 {
    if !statistic.is_finite() || statistic < 0.0 || df <= 0.0 {
        return 1.0;
    }
    match ChiSquared::new(df) {
        Ok(d) => 1.0 - d.cdf(statistic),
        Err(_) => 1.0,
    }
}

/// Standard-normal upper-tail p-value (two-sided). Used by the spectral
/// test which wants `erfc(s / sqrt(2))`. We compute it via a normal CDF
/// (`statrs::distribution::Normal` with mean=0, sd=1).
pub fn p_value_normal(statistic: f64) -> f64 {
    if !statistic.is_finite() {
        return 1.0;
    }
    use statrs::distribution::Normal;
    match Normal::new(0.0, 1.0) {
        Ok(d) => 2.0 * (1.0 - d.cdf(statistic.abs())),
        Err(_) => 1.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p_value_in_unit_interval() {
        let p = p_value(3.84, 1.0);
        assert!(p > 0.0 && p < 1.0);
        // 3.84 is the well-known 95th percentile of χ² with 1 df.
        assert!((p - 0.05).abs() < 0.01);
    }

    #[test]
    fn p_value_clamps_garbage() {
        assert_eq!(p_value(f64::NAN, 1.0), 1.0);
        assert_eq!(p_value(-1.0, 1.0), 1.0);
        assert_eq!(p_value(1.0, 0.0), 1.0);
    }
}

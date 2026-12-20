//! Per-model price table, USD per million tokens. The provider's own usage
//! report drives the arithmetic; missing models default to zero so a local
//! model registers as "free".

use super::UsageReport;

#[derive(Clone, Copy, Debug)]
struct Price {
    input_per_m: f64,
    output_per_m: f64,
    cache_read_per_m: f64,
}

const fn p(i: f64, o: f64, c: f64) -> Price {
    Price {
        input_per_m: i,
        output_per_m: o,
        cache_read_per_m: c,
    }
}

/// Estimated dollar cost of a usage report for `(provider, model)`. Cache
/// reads are billed at the (cheaper) cache rate and are subtracted from the
/// regular input count so we don't double-charge them.
pub fn cost_usd(provider: &str, model: &str, u: &UsageReport) -> f64 {
    let price = price_for(provider, model);
    let cached = u.cache_read_tokens as f64;
    let regular_in = (u.input_tokens as f64 - cached).max(0.0);
    regular_in * price.input_per_m / 1e6
        + u.output_tokens as f64 * price.output_per_m / 1e6
        + cached * price.cache_read_per_m / 1e6
}

fn price_for(provider: &str, model: &str) -> Price {
    match (provider, model) {
        ("anthropic", m) if m.contains("opus") => p(15.0, 75.0, 1.5),
        ("anthropic", m) if m.contains("sonnet") => p(3.0, 15.0, 0.30),
        ("anthropic", m) if m.contains("haiku") => p(0.80, 4.0, 0.08),

        ("openai", m) if m.contains("gpt-4o") => p(2.5, 10.0, 1.25),
        ("openai", m) if m.contains("gpt-4-turbo") => p(10.0, 30.0, 0.0),
        ("openai", m) if m.starts_with("o3-mini") => p(1.10, 4.40, 0.0),
        ("openai", m) if m.starts_with("o3") => p(15.0, 60.0, 0.0),
        ("openai", _) => p(5.0, 15.0, 0.0),

        // Local / unknown — treat as free.
        _ => p(0.0, 0.0, 0.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_pricing() {
        let u = UsageReport {
            input_tokens: 1_000_000,
            output_tokens: 0,
            ..Default::default()
        };
        let c = cost_usd("anthropic", "claude-opus-4-8", &u);
        assert!((c - 15.0).abs() < 1e-6);
    }

    #[test]
    fn sonnet_in_and_out() {
        let u = UsageReport {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Default::default()
        };
        let c = cost_usd("anthropic", "claude-sonnet-4-5", &u);
        // 3.0 in + 15.0 out = 18.0
        assert!((c - 18.0).abs() < 1e-6);
    }

    #[test]
    fn gpt4o_uses_cache_rate_for_cache_reads() {
        let u = UsageReport {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cache_read_tokens: 400_000,
            ..Default::default()
        };
        // 600k regular @ 2.5 + 400k cached @ 1.25 = 1.5 + 0.5 = 2.0
        let c = cost_usd("openai", "gpt-4o", &u);
        assert!((c - 2.0).abs() < 1e-6);
    }

    #[test]
    fn local_is_free() {
        let u = UsageReport {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Default::default()
        };
        let c = cost_usd("openai-compat", "llama-3.1-70b", &u);
        assert!((c - 0.0).abs() < 1e-9);
    }
}

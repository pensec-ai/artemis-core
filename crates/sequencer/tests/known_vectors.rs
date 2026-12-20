//! End-to-end checks: hand-picked input vectors that should obviously
//! pass (PRNG output) or obviously fail (constant / sequential).

use artemis_sequencer::{analyze, Verdict};
use bytes::Bytes;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

#[test]
fn random_tokens_verdict_pass() {
    // 100 × 32 byte tokens of ChaCha20-seeded PRNG output → Verdict::Pass.
    // 25 600 bits is well over every test's threshold.
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let tokens: Vec<Bytes> = (0..100)
        .map(|_| {
            let mut buf = [0u8; 32];
            rng.fill_bytes(&mut buf);
            Bytes::copy_from_slice(&buf)
        })
        .collect();
    let s = analyze(&tokens).unwrap();
    // Bit entropy should be ~1.0.
    assert!(s.bit_entropy > 0.99, "bit entropy was {}", s.bit_entropy);
    // Every test passes (long runs may rarely fail on small sample sizes,
    // but with this seed it doesn't).
    for t in &s.fips_tests {
        assert!(t.passed, "{} failed: {:?}", t.name, t);
    }
    assert_eq!(s.overall, Verdict::Pass);
}

#[test]
fn hex_encoded_random_tokens_fail_without_decoding() {
    // Same PRNG as `random_tokens_verdict_pass`, but each token is now
    // its lowercase-hex representation (the ASCII you'd see on the
    // wire). The Sequencer is supposed to operate on raw bytes, so
    // analysing the hex strings directly should NOT pass — the alphabet
    // is only 16 distinct characters, so Monobit / Poker / Serial
    // legitimately fail.
    //
    // Regression for the v1 ipc/commands.rs encoding picker: if the
    // backend ever drops the hex-decode path, the walkthrough fixture
    // (`/api/tokens` returns hex) will silently start failing again.
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let tokens: Vec<Bytes> = (0..100)
        .map(|_| {
            let mut buf = [0u8; 32];
            rng.fill_bytes(&mut buf);
            // hex::encode-equivalent without pulling another dep.
            let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
            Bytes::from(hex.into_bytes())
        })
        .collect();
    let s = analyze(&tokens).unwrap();
    let monobit = s.fips_tests.iter().find(|t| t.name == "Monobit").unwrap();
    assert!(
        !monobit.passed,
        "ASCII hex shouldn't pass Monobit: {:?}",
        monobit,
    );
    assert_ne!(s.overall, Verdict::Pass);
}

#[test]
fn sequential_tokens_per_position_low_entropy() {
    // Sequential numeric tokens "00001"…"00100". Left-most digits are
    // almost always '0', so per-position entropy is very low on the left.
    let tokens: Vec<Bytes> = (1..=100)
        .map(|i| Bytes::from(format!("{i:05}").into_bytes()))
        .collect();
    let s = analyze(&tokens).unwrap();
    // Position 0 is always '0' → 0 entropy.
    assert!(s.per_position_entropy[0] < 1e-9);
    // Last position varies across all 10 digits → > 1 bit of entropy.
    let last = *s.per_position_entropy.last().unwrap();
    assert!(last > 1.0, "last-position entropy was {last}");
    // Verdict should not be a clean Pass (the bitstream is far from
    // uniform — '0'..'9' is just 10 of 256 byte values).
    assert_ne!(s.overall, Verdict::Pass);
}

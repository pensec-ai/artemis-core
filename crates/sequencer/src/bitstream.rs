//! Bit-level helpers used by every test in the FIPS battery.
//!
//! Tokens come in as `Vec<Bytes>`; we concatenate them and view the result
//! as a flat MSB-first bit stream. The same byte stream is also the source
//! of byte-level entropy and per-position character entropy — those don't
//! need a `BitVec` so we keep separate helpers for them.

use bitvec::prelude::*;
use bytes::Bytes;

/// Concatenate every token's bytes and return one MSB-first `BitVec`. We
/// drop nothing: a 1-byte token contributes exactly 8 bits.
pub fn tokens_to_bits(tokens: &[Bytes]) -> BitVec<u8, Msb0> {
    let total_bytes: usize = tokens.iter().map(|t| t.len()).sum();
    let mut bits = BitVec::<u8, Msb0>::with_capacity(total_bytes * 8);
    for t in tokens {
        for &b in t.iter() {
            for i in (0..8).rev() {
                bits.push((b >> i) & 1 == 1);
            }
        }
    }
    bits
}

/// Bit-level Shannon entropy. Returns a number in [0.0, 1.0].
pub fn bit_shannon(bits: &BitSlice<u8, Msb0>) -> f64 {
    if bits.is_empty() {
        return 0.0;
    }
    let ones = bits.count_ones() as f64;
    let zeros = bits.count_zeros() as f64;
    let total = ones + zeros;
    let mut h = 0.0;
    for &p in &[ones / total, zeros / total] {
        if p > 0.0 {
            h -= p * p.log2();
        }
    }
    h
}

/// Byte-level Shannon entropy over a flat byte stream. Returns a number
/// in [0.0, 8.0].
pub fn byte_shannon(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = c as f64 / total;
        h -= p * p.log2();
    }
    h
}

/// Per-position byte-level entropy. Position `i` looks at the i-th byte of
/// every token. Tokens shorter than `i+1` bytes don't contribute.
pub fn per_position_entropy(tokens: &[Bytes]) -> Vec<f64> {
    let max_len = tokens.iter().map(|t| t.len()).max().unwrap_or(0);
    let mut out = Vec::with_capacity(max_len);
    for i in 0..max_len {
        let column: Vec<u8> = tokens.iter().filter_map(|t| t.get(i).copied()).collect();
        out.push(byte_shannon(&column));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_is_zero_entropy() {
        assert_eq!(bit_shannon(&BitVec::<u8, Msb0>::new()), 0.0);
        assert_eq!(byte_shannon(&[]), 0.0);
    }

    #[test]
    fn uniform_bits_are_max_entropy() {
        // 50/50 split of 0s and 1s → entropy = 1.0
        let mut bits = BitVec::<u8, Msb0>::new();
        for _ in 0..500 {
            bits.push(false);
        }
        for _ in 0..500 {
            bits.push(true);
        }
        let h = bit_shannon(&bits);
        assert!((h - 1.0).abs() < 1e-9, "got {h}");
    }

    #[test]
    fn constant_bits_are_zero_entropy() {
        let bits: BitVec<u8, Msb0> = std::iter::repeat_n(false, 100).collect();
        assert!(bit_shannon(&bits) < 1e-9);
    }

    #[test]
    fn tokens_to_bits_packs_msb_first() {
        let toks = vec![Bytes::from_static(&[0b1100_0000])];
        let bits = tokens_to_bits(&toks);
        assert_eq!(bits.len(), 8);
        assert!(bits[0]);
        assert!(bits[1]);
        assert!(!bits[2]);
    }

    #[test]
    fn per_position_zero_when_column_is_constant() {
        let toks = vec![
            Bytes::from_static(b"AB"),
            Bytes::from_static(b"AC"),
            Bytes::from_static(b"AD"),
        ];
        let pp = per_position_entropy(&toks);
        // Position 0 is always 'A' → 0 entropy. Position 1 has 3 distinct
        // bytes equally likely → log2(3) ≈ 1.585 entropy.
        assert!(pp[0].abs() < 1e-9);
        assert!((pp[1] - 3f64.log2()).abs() < 1e-6);
    }
}

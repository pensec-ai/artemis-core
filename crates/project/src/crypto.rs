//! Optional passphrase encryption for workspace bundles.
//!
//! XChaCha20-Poly1305 AEAD with a per-bundle random salt + nonce; the key is
//! derived from the operator's passphrase with Argon2id. Layout of an encrypted
//! payload: `salt(16) || nonce(24) || ciphertext`.

use anyhow::{anyhow, bail, Result};
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypt `plaintext` under `passphrase`, binding `aad` as additional
/// authenticated data. Returns `salt || nonce || ct`.
///
/// `aad` is authenticated but not encrypted: the same bytes must be supplied
/// to [`decrypt`] or the tag check fails. Bundles pass the plaintext manifest
/// bytes here so manifest tampering is detected on an encrypted bundle.
pub fn encrypt(passphrase: &str, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| anyhow!("rng: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("rng: {e}"))?;

    let key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| anyhow!("encryption failed: {e}"))?;

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a `salt || nonce || ct` blob under `passphrase`, verifying it was
/// sealed with the same `aad`. A wrong passphrase, corrupt ciphertext, or
/// tampered `aad` (e.g. an altered manifest) all fail the tag check.
pub fn decrypt(passphrase: &str, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < SALT_LEN + NONCE_LEN {
        bail!("encrypted payload too short");
    }
    let salt = &blob[..SALT_LEN];
    let nonce = &blob[SALT_LEN..SALT_LEN + NONCE_LEN];
    let ct = &blob[SALT_LEN + NONCE_LEN..];
    let key = derive_key(passphrase, salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| {
            anyhow!("decryption failed: wrong passphrase, tampered manifest, or corrupt bundle")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let pt = b"workspace bytes \x00\x01\xff";
        let aad = b"manifest-bytes";
        let blob = encrypt("correct horse", pt, aad).unwrap();
        assert_ne!(&blob[40..], pt, "ciphertext must differ from plaintext");
        let out = decrypt("correct horse", &blob, aad).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let blob = encrypt("right", b"secret", b"").unwrap();
        assert!(decrypt("wrong", &blob, b"").is_err());
    }

    #[test]
    fn tamper_fails() {
        let mut blob = encrypt("p", b"secret data here", b"").unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(decrypt("p", &blob, b"").is_err());
    }

    #[test]
    fn tampered_aad_fails() {
        // Same passphrase + ciphertext, but different AAD on decrypt → the
        // tag check must fail. This is what detects manifest tampering.
        let blob = encrypt("p", b"payload", b"manifest-v1").unwrap();
        assert!(decrypt("p", &blob, b"manifest-v1").is_ok());
        assert!(decrypt("p", &blob, b"manifest-TAMPERED").is_err());
    }
}

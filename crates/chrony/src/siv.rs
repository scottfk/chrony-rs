//! `siv_nettle.c`: the SIV ciphers of NTS (AES-SIV-CMAC-256 and AES-128-GCM-SIV)
//! over Nettle.

use crate::sys::nettle::{SivCtx, SivMode};

/// `SIV_MAX_KEY_LENGTH`: the longest key of all supported SIVs.
pub const SIV_MAX_KEY_LENGTH: usize = 32;

/// `SIV_MAX_TAG_LENGTH`: the largest difference between the lengths of a
/// ciphertext and its plaintext.
pub const SIV_MAX_TAG_LENGTH: i32 = 16;

/// `SIV_Algorithm`: the identifiers of the IANA AEAD registry.
pub const AEAD_SIV_INVALID: i32 = 0;
pub const AEAD_AES_SIV_CMAC_256: i32 = 15;
pub const AEAD_AES_SIV_CMAC_384: i32 = 16;
pub const AEAD_AES_SIV_CMAC_512: i32 = 17;
pub const AEAD_AES_128_GCM_SIV: i32 = 30;
pub const AEAD_AES_256_GCM_SIV: i32 = 31;

/// `AES128_KEY_SIZE`.
const AES128_KEY_SIZE: i32 = 16;
/// `SIV_DIGEST_SIZE` and `SIV_GCM_DIGEST_SIZE`.
const SIV_DIGEST_SIZE: i32 = 16;
/// `SIV_MIN_NONCE_SIZE`.
const SIV_MIN_NONCE_SIZE: i32 = 1;
/// `SIV_GCM_NONCE_SIZE`.
const SIV_GCM_NONCE_SIZE: i32 = 12;

/// `SIV_Instance`.
#[derive(Debug)]
pub struct Siv {
    algorithm: i32,
    ctx: Option<SivCtx>,
    min_nonce_length: i32,
    max_nonce_length: i32,
    tag_length: i32,
}

/// `SIV_GetKeyLength()`: 0 for an algorithm that isn't supported.
pub fn get_key_length(algorithm: i32) -> i32 {
    match algorithm {
        AEAD_AES_SIV_CMAC_256 => 2 * AES128_KEY_SIZE,
        AEAD_AES_128_GCM_SIV => AES128_KEY_SIZE,
        _ => 0,
    }
}

impl Siv {
    /// `SIV_CreateInstance()`: `None` for an algorithm that isn't supported.
    pub fn new(algorithm: i32) -> Option<Siv> {
        if get_key_length(algorithm) <= 0 {
            return None;
        }

        let (min_nonce_length, max_nonce_length) = match algorithm {
            AEAD_AES_SIV_CMAC_256 => (SIV_MIN_NONCE_SIZE, i32::MAX),
            _ => (SIV_GCM_NONCE_SIZE, SIV_GCM_NONCE_SIZE),
        };

        Some(Siv { algorithm, ctx: None, min_nonce_length, max_nonce_length, tag_length: SIV_DIGEST_SIZE })
    }

    /// `SIV_SetKey()`: whether the key had the algorithm's length.
    pub fn set_key(&mut self, key: &[u8]) -> bool {
        if key.len() as i32 != get_key_length(self.algorithm) {
            return false;
        }

        let mode = if self.algorithm == AEAD_AES_SIV_CMAC_256 { SivMode::Cmac } else { SivMode::Gcm };
        self.ctx = Some(SivCtx::new(mode, key));

        true
    }

    /// `SIV_GetMinNonceLength()`.
    pub fn get_min_nonce_length(&self) -> i32 {
        self.min_nonce_length
    }

    /// `SIV_GetMaxNonceLength()`.
    pub fn get_max_nonce_length(&self) -> i32 {
        self.max_nonce_length
    }

    /// `SIV_GetTagLength()`.
    pub fn get_tag_length(&self) -> i32 {
        assert!((1..=SIV_MAX_TAG_LENGTH).contains(&self.tag_length));
        self.tag_length
    }

    /// Whether the lengths are what `SIV_Encrypt()` and `SIV_Decrypt()` accept.
    fn lengths_ok(&self, nonce_length: usize, plaintext_length: usize, ciphertext_length: usize) -> bool {
        let n = nonce_length as i64;
        n >= self.min_nonce_length as i64
            && n <= self.max_nonce_length as i64
            && plaintext_length <= ciphertext_length
            && plaintext_length as i64 + self.get_tag_length() as i64 == ciphertext_length as i64
    }

    /// `SIV_Encrypt()`: whether a key is set and the lengths are right.
    pub fn encrypt(&self, nonce: &[u8], assoc: &[u8], plaintext: &[u8], ciphertext: &mut [u8]) -> bool {
        let Some(ctx) = &self.ctx else { return false };

        if !self.lengths_ok(nonce.len(), plaintext.len(), ciphertext.len()) {
            return false;
        }

        ctx.encrypt(nonce, assoc, plaintext, ciphertext);
        true
    }

    /// `SIV_Decrypt()`: whether a key is set, the lengths are right and the
    /// ciphertext is authentic.
    pub fn decrypt(&self, nonce: &[u8], assoc: &[u8], ciphertext: &[u8], plaintext: &mut [u8]) -> bool {
        let Some(ctx) = &self.ctx else { return false };

        if !self.lengths_ok(nonce.len(), plaintext.len(), ciphertext.len()) {
            return false;
        }

        ctx.decrypt(nonce, assoc, ciphertext, plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A round trip in both modes, a forged ciphertext, and the algorithms that
    /// aren't supported (the outputs are compared with C's through the probes).
    #[test]
    fn round_trip() {
        for (alg, key_len, nonce_len) in [(AEAD_AES_SIV_CMAC_256, 32, 16), (AEAD_AES_128_GCM_SIV, 16, 12)] {
            let mut siv = Siv::new(alg).unwrap();
            let (nonce, assoc, pt) = (vec![7u8; nonce_len], b"header".to_vec(), b"plaintext!".to_vec());
            let mut ct = vec![0u8; pt.len() + 16];
            assert!(!siv.encrypt(&nonce, &assoc, &pt, &mut ct), "no key");
            assert!(siv.set_key(&vec![1u8; key_len]));
            assert!(siv.encrypt(&nonce, &assoc, &pt, &mut ct));
            let mut out = vec![0u8; pt.len()];
            assert!(siv.decrypt(&nonce, &assoc, &ct, &mut out));
            assert_eq!(out, pt);
            ct[0] ^= 1;
            assert!(!siv.decrypt(&nonce, &assoc, &ct, &mut out));
        }
        assert!(Siv::new(AEAD_AES_SIV_CMAC_384).is_none());
        assert_eq!(get_key_length(AEAD_AES_256_GCM_SIV), 0);
        assert_eq!(get_key_length(AEAD_SIV_INVALID), 0);
    }
}

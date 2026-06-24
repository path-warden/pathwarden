//! AES-256-GCM sealing of CA private keys at rest (design.md §3.3; Requirement 3.1-2).
//!
//! The data-encryption key is derived from `PATHWARD_ENCRYPTION_KEY` via HKDF-SHA256. If the env
//! var is unset, an ephemeral random key is generated and a warning is the caller's responsibility
//! (see [`Encryptor::from_env`]) — cluster state sealed under an ephemeral key is unreadable after
//! restart, which is the documented trade-off.

use pw_errs::{Error, Result};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{self, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};

const HKDF_INFO: &[u8] = b"pathwarden ca key sealing v1";
const HKDF_SALT: &[u8] = b"pathwarden-static-salt";

/// Seals and opens secrets with a derived AES-256-GCM key.
pub struct Encryptor {
    key: LessSafeKey,
    rng: SystemRandom,
    /// True when the underlying master key was randomly generated (no env key present).
    pub ephemeral: bool,
}

impl Encryptor {
    /// Build an encryptor from raw master-key bytes (any length; HKDF stretches/derives 32 bytes).
    pub fn from_master(master: &[u8]) -> Result<Self> {
        let salt = hkdf::Salt::new(HKDF_SHA256, HKDF_SALT);
        let prk = salt.extract(master);
        let okm = prk
            .expand(&[HKDF_INFO], &AES_256_GCM)
            .map_err(|_| Error::internal("hkdf expand failed"))?;
        let mut key_bytes = [0u8; 32];
        okm.fill(&mut key_bytes)
            .map_err(|_| Error::internal("hkdf fill failed"))?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| Error::internal("aead key init failed"))?;
        Ok(Encryptor {
            key: LessSafeKey::new(unbound),
            rng: SystemRandom::new(),
            ephemeral: false,
        })
    }

    /// Build from `PATHWARD_ENCRYPTION_KEY`, or generate an ephemeral key when unset. The caller
    /// should log a warning when [`Encryptor::ephemeral`] is true.
    pub fn from_env() -> Result<Self> {
        match std::env::var("PATHWARD_ENCRYPTION_KEY") {
            Ok(v) if !v.is_empty() => Self::from_master(v.as_bytes()),
            _ => {
                let rng = SystemRandom::new();
                let mut master = [0u8; 32];
                rng.fill(&mut master)
                    .map_err(|_| Error::internal("rng failure generating ephemeral key"))?;
                let mut enc = Self::from_master(&master)?;
                enc.ephemeral = true;
                Ok(enc)
            }
        }
    }

    /// Seal `plaintext`, returning `nonce || ciphertext || tag`.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| Error::internal("rng failure generating nonce"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| Error::internal("aead seal failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    /// Open a blob produced by [`Encryptor::seal`].
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < NONCE_LEN + aead::AES_256_GCM.tag_len() {
            return Err(Error::bad_parameter("sealed blob too short"));
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let mut in_out = ciphertext.to_vec();
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| Error::access_denied("aead open failed (wrong key or tampered)"))?;
        Ok(plaintext.to_vec())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let enc = Encryptor::from_master(b"master-secret").unwrap();
        let blob = enc.seal(b"hello ca key").unwrap();
        assert_ne!(blob, b"hello ca key");
        assert_eq!(enc.open(&blob).unwrap(), b"hello ca key");
    }

    #[test]
    fn wrong_key_fails_to_open() {
        let a = Encryptor::from_master(b"key-a").unwrap();
        let b = Encryptor::from_master(b"key-b").unwrap();
        let blob = a.seal(b"secret").unwrap();
        assert!(matches!(b.open(&blob), Err(Error::AccessDenied(_))));
    }

    #[test]
    fn nonce_is_unique_per_seal() {
        let enc = Encryptor::from_master(b"k").unwrap();
        let one = enc.seal(b"same").unwrap();
        let two = enc.seal(b"same").unwrap();
        assert_ne!(one, two, "fresh nonce must randomize ciphertext");
    }

    #[test]
    fn tampered_blob_rejected() {
        let enc = Encryptor::from_master(b"k").unwrap();
        let mut blob = enc.seal(b"secret").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        assert!(enc.open(&blob).is_err());
    }
}

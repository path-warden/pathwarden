//! AES-256-GCM sealing of CA private keys at rest (design.md §3.3; Requirement 3.1-2).
//!
//! The data-encryption key is derived from `PATHWARD_ENCRYPTION_KEY` via HKDF-SHA256. If the env
//! var is unset, construction **fails closed** ([`Encryptor::from_env_strict`]) unless the caller
//! passes an explicit insecure/development opt-in, in which case an ephemeral random key is generated
//! — cluster state sealed under an ephemeral key is unreadable after restart, so the default (no key,
//! no opt-in) is the safe error (Requirement 4.1-4.5).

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

    /// Build from `PATHWARD_ENCRYPTION_KEY`. When the variable is unset or empty this **fails closed**
    /// (Requirement 4.1) unless `allow_ephemeral` is set by the caller's explicit insecure/development
    /// opt-in, in which case a random ephemeral key is generated (Requirement 4.2). The default path —
    /// no key, no opt-in — is the safe error. `allow_ephemeral` must come from explicit configuration,
    /// never inference (Requirement 4.4). The caller logs the prominent ephemeral warning.
    pub fn from_env_strict(allow_ephemeral: bool) -> Result<Self> {
        let key = std::env::var("PATHWARD_ENCRYPTION_KEY")
            .ok()
            .filter(|v| !v.is_empty());
        Self::from_key_source(key.as_deref(), allow_ephemeral)
    }

    /// Core of [`Encryptor::from_env_strict`], separated from environment access so the fail-closed
    /// policy is unit-testable without mutating process env.
    fn from_key_source(key: Option<&str>, allow_ephemeral: bool) -> Result<Self> {
        match key {
            Some(v) => Self::from_master(v.as_bytes()),
            None if allow_ephemeral => {
                let rng = SystemRandom::new();
                let mut master = [0u8; 32];
                rng.fill(&mut master)
                    .map_err(|_| Error::internal("rng failure generating ephemeral key"))?;
                let mut enc = Self::from_master(&master)?;
                enc.ephemeral = true;
                Ok(enc)
            }
            None => Err(Error::bad_parameter(
                "PATHWARD_ENCRYPTION_KEY is not set. Set a stable encryption key for production, or \
                 enable development mode (--dev / PATHWARD_DEV=true) to permit an insecure ephemeral \
                 key that will not survive a restart",
            )),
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
#[allow(clippy::unwrap_used, clippy::panic)]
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

    #[test]
    fn missing_key_without_optin_fails_closed() {
        // No key + no explicit insecure opt-in -> refuse (Requirement 4.1, 4.4). `let-else` avoids
        // needing `Encryptor: Debug` on the Ok arm.
        let Err(Error::BadParameter(msg)) = Encryptor::from_key_source(None, false) else {
            panic!("expected fail-closed BadParameter for a missing key with no opt-in");
        };
        // The message names the missing var and the opt-in that permits insecure operation (Req 4.5).
        assert!(msg.contains("PATHWARD_ENCRYPTION_KEY"));
        assert!(msg.contains("dev"));
    }

    #[test]
    fn missing_key_with_optin_is_ephemeral() {
        // Explicit opt-in permits an ephemeral key, flagged so the caller warns (Requirement 4.2).
        let enc = Encryptor::from_key_source(None, true).unwrap();
        assert!(enc.ephemeral);
    }

    #[test]
    fn present_key_is_deterministic_and_not_ephemeral() {
        let a = Encryptor::from_key_source(Some("stable-key"), false).unwrap();
        let b = Encryptor::from_key_source(Some("stable-key"), false).unwrap();
        assert!(!a.ephemeral);
        // Same key -> a blob sealed by one opens under the other (deterministic derivation).
        let blob = a.seal(b"payload").unwrap();
        assert_eq!(b.open(&blob).unwrap(), b"payload");
    }
}

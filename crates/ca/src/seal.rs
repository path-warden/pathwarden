//! AES-256-GCM sealing of CA private keys at rest (design.md §3.3; Requirement 3.1-2).
//!
//! The data-encryption key is derived from `PATHWARD_ENCRYPTION_KEY` via HKDF-SHA384. If the env
//! var is unset, construction **fails closed** ([`Encryptor::from_env_strict`]) unless the caller
//! passes an explicit insecure/development opt-in, in which case an ephemeral random key is generated
//! — cluster state sealed under an ephemeral key is unreadable after restart, so the default (no key,
//! no opt-in) is the safe error (Requirement 4.1-4.5).

use pw_errs::{Error, Result};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{self, HKDF_SHA384};
use ring::rand::{SecureRandom, SystemRandom};

const HKDF_INFO: &[u8] = b"pathwarden ca key sealing v2";
const HKDF_SALT: &[u8] = b"pathwarden-static-salt";

/// Seals and opens secrets with a derived AES-256-GCM key.
pub struct Encryptor {
    key: LessSafeKey,
    workload_results: LessSafeKey,
    workload_x509: LessSafeKey,
    workload_jwt: LessSafeKey,
    rng: SystemRandom,
    /// True when the underlying master key was randomly generated (no env key present).
    pub ephemeral: bool,
}

impl Encryptor {
    /// Build an encryptor from raw master-key bytes (any length; HKDF stretches/derives 32 bytes).
    pub fn from_master(master: &[u8]) -> Result<Self> {
        let salt = hkdf::Salt::new(HKDF_SHA384, HKDF_SALT);
        let prk = salt.extract(master);
        let derive = |info: &[u8]| -> Result<LessSafeKey> {
            let mut bytes = [0u8; 32];
            prk.expand(&[info], &AES_256_GCM)
                .map_err(|_| Error::internal("HKDF expand failed"))?
                .fill(&mut bytes)
                .map_err(|_| Error::internal("HKDF fill failed"))?;
            Ok(LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &bytes)
                    .map_err(|_| Error::internal("AEAD key init failed"))?,
            ))
        };
        Ok(Encryptor {
            key: derive(HKDF_INFO)?,
            workload_results: derive(b"pathwarden workload result sealing v1")?,
            workload_x509: derive(b"pathwarden workload x509 key sealing v1")?,
            workload_jwt: derive(b"pathwarden workload jwt key sealing v1")?,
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
        let key = match std::env::var("PATHWARD_ENCRYPTION_KEY") {
            Ok(value) if value.is_empty() => None,
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(Error::bad_parameter(
                    "PATHWARD_ENCRYPTION_KEY contains invalid Unicode",
                ));
            }
        };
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
        self.seal_with(&self.key, &[], plaintext)
    }

    /// Authenticate the durable operation identity and decision digest as associated data.
    pub fn seal_workload_result(&self, binding: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if binding.is_empty() {
            return Err(Error::bad_parameter("missing workload result binding"));
        }
        self.seal_with(&self.workload_results, binding, plaintext)
    }

    fn workload_key(&self, purpose: crate::workload::Purpose) -> &LessSafeKey {
        match purpose {
            crate::workload::Purpose::X509 => &self.workload_x509,
            crate::workload::Purpose::Jwt => &self.workload_jwt,
        }
    }

    pub(super) fn seal_workload_key(
        &self,
        purpose: crate::workload::Purpose,
        aad: &[u8],
        pkcs8: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_with(self.workload_key(purpose), aad, pkcs8)
    }

    pub(super) fn open_workload_key(
        &self,
        purpose: crate::workload::Purpose,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        Self::open_with(self.workload_key(purpose), aad, sealed)
    }

    fn seal_with(&self, key: &LessSafeKey, binding: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| Error::internal("rng failure generating nonce"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(binding), &mut in_out)
            .map_err(|_| Error::internal("aead seal failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    /// Open a blob produced by [`Encryptor::seal`].
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>> {
        Self::open_with(&self.key, &[], blob)
    }

    pub fn open_workload_result(&self, binding: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
        if binding.is_empty() {
            return Err(Error::bad_parameter("missing workload result binding"));
        }
        Self::open_with(&self.workload_results, binding, blob)
    }

    fn open_with(key: &LessSafeKey, binding: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < NONCE_LEN + aead::AES_256_GCM.tag_len() {
            return Err(Error::bad_parameter("sealed blob too short"));
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let mut in_out = ciphertext.to_vec();
        let plaintext = key
            .open_in_place(nonce, Aad::from(binding), &mut in_out)
            .map_err(|_| Error::access_denied("aead open failed (wrong key or tampered)"))?;
        let len = plaintext.len();
        in_out.truncate(len);
        Ok(in_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn fresh_seal_format_opens_sha384_vector_but_not_legacy_ciphertext() -> TestResult {
        // Independent HKDF + AES-GCM vectors, same master, salt, nonce and message.
        let enc = Encryptor::from_master(b"test-master")?;
        let current = hex::decode("000102030405060708090a0babcaa2f44caffa4ffa8fcecd1f181b47064dbc7aa2f1f98afc27878ba38553")?;
        let legacy = hex::decode("000102030405060708090a0b670c5b5b7e6b779547455d910e58400c22486afe7d6ce9f8764ba5f08df93f")?;
        assert_eq!(enc.open(&current)?, b"test CA payload");
        assert!(matches!(enc.open(&legacy), Err(Error::AccessDenied(_))));
        let result = enc.seal_workload_result(b"op A", b"signed payload")?;
        assert_eq!(
            enc.open_workload_result(b"op A", &result)?,
            b"signed payload"
        );
        assert!(enc.open_workload_result(b"op B", &result).is_err());
        assert!(enc.open(&result).is_err());
        assert!(enc.open_workload_result(b"op A", &current).is_err());
        Ok(())
    }

    #[test]
    fn signer_custody_isolated_from_results_cluster_and_other_purpose() -> TestResult {
        use crate::workload::Purpose::{Jwt, X509};
        let enc = Encryptor::from_master(b"test-master")?;
        let result = enc.seal_workload_result(b"binding", b"output")?;
        for (purpose, wrong) in [(Jwt, X509), (X509, Jwt)] {
            let sealed = enc.seal_workload_key(purpose, b"binding", b"der")?;
            assert_eq!(enc.open_workload_key(purpose, b"binding", &sealed)?, b"der");
            assert!(enc.open_workload_key(wrong, b"binding", &sealed).is_err());
            assert!(enc
                .open_workload_key(purpose, b"different domain", &sealed)
                .is_err());
            assert!(enc.open_workload_result(b"binding", &sealed).is_err());
            assert!(enc.open(&sealed).is_err());
            assert!(enc.open_workload_key(purpose, b"binding", &result).is_err());
        }
        Ok(())
    }

    #[test]
    fn seal_open_roundtrip() -> TestResult {
        let enc = Encryptor::from_master(b"master-secret")?;
        let blob = enc.seal(b"hello ca key")?;
        assert_ne!(blob, b"hello ca key");
        assert_eq!(enc.open(&blob)?, b"hello ca key");
        Ok(())
    }

    #[test]
    fn wrong_key_fails_to_open() -> TestResult {
        let a = Encryptor::from_master(b"key-a")?;
        let b = Encryptor::from_master(b"key-b")?;
        let blob = a.seal(b"secret")?;
        assert!(matches!(b.open(&blob), Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn nonce_is_unique_per_seal() -> TestResult {
        let enc = Encryptor::from_master(b"k")?;
        let one = enc.seal(b"same")?;
        let two = enc.seal(b"same")?;
        assert_ne!(one, two, "fresh nonce must randomize ciphertext");
        Ok(())
    }

    #[test]
    fn tampered_blob_rejected() -> TestResult {
        let enc = Encryptor::from_master(b"k")?;
        let mut blob = enc.seal(b"secret")?;
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        assert!(enc.open(&blob).is_err());
        Ok(())
    }

    #[test]
    fn missing_key_without_optin_fails_closed() -> TestResult {
        // No key + no explicit insecure opt-in -> refuse (Requirement 4.1, 4.4). `let-else` avoids
        // needing `Encryptor: Debug` on the Ok arm.
        let msg = match Encryptor::from_key_source(None, false) {
            Err(Error::BadParameter(msg)) => msg,
            _ => {
                return Err(
                    "expected fail-closed BadParameter for a missing key with no opt-in".into(),
                )
            }
        };
        // The message names the missing var and the opt-in that permits insecure operation (Req 4.5).
        assert!(msg.contains("PATHWARD_ENCRYPTION_KEY"));
        assert!(msg.contains("dev"));
        Ok(())
    }

    #[test]
    fn missing_key_with_optin_is_ephemeral() -> TestResult {
        // Explicit opt-in permits an ephemeral key, flagged so the caller warns (Requirement 4.2).
        let enc = Encryptor::from_key_source(None, true)?;
        assert!(enc.ephemeral);
        Ok(())
    }

    #[test]
    fn present_key_is_deterministic_and_not_ephemeral() -> TestResult {
        let a = Encryptor::from_key_source(Some("stable-key"), false)?;
        let b = Encryptor::from_key_source(Some("stable-key"), false)?;
        assert!(!a.ephemeral);
        // Same key -> a blob sealed by one opens under the other (deterministic derivation).
        let blob = a.seal(b"payload")?;
        assert_eq!(b.open(&blob)?, b"payload");
        Ok(())
    }
}

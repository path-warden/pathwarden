//! `pathwardctl release sign` / `release verify` — sign a release artifact with a detached ES256
//! signature and verify one, reusing the cluster's `pw_upgrade` signing core (Phase 3 #14,
//! specs/supply-chain-hardening; REQ-228..230). Fully offline: no cluster connection, no admin client.
//!
//! The signature format is the same detached ES256-JWT-over-SHA-256 the cluster already uses for
//! signed upgrade artifacts, so releases are verified by the exact code path we trust for agent
//! upgrades. The release key is a dedicated ES256 keypair, distinct from the cluster CA, supplied as
//! PEM files (never embedded).

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pw_errs::{Error, Result};
use std::path::Path;

/// Sign `artifact` with the ES256 private key PEM `key_pem`, returning the detached signature.
///
/// This is intentionally implemented in the offline CLI command: the private key is supplied by
/// the local operator and never enters the online upgrade service.
pub fn sign_bytes(key_pem: &str, artifact: &[u8]) -> Result<String> {
    let key = EncodingKey::from_ec_pem(key_pem.as_bytes())
        .map_err(|e| Error::bad_parameter(format!("release signing key: {e}")))?;
    encode(
        &Header::new(Algorithm::ES256),
        &pw_upgrade::artifact_claims(artifact),
        &key,
    )
    .map_err(|e| Error::internal(format!("release signature: {e}")))
}

/// Verify `artifact` against `signature` using the ES256 public key PEM `pubkey_pem`. Fails **closed**:
/// an unsigned, tampered, or wrong-key artifact returns `Err` (delegates to the fail-closed
/// `pw_upgrade::verify_artifact`).
pub fn verify_bytes(pubkey_pem: &str, artifact: &[u8], signature: &str) -> Result<()> {
    pw_upgrade::verify_artifact(&[pubkey_pem.to_string()], artifact, signature)
}

fn read_pem(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|e| Error::bad_parameter(format!("read {}: {e}", path.display())))
}

fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::bad_parameter(format!("read {}: {e}", path.display())))
}

/// Sign the artifact file at `artifact_path` with the private key PEM at `key_path`.
pub fn sign(key_path: &Path, artifact_path: &Path) -> Result<String> {
    sign_bytes(&read_pem(key_path)?, &read_bytes(artifact_path)?)
}

/// Verify the artifact file at `artifact_path` against `signature` using the public key PEM at
/// `pubkey_path`.
pub fn verify(pubkey_path: &Path, artifact_path: &Path, signature: &str) -> Result<()> {
    verify_bytes(
        &read_pem(pubkey_path)?,
        &read_bytes(artifact_path)?,
        signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};

    fn es256_keypair() -> TestResult<(String, Vec<String>)> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        Ok((key.serialize_pem(), vec![key.public_key_pem()]))
    }
    #[tokio::test]
    async fn sign_then_verify_roundtrips() -> TestResult {
        let (priv_pem, pub_pems) = es256_keypair()?;
        let artifact = b"pathward-server-v1.0.0-x86_64";
        let sig = sign_bytes(&priv_pem, artifact)?;
        assert!(verify_bytes(
            required(pub_pems.first(), "release public key")?,
            artifact,
            &sig
        )
        .is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn tampered_artifact_is_rejected() -> TestResult {
        let (priv_pem, pub_pems) = es256_keypair()?;
        let sig = sign_bytes(&priv_pem, b"original-binary")?;
        assert!(
            verify_bytes(
                required(pub_pems.first(), "release public key")?,
                b"tampered-binary",
                &sig
            )
            .is_err(),
            "a modified artifact must not verify against the original signature"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wrong_public_key_is_rejected() -> TestResult {
        let (priv_pem, _) = es256_keypair()?;
        let (_, other_pub) = es256_keypair()?;
        let artifact = b"pathward-relay-v1.0.0";
        let sig = sign_bytes(&priv_pem, artifact)?;
        // A signature valid under one key must not verify under an unrelated release key.
        assert!(verify_bytes(
            required(other_pub.first(), "other release public key")?,
            artifact,
            &sig
        )
        .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn malformed_signature_is_rejected() -> TestResult {
        let (_, pub_pems) = es256_keypair()?;
        assert!(verify_bytes(
            required(pub_pems.first(), "release public key")?,
            b"x",
            "not-a-jwt-signature"
        )
        .is_err());
        Ok(())
    }

    /// Exercise the file-path wrappers end to end (the CLI layer): write a real ES256 keypair and an
    /// artifact to disk, `sign` the file, then `verify` it against the on-disk public key.
    #[tokio::test]
    async fn file_path_sign_then_verify_roundtrips() -> TestResult {
        use std::io::Write;
        let (priv_pem, pub_pems) = es256_keypair()?;
        let dir = std::env::temp_dir().join(format!("pwctl-release-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let key_path = dir.join("rel-priv.pem");
        let pub_path = dir.join("rel-pub.pem");
        let art_path = dir.join("artifact.bin");
        std::fs::File::create(&key_path)?.write_all(priv_pem.as_bytes())?;
        std::fs::File::create(&pub_path)?
            .write_all(required(pub_pems.first(), "release public key")?.as_bytes())?;
        std::fs::File::create(&art_path)?.write_all(b"pathward-server-v1.0.0")?;

        let sig = sign(&key_path, &art_path)?;
        assert!(verify(&pub_path, &art_path, &sig).is_ok());

        // A wrong signature file-path verify fails closed.
        assert!(verify(&pub_path, &art_path, "garbage").is_err());
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

//! Signed agent/service auto-upgrade primitives (Requirement 15).
//!
//! The cluster advertises an approved [`TargetVersion`] per agent kind and makes a signed
//! [`ArtifactMeta`] available. An agent (or a leaf service) decides whether to upgrade
//! ([`should_upgrade`]), retrieves the artifact bytes, and **verifies the cluster signature against
//! the CA's JWT public key it already pins** ([`verify_artifact`]) before applying it — fail closed,
//! so a tampered or unsigned artifact is never applied. Signatures are detached ES256 JWTs over the
//! artifact's SHA-256, reusing the CA's existing JWT signing material (no new key class).
//!
//! This crate owns the security-critical, unit-testable core (records, decision, sign/verify). The
//! retrieval transport and the OS-level swap-and-restart are the caller's (agent) responsibility.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum size of an artifact stored **inline** in the backend (Requirement 15.3). Inline artifacts
/// live base64-encoded in a single KV value, so this bounds backend/value bloat and the request body;
/// binaries larger than this must use an external `location` instead of inline storage.
pub const MAX_INLINE_ARTIFACT: usize = 16 * 1024 * 1024;

/// The approved target version for an agent kind (`relay`/`connector`) or a leaf's proxy/auth service.
/// Persisted by the cluster at `/versions/<kind>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetVersion {
    pub kind: String,
    pub version: String,
}

/// Metadata for a signed upgrade artifact, persisted at `/artifacts/<kind>/<version>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactMeta {
    pub kind: String,
    pub version: String,
    /// Detached cluster signature (an ES256 JWT over the artifact's SHA-256), verifiable with the CA
    /// JWT public key an agent already pins.
    pub signature: String,
    pub size: u64,
    /// Where the bytes live (object-store URL or backend key); opaque to this crate.
    pub location: String,
}

/// Whether an agent on `current` should upgrade to `target` (Requirement 15.1-15.2). Upgrades only
/// when auto-upgrade is enabled AND the versions differ; a disabled agent, an unknown current
/// version, or an already-matching version never upgrades (idempotent, no accidental churn).
pub fn should_upgrade(auto_upgrade: bool, current: &str, target: &str) -> bool {
    auto_upgrade && !current.is_empty() && !target.is_empty() && current != target
}

/// Detached-signature JWT claims: the artifact's SHA-256 (hex). `exp` is present for JWT well-formedness
/// but not enforced — artifacts are immutable, so a signature does not expire.
#[derive(Serialize, Deserialize)]
struct SigClaims {
    sha256: String,
    exp: usize,
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    hex::encode(digest.as_ref())
}

/// Sign an artifact with the CA JWT **private** key PEM, producing a detached cluster signature
/// (Requirement 15.4). Callers pass `ca.jwt_signing_material().0`.
pub fn sign_artifact(jwt_priv_pem: &str, artifact: &[u8]) -> Result<String> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    let claims = SigClaims {
        sha256: sha256_hex(artifact),
        // Far future (year ~2100); artifacts are immutable so the signature does not expire.
        exp: 4_102_444_800,
    };
    let key = EncodingKey::from_ec_pem(jwt_priv_pem.as_bytes())
        .map_err(|e| Error::internal(format!("artifact sign key: {e}")))?;
    encode(&Header::new(Algorithm::ES256), &claims, &key)
        .map_err(|e| Error::internal(format!("artifact sign: {e}")))
}

/// Verify an artifact against a detached `signature` using any currently-active CA JWT public key PEM
/// (newest-first, honoring rotation). Fails **closed** (Requirement 15.4): an unsigned, tampered, or
/// unverifiable artifact is rejected. Returns `Ok(())` only when a pinned key validates the signature
/// AND the signed SHA-256 matches the artifact bytes.
pub fn verify_artifact(jwt_pub_pems: &[String], artifact: &[u8], signature: &str) -> Result<()> {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
    let want = sha256_hex(artifact);
    let mut validation = Validation::new(Algorithm::ES256);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    for pem in jwt_pub_pems {
        let Ok(key) = DecodingKey::from_ec_pem(pem.as_bytes()) else {
            continue;
        };
        if let Ok(data) = decode::<SigClaims>(signature, &key, &validation) {
            if data.claims.sha256 == want {
                return Ok(());
            }
            return Err(Error::access_denied("artifact signature hash mismatch"));
        }
    }
    Err(Error::access_denied(
        "artifact signature not verifiable against any active CA key",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn should_upgrade_only_when_enabled_and_versions_differ() {
        assert!(should_upgrade(true, "1.0.0", "1.1.0"));
        assert!(!should_upgrade(false, "1.0.0", "1.1.0"), "disabled never upgrades");
        assert!(!should_upgrade(true, "1.1.0", "1.1.0"), "same version is a no-op");
        assert!(!should_upgrade(true, "", "1.1.0"), "unknown current does not upgrade");
        assert!(!should_upgrade(true, "1.0.0", ""), "no target does not upgrade");
    }

    fn jwt_material() -> (String, Vec<String>) {
        let enc = pw_ca::Encryptor::from_master(b"upgrade-test-key").unwrap();
        let ca = pw_ca::CertAuthority::new("test", enc).unwrap();
        ca.jwt_signing_material().unwrap()
    }

    #[test]
    fn sign_then_verify_roundtrips() {
        let (priv_pem, pub_pems) = jwt_material();
        let artifact = b"pathward-relay-binary-v1.1.0";
        let sig = sign_artifact(&priv_pem, artifact).unwrap();
        assert!(verify_artifact(&pub_pems, artifact, &sig).is_ok());
    }

    #[test]
    fn tampered_artifact_is_rejected() {
        let (priv_pem, pub_pems) = jwt_material();
        let sig = sign_artifact(&priv_pem, b"original-bytes").unwrap();
        // A different artifact with the original signature must not verify (hash mismatch).
        assert!(verify_artifact(&pub_pems, b"tampered-bytes", &sig).is_err());
    }

    #[test]
    fn unsigned_or_foreign_signature_is_rejected() {
        let (_priv, pub_pems) = jwt_material();
        // Garbage signature.
        assert!(verify_artifact(&pub_pems, b"x", "not-a-jwt").is_err());
        // A signature from a DIFFERENT cluster CA must not verify against ours.
        let (other_priv, _) = jwt_material();
        let foreign = sign_artifact(&other_priv, b"x").unwrap();
        assert!(verify_artifact(&pub_pems, b"x", &foreign).is_err());
    }
}

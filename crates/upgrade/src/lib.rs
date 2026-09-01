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

/// A parsed `MAJOR.MINOR.PATCH` version. Pre-release/build-metadata suffixes are out of scope for
/// v1.0 (see `docs/versioning.md`), so a version is exactly three dot-separated non-negative
/// integers. Field order is precedence order, so the derived [`Ord`] gives correct SemVer precedence
/// (compare major, then minor, then patch) for free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    /// Parse exactly three dot-separated non-negative integers. Rejects empty parts, a leading `v`,
    /// extra or missing components, non-digit characters, surrounding whitespace, and leading zeros
    /// (`01`) — there is no silent truncation, so a malformed version is always an error rather than
    /// a surprising value.
    pub fn parse(s: &str) -> Result<Version> {
        let bad = || Error::bad_parameter(format!("{s:?} is not valid semver (MAJOR.MINOR.PATCH)"));
        let mut parts = s.split('.');
        let major = parse_component(parts.next().ok_or_else(bad)?).map_err(|_| bad())?;
        let minor = parse_component(parts.next().ok_or_else(bad)?).map_err(|_| bad())?;
        let patch = parse_component(parts.next().ok_or_else(bad)?).map_err(|_| bad())?;
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(Version {
            major,
            minor,
            patch,
        })
    }
}

/// Parse one version component: a non-empty run of ASCII digits with no leading zero (except `"0"`
/// itself). Returns a typed error for anything else so [`Version::parse`] can reject it uniformly.
fn parse_component(part: &str) -> Result<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::bad_parameter("invalid semver component"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(Error::bad_parameter("semver component has a leading zero"));
    }
    part.parse::<u64>()
        .map_err(|error| Error::bad_parameter(format!("semver component: {error}")))
}

/// The SemVer policy verdict for moving from `current` to `target` (both well-formed). This is the
/// single source of truth for the upgrade policy; [`should_upgrade`] and the CLI's decision reporting
/// are both expressed in terms of it, so the bool gate and the operator-facing report can never
/// disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeAssessment {
    /// `target == current` — nothing to do.
    UpToDate,
    /// Same MAJOR, `target > current` — a safe forward move; the only case that auto-upgrades.
    Upgrade,
    /// `target < current` — refused; the auto-upgrade path never moves backward.
    Downgrade,
    /// `target.major != current.major` — gated to manual migration, never a silent in-band upgrade.
    MajorBoundary,
}

/// Assess an upgrade from `current` to `target` per the SemVer policy (`docs/versioning.md`). Returns
/// an `Err` (`BadParameter`) if either string is not valid `MAJOR.MINOR.PATCH`, so a malformed input
/// is surfaced rather than defaulting to "upgrade".
pub fn assess_upgrade(current: &str, target: &str) -> Result<UpgradeAssessment> {
    let cur = Version::parse(current)?;
    let tgt = Version::parse(target)?;
    if cur.major != tgt.major {
        return Ok(UpgradeAssessment::MajorBoundary);
    }
    Ok(match tgt.cmp(&cur) {
        std::cmp::Ordering::Equal => UpgradeAssessment::UpToDate,
        std::cmp::Ordering::Greater => UpgradeAssessment::Upgrade,
        std::cmp::Ordering::Less => UpgradeAssessment::Downgrade,
    })
}

/// Whether an agent on `current` should upgrade to `target` (Requirement 15.1-15.2). Upgrades only
/// when auto-upgrade is enabled AND [`assess_upgrade`] classifies the move as a same-MAJOR forward
/// [`UpgradeAssessment::Upgrade`]. This fails closed: a downgrade, a MAJOR-boundary crossing, an
/// equal version, or a malformed version string all yield `false` (idempotent, no accidental churn,
/// never a silent backward or incompatible move).
pub fn should_upgrade(auto_upgrade: bool, current: &str, target: &str) -> bool {
    auto_upgrade
        && matches!(
            assess_upgrade(current, target),
            Ok(UpgradeAssessment::Upgrade)
        )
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
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn version_parse_accepts_well_formed() -> TestResult {
        assert_eq!(
            Version::parse("0.1.0")?,
            Version {
                major: 0,
                minor: 1,
                patch: 0
            }
        );
        assert_eq!(
            Version::parse("1.2.3")?,
            Version {
                major: 1,
                minor: 2,
                patch: 3
            }
        );
        assert_eq!(
            Version::parse("10.20.30")?,
            Version {
                major: 10,
                minor: 20,
                patch: 30
            }
        );
        Ok(())
    }

    #[test]
    fn version_parse_rejects_malformed() {
        for s in [
            "", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.x", "1.-1.0", " 1.2.3 ", "01.2.3", "1.02.3",
        ] {
            assert!(Version::parse(s).is_err(), "{s:?} should be rejected");
        }
    }

    #[test]
    fn version_ordering_is_semver_precedence() -> TestResult {
        let a = Version::parse("1.2.3")?;
        let b = Version::parse("1.10.0")?;
        let c = Version::parse("2.0.0")?;
        assert!(a < b, "1.2.3 < 1.10.0 (numeric, not lexical)");
        assert!(b < c, "1.10.0 < 2.0.0");
        assert_eq!(a, Version::parse("1.2.3")?);
        Ok(())
    }

    #[test]
    fn assess_upgrade_classifies_each_move() -> TestResult {
        use UpgradeAssessment::*;
        assert_eq!(assess_upgrade("1.2.0", "1.3.0")?, Upgrade, "forward minor");
        assert_eq!(assess_upgrade("1.2.0", "1.2.1")?, Upgrade, "forward patch");
        assert_eq!(assess_upgrade("1.2.0", "1.2.0")?, UpToDate, "equal");
        assert_eq!(assess_upgrade("1.3.0", "1.2.0")?, Downgrade, "lower minor");
        assert_eq!(assess_upgrade("1.2.1", "1.2.0")?, Downgrade, "lower patch");
        assert_eq!(assess_upgrade("1.9.9", "2.0.0")?, MajorBoundary, "major up");
        assert_eq!(
            assess_upgrade("2.0.0", "1.9.9")?,
            MajorBoundary,
            "major down"
        );
        assert!(assess_upgrade("bad", "1.2.0").is_err(), "malformed current");
        assert!(assess_upgrade("1.2.0", "bad").is_err(), "malformed target");
        Ok(())
    }

    #[test]
    fn should_upgrade_only_for_same_major_forward_move() {
        assert!(
            should_upgrade(true, "1.0.0", "1.1.0"),
            "same-major forward upgrades"
        );
        assert!(
            !should_upgrade(false, "1.0.0", "1.1.0"),
            "disabled never upgrades"
        );
        assert!(!should_upgrade(true, "1.1.0", "1.1.0"), "equal is a no-op");
        assert!(
            !should_upgrade(true, "1.2.0", "1.1.0"),
            "downgrade never upgrades"
        );
        assert!(
            !should_upgrade(true, "1.9.0", "2.0.0"),
            "major boundary is not auto-applied"
        );
        assert!(
            !should_upgrade(true, "1.0.0", "latest"),
            "malformed target does not upgrade"
        );
        assert!(
            !should_upgrade(true, "", "1.1.0"),
            "malformed current does not upgrade"
        );
    }

    #[test]
    fn declared_product_version_is_valid_semver() {
        // crates/upgrade inherits the workspace version, so this guards the declared product
        // version: a future bump that breaks the MAJOR.MINOR.PATCH format fails the build.
        assert!(
            Version::parse(env!("CARGO_PKG_VERSION")).is_ok(),
            "CARGO_PKG_VERSION {:?} must be valid semver",
            env!("CARGO_PKG_VERSION")
        );
    }

    fn jwt_material() -> TestResult<(String, Vec<String>)> {
        let enc = pw_ca::Encryptor::from_master(b"upgrade-test-key")?;
        let ca = pw_ca::CertAuthority::new("test", enc)?;
        Ok(ca.jwt_signing_material()?)
    }

    #[test]
    fn sign_then_verify_roundtrips() -> TestResult {
        let (priv_pem, pub_pems) = jwt_material()?;
        let artifact = b"pathward-relay-binary-v1.1.0";
        let sig = sign_artifact(&priv_pem, artifact)?;
        verify_artifact(&pub_pems, artifact, &sig)?;
        Ok(())
    }

    #[test]
    fn tampered_artifact_is_rejected() -> TestResult {
        let (priv_pem, pub_pems) = jwt_material()?;
        let sig = sign_artifact(&priv_pem, b"original-bytes")?;
        // A different artifact with the original signature must not verify (hash mismatch).
        assert!(matches!(
            verify_artifact(&pub_pems, b"tampered-bytes", &sig),
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn unsigned_or_foreign_signature_is_rejected() -> TestResult {
        let (_priv, pub_pems) = jwt_material()?;
        // Garbage signature.
        assert!(matches!(
            verify_artifact(&pub_pems, b"x", "not-a-jwt"),
            Err(Error::AccessDenied(_))
        ));
        // A signature from a DIFFERENT cluster CA must not verify against ours.
        let (other_priv, _) = jwt_material()?;
        let foreign = sign_artifact(&other_priv, b"x")?;
        assert!(matches!(
            verify_artifact(&pub_pems, b"x", &foreign),
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }
}

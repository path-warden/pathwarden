//! Signed agent/service auto-upgrade primitives (Requirement 15).
//!
//! The cluster advertises an approved [`TargetVersion`] and publishes immutable [`ArtifactMeta`]
//! records. Detached JWT signing is owned by `pw_ca::JwtSigner`; this crate only owns the canonical
//! claims schema and the deliberately offline operator signing primitive. Verification remains
//! fail-closed against pinned public keys.
//!
//! Retrieval transport and the OS-level swap-and-restart are the caller's responsibility.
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
    /// Detached cluster signature, verifiable with the pinned CA public keys.
    pub signature: String,
    pub size: u64,
    /// Where the bytes live (object-store URL or backend key); opaque to this crate.
    pub location: String,
}

/// A parsed `MAJOR.MINOR.PATCH` version. Pre-release/build-metadata suffixes are out of scope for
/// v1.0 (see `docs/reference/versioning-and-skew.md`), so a version is exactly three dot-separated non-negative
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

/// Assess an upgrade from `current` to `target` per the SemVer policy (`docs/reference/versioning-and-skew.md`). Returns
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

fn sha256_hex(artifact: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, artifact).as_ref())
}

/// Canonical detached artifact claims. The hash/expiry fields preserve the original offline format;
/// the optional binding fields are populated for cluster publications.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactClaims {
    pub sha256: String,
    pub exp: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Build claims in the legacy offline form.
pub fn artifact_claims(artifact: &[u8]) -> ArtifactClaims {
    ArtifactClaims {
        sha256: sha256_hex(artifact),
        exp: 4_102_444_800,
        actor: None,
        resource: None,
        kind: None,
        version: None,
    }
}

/// Build claims for a cluster publication, binding identity and artifact coordinates.
pub fn bound_artifact_claims(
    artifact: &[u8],
    actor: &str,
    resource: &str,
    kind: &str,
    version: &str,
) -> ArtifactClaims {
    ArtifactClaims {
        sha256: sha256_hex(artifact),
        exp: 4_102_444_800,
        actor: Some(actor.into()),
        resource: Some(resource.into()),
        kind: Some(kind.into()),
        version: Some(version.into()),
    }
}

/// Sign an artifact with an *offline operator* ES256 private key PEM. This primitive is deliberately
/// separate from cluster signing: it has no access to a CA or backend and cannot mint a cluster
/// authorization.
pub fn sign_artifact(jwt_priv_pem: &str, artifact: &[u8]) -> Result<String> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    let key = EncodingKey::from_ec_pem(jwt_priv_pem.as_bytes())
        .map_err(|e| Error::internal(format!("artifact sign key: {e}")))?;
    encode(
        &Header::new(Algorithm::ES256),
        &artifact_claims(artifact),
        &key,
    )
    .map_err(|e| Error::internal(format!("artifact sign: {e}")))
}

/// Verify an offline detached artifact signature against a set of pinned operator keys.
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
        if let Ok(data) = decode::<ArtifactClaims>(signature, &key, &validation) {
            if data.claims.sha256 == want {
                return Ok(());
            }
            return Err(Error::access_denied("artifact signature hash mismatch"));
        }
    }
    Err(Error::access_denied(
        "artifact signature not verifiable against any pinned key",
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
        assert!(
            Version::parse(env!("CARGO_PKG_VERSION")).is_ok(),
            "CARGO_PKG_VERSION {:?} must be valid semver",
            env!("CARGO_PKG_VERSION")
        );
    }

    fn offline_keypair() -> TestResult<(String, Vec<String>)> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        Ok((key.serialize_pem(), vec![key.public_key_pem()]))
    }

    #[test]
    fn offline_sign_then_verify_roundtrips() -> TestResult {
        let (priv_pem, pub_pems) = offline_keypair()?;
        let artifact = b"pathward-relay-binary-v1.1.0";
        let sig = sign_artifact(&priv_pem, artifact)?;
        verify_artifact(&pub_pems, artifact, &sig)?;
        Ok(())
    }

    #[test]
    fn tampered_artifact_is_rejected() -> TestResult {
        let (priv_pem, pub_pems) = offline_keypair()?;
        let sig = sign_artifact(&priv_pem, b"original-bytes")?;
        assert!(matches!(
            verify_artifact(&pub_pems, b"tampered-bytes", &sig),
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn unsigned_or_foreign_signature_is_rejected() -> TestResult {
        let (priv_pem, pub_pems) = offline_keypair()?;
        assert!(matches!(
            verify_artifact(&pub_pems, b"x", "not-a-jwt"),
            Err(Error::AccessDenied(_))
        ));
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let foreign = sign_artifact(&other.serialize_pem(), b"x")?;
        assert!(matches!(
            verify_artifact(&pub_pems, b"x", &foreign),
            Err(Error::AccessDenied(_))
        ));
        let _ = priv_pem;
        Ok(())
    }
}

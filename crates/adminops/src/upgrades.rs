//! Auto-upgrade registry core (Requirement 15.3-15.4): the shared backend operations behind both the
//! CLI and web admin doors for advertising an approved agent/service version and registering a
//! cluster-signed artifact. Signing/verification live in `pw_upgrade`; this module owns persistence.
//!
//! Keyspace:
//! - `/versions/<kind>` — the approved [`TargetVersion`] for an agent kind (relay/connector) or leaf
//!   service kind.
//! - `/artifacts/<kind>/<version>` — the signed [`ArtifactMeta`] (signature + size + location).
//!
//! Small artifacts are stored inline (base64 in `location = "inline:<b64>"`); large ones carry an
//! external reference the caller resolves. This module signs on registration and never persists an
//! unsigned artifact.

use base64::Engine;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_upgrade::{ArtifactMeta, TargetVersion};
use std::sync::Arc;

const VERSION_PREFIX: &str = "/versions/";
const ARTIFACT_PREFIX: &str = "/artifacts/";

fn version_key(kind: &str) -> String {
    format!("{VERSION_PREFIX}{kind}")
}
fn artifact_key(kind: &str, version: &str) -> String {
    format!("{ARTIFACT_PREFIX}{kind}/{version}")
}

/// Advertise the approved target version for `kind` (Requirement 15.3). The version MUST be valid
/// `MAJOR.MINOR.PATCH` semver; a malformed value is rejected with a bad-parameter error **before** any
/// backend write, so a typo cannot poison every agent's upgrade check. This function backs both the
/// admin API route and `pathwardctl upgrade set-version`, so the guard covers both doors.
pub async fn set_target_version(
    backend: &Arc<dyn Backend>,
    kind: &str,
    version: &str,
) -> Result<()> {
    pw_upgrade::Version::parse(version).map_err(|_| {
        Error::bad_parameter(format!(
            "target version {version:?} is not valid semver (MAJOR.MINOR.PATCH)"
        ))
    })?;
    let tv = TargetVersion {
        kind: kind.to_string(),
        version: version.to_string(),
    };
    let value = serde_json::to_vec(&tv)
        .map_err(|e| Error::internal(format!("encode target version: {e}")))?;
    backend.put(Item::new(version_key(kind), value)).await?;
    Ok(())
}

/// The advertised target version for `kind`, or `None`.
pub async fn get_target_version(
    backend: &Arc<dyn Backend>,
    kind: &str,
) -> Result<Option<TargetVersion>> {
    match backend.get(&version_key(kind)).await {
        Ok(item) => {
            Ok(Some(serde_json::from_slice(&item.value).map_err(|e| {
                Error::internal(format!("decode target version: {e}"))
            })?))
        }
        Err(Error::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Register a signed upgrade artifact (Requirement 15.4): sign the bytes with the CA JWT private key
/// (`jwt_priv_pem` from `ca.jwt_signing_material().0`), store the bytes inline, and persist the
/// metadata. Never persists an unsigned artifact — signing failure aborts the whole operation.
pub async fn register_artifact(
    backend: &Arc<dyn Backend>,
    jwt_priv_pem: &str,
    kind: &str,
    version: &str,
    artifact: &[u8],
) -> Result<ArtifactMeta> {
    pw_upgrade::Version::parse(version).map_err(|_| {
        Error::bad_parameter(format!(
            "artifact version {version:?} is not valid semver (MAJOR.MINOR.PATCH)"
        ))
    })?;
    if artifact.len() > pw_upgrade::MAX_INLINE_ARTIFACT {
        return Err(Error::bad_parameter(format!(
            "artifact is {} bytes; inline storage is capped at {} bytes — use an external location for larger binaries",
            artifact.len(),
            pw_upgrade::MAX_INLINE_ARTIFACT
        )));
    }
    let signature = pw_upgrade::sign_artifact(jwt_priv_pem, artifact)?;
    let location = format!(
        "inline:{}",
        base64::engine::general_purpose::STANDARD.encode(artifact)
    );
    let meta = ArtifactMeta {
        kind: kind.to_string(),
        version: version.to_string(),
        signature,
        size: artifact.len() as u64,
        location,
    };
    let value =
        serde_json::to_vec(&meta).map_err(|e| Error::internal(format!("encode artifact: {e}")))?;
    backend
        .put(Item::new(artifact_key(kind, version), value))
        .await?;
    Ok(meta)
}

/// The signed metadata for `kind`@`version`, or `None`.
pub async fn get_artifact(
    backend: &Arc<dyn Backend>,
    kind: &str,
    version: &str,
) -> Result<Option<ArtifactMeta>> {
    match backend.get(&artifact_key(kind, version)).await {
        Ok(item) => {
            Ok(Some(serde_json::from_slice(&item.value).map_err(|e| {
                Error::internal(format!("decode artifact: {e}"))
            })?))
        }
        Err(Error::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Decode an inline artifact's bytes from its `location` (`inline:<base64>`), or `None` for an
/// external reference the caller must resolve itself.
pub fn inline_bytes(meta: &ArtifactMeta) -> Result<Option<Vec<u8>>> {
    let Some(b64) = meta.location.strip_prefix("inline:") else {
        return Ok(None);
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|error| {
            Error::bad_parameter(format!("invalid inline artifact encoding: {error}"))
        })?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::{required, TestResult};

    fn jwt_material() -> TestResult<(String, Vec<String>)> {
        let enc = pw_ca::Encryptor::from_master(b"upg-adminops-test")?;
        Ok(pw_ca::CertAuthority::new("test", enc)?.jwt_signing_material()?)
    }

    #[tokio::test]
    async fn set_and_get_target_version() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        assert!(get_target_version(&backend, "relay").await?.is_none());
        set_target_version(&backend, "relay", "1.2.0").await?;
        let tv = required(
            get_target_version(&backend, "relay").await?,
            "target version missing",
        )?;
        assert_eq!(tv.version, "1.2.0");
        Ok(())
    }

    #[tokio::test]
    async fn set_target_version_rejects_malformed_and_persists_nothing() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        for bad in ["1.2", "latest", "", "v1.2.3", "1.2.3.4"] {
            assert!(
                matches!(
                    set_target_version(&backend, "relay", bad).await,
                    Err(Error::BadParameter(_))
                ),
                "{bad:?} should be rejected"
            );
        }
        // Fail-closed: none of the rejected writes left a value behind.
        assert!(get_target_version(&backend, "relay").await?.is_none());
        // A well-formed version is still accepted and round-trips.
        set_target_version(&backend, "relay", "1.2.0").await?;
        let target = required(
            get_target_version(&backend, "relay").await?,
            "target version missing",
        )?;
        assert_eq!(target.version, "1.2.0");
        Ok(())
    }

    #[tokio::test]
    async fn register_artifact_signs_and_verifies_end_to_end() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (priv_pem, pub_pems) = jwt_material()?;
        let bytes = b"relay-binary-bytes-v1.2.0";
        let meta = register_artifact(&backend, &priv_pem, "relay", "1.2.0", bytes).await?;
        assert_eq!(meta.size, bytes.len() as u64);

        // Read back, recover the bytes, and verify the stored signature against the CA public key.
        let stored = required(
            get_artifact(&backend, "relay", "1.2.0").await?,
            "artifact missing",
        )?;
        let recovered = required(inline_bytes(&stored)?, "artifact is not inline")?;
        assert_eq!(recovered, bytes);
        assert!(pw_upgrade::verify_artifact(&pub_pems, &recovered, &stored.signature).is_ok());
        // Tampered bytes fail verification against the stored signature.
        assert!(pw_upgrade::verify_artifact(&pub_pems, b"tampered", &stored.signature).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn register_artifact_rejects_oversized_inline() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (priv_pem, _) = jwt_material()?;
        let too_big = vec![0u8; pw_upgrade::MAX_INLINE_ARTIFACT + 1];
        assert!(matches!(
            register_artifact(&backend, &priv_pem, "relay", "9.9.9", &too_big).await,
            Err(Error::BadParameter(_))
        ));
        // Fail-closed: nothing was persisted.
        assert!(get_artifact(&backend, "relay", "9.9.9").await?.is_none());
        Ok(())
    }
}

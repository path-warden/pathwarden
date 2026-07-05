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

/// Advertise the approved target version for `kind` (Requirement 15.3).
pub async fn set_target_version(backend: &Arc<dyn Backend>, kind: &str, version: &str) -> Result<()> {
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
        Ok(item) => Ok(Some(
            serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("decode target version: {e}")))?,
        )),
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
        Ok(item) => Ok(Some(
            serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("decode artifact: {e}")))?,
        )),
        Err(Error::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Decode an inline artifact's bytes from its `location` (`inline:<base64>`), or `None` for an
/// external reference the caller must resolve itself.
pub fn inline_bytes(meta: &ArtifactMeta) -> Option<Vec<u8>> {
    let b64 = meta.location.strip_prefix("inline:")?;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;

    fn jwt_material() -> (String, Vec<String>) {
        let enc = pw_ca::Encryptor::from_master(b"upg-adminops-test").unwrap();
        pw_ca::CertAuthority::new("test", enc)
            .unwrap()
            .jwt_signing_material()
            .unwrap()
    }

    #[tokio::test]
    async fn set_and_get_target_version() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        assert!(get_target_version(&backend, "relay").await.unwrap().is_none());
        set_target_version(&backend, "relay", "1.2.0").await.unwrap();
        let tv = get_target_version(&backend, "relay").await.unwrap().unwrap();
        assert_eq!(tv.version, "1.2.0");
    }

    #[tokio::test]
    async fn register_artifact_signs_and_verifies_end_to_end() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (priv_pem, pub_pems) = jwt_material();
        let bytes = b"relay-binary-bytes-v1.2.0";
        let meta = register_artifact(&backend, &priv_pem, "relay", "1.2.0", bytes)
            .await
            .unwrap();
        assert_eq!(meta.size, bytes.len() as u64);

        // Read back, recover the bytes, and verify the stored signature against the CA public key.
        let stored = get_artifact(&backend, "relay", "1.2.0").await.unwrap().unwrap();
        let recovered = inline_bytes(&stored).unwrap();
        assert_eq!(recovered, bytes);
        assert!(pw_upgrade::verify_artifact(&pub_pems, &recovered, &stored.signature).is_ok());
        // Tampered bytes fail verification against the stored signature.
        assert!(pw_upgrade::verify_artifact(&pub_pems, b"tampered", &stored.signature).is_err());
    }

    #[tokio::test]
    async fn register_artifact_rejects_oversized_inline() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (priv_pem, _) = jwt_material();
        let too_big = vec![0u8; pw_upgrade::MAX_INLINE_ARTIFACT + 1];
        let err = register_artifact(&backend, &priv_pem, "relay", "9.9.9", &too_big)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
        // Fail-closed: nothing was persisted.
        assert!(get_artifact(&backend, "relay", "9.9.9").await.unwrap().is_none());
    }
}

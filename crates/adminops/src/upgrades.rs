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
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_ca::{JwtSigner, JwtSigningRequest};
use pw_errs::{Error, Result};
use pw_upgrade::{ArtifactMeta, TargetVersion};
use std::sync::Arc;

const VERSION_PREFIX: &str = "/versions/";
const ARTIFACT_PREFIX: &str = "/artifacts/";
pub struct ArtifactRegistration<'a> {
    pub backend: &'a Arc<dyn Backend>,
    pub audit: &'a Arc<dyn Log>,
    pub actor: &'a str,
    pub signer: &'a JwtSigner,
    pub kind: &'a str,
    pub version: &'a str,
    pub artifact: &'a [u8],
    pub context: crate::OperationContext,
}
fn version_key(kind: &str) -> String {
    format!("{VERSION_PREFIX}{kind}")
}
fn artifact_key(kind: &str, version: &str) -> String {
    format!("{ARTIFACT_PREFIX}{kind}/{version}")
}

/// Advertise the approved target version for `kind` (Requirement 15.3). The version MUST be valid
/// `MAJOR.MINOR.PATCH` semver; malformed values are rejected before any backend write. This function
/// backs both the admin API route and the CLI-facing admin operation.
pub async fn set_target_version(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    actor: &str,
    kind: &str,
    version: &str,
    operation_id: &str,
    checks: Vec<Condition>,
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
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::internal(
            "audit backend is not bound to upgrade backend",
        ));
    }
    let event = AuditEvent::new("upgrade.version_set")
        .with("actor", actor)
        .with("kind", kind)
        .with("version", version)
        .for_operation(operation_id, "commit");
    let value = serde_json::to_vec(&StoredVersion {
        target: tv,
        release_ref: event.release_ref(),
    })
    .map_err(|e| Error::internal(format!("encode target version: {e}")))?;
    audit
        .commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Put(Item::new(version_key(kind), value))],
            },
        )
        .await?;
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredVersion {
    target: TargetVersion,
    release_ref: ReleaseRef,
}

/// The advertised target version for `kind`, or `None`.
pub async fn get_target_version(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    kind: &str,
) -> Result<Option<TargetVersion>> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::unavailable(
            "audit backend is not bound to upgrade backend",
        ));
    }
    let item = match backend.get(&version_key(kind)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let stored: StoredVersion = serde_json::from_slice(&item.value).map_err(|e| {
        Error::access_denied(format!("target version is not an accepted envelope: {e}"))
    })?;
    let receipt = audit.check_release(&stored.release_ref).await?;
    if stored.target.kind != kind || receipt.committed_revision != item.revision {
        return Err(Error::access_denied(
            "target version publication revision mismatch",
        ));
    }
    Ok(Some(stored.target))
}

/// Stored envelope is private so the public metadata format remains stable. The backend item
/// revision is the artifact revision; it is intentionally not copied into the record.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredArtifact<M = ArtifactMeta, A = String> {
    meta: M,
    actor: A,
    release_ref: ReleaseRef,
}

/// Register an artifact using the opaque cluster signer. Signing binds the exact bytes, identity,
/// coordinates, CA snapshot, and immutable slot before publication.
pub async fn register_artifact(request: ArtifactRegistration<'_>) -> Result<ArtifactMeta> {
    let ArtifactRegistration {
        backend,
        audit,
        actor,
        signer,
        kind,
        version,
        artifact,
        context,
    } = request;
    let operation_id = &context.operation_id;
    let checks = context.checks;
    pw_upgrade::Version::parse(version).map_err(|_| {
        Error::bad_parameter(format!(
            "artifact version {version:?} is not valid semver (MAJOR.MINOR.PATCH)"
        ))
    })?;
    if artifact.len() > pw_upgrade::MAX_INLINE_ARTIFACT {
        return Err(Error::bad_parameter(format!(
            "artifact is {} bytes; inline storage is capped at {} bytes — use an external location for larger binaries",
            artifact.len(), pw_upgrade::MAX_INLINE_ARTIFACT)));
    }
    if !audit.is_bound_to(backend.as_ref()) || !signer.is_bound_to(backend.as_ref()) {
        return Err(Error::internal(
            "signing and audit backends are not bound to upgrade backend",
        ));
    }
    let slot = artifact_key(kind, version);
    let mut location = String::with_capacity(7 + artifact.len().div_ceil(3) * 4);
    location.push_str("inline:");
    base64::engine::general_purpose::STANDARD.encode_string(artifact, &mut location);
    match backend.get(&slot).await {
        Ok(item) => {
            let stored = accepted_artifact(audit.as_ref(), item, kind, version).await?;
            if &stored.release_ref.operation_id == operation_id
                && stored.actor == actor
                && stored.meta.location == location
                && stored.meta.size == artifact.len() as u64
            {
                return Ok(stored.meta);
            }
            return Err(Error::already_exists(format!(
                "artifact slot {kind}@{version} is immutable"
            )));
        }
        Err(Error::NotFound(_)) => {}
        Err(error) => return Err(error),
    }
    let slot_check = Condition::Absent { key: slot.clone() };
    let claims = pw_upgrade::bound_artifact_claims(
        artifact,
        actor,
        &format!("upgrade.artifact/{kind}/{version}"),
        kind,
        version,
    );
    let signed = signer
        .sign(JwtSigningRequest {
            operation_id,
            actor,
            resource: &format!("upgrade.artifact/{kind}/{version}"),
            claims: &claims,
            checks: {
                let mut all = checks.clone();
                all.push(slot_check.clone());
                all
            },
            expires: None,
        })
        .await?;
    let meta = ArtifactMeta {
        kind: kind.into(),
        version: version.into(),
        signature: signed.token,
        size: artifact.len() as u64,
        location,
    };
    let event = AuditEvent::new("upgrade.artifact_registered")
        .with("actor", actor)
        .with("kind", kind)
        .with("version", version)
        .with("size", meta.size.to_string())
        .for_operation(operation_id, "published");
    let stored = serde_json::to_vec(&StoredArtifact {
        meta: &meta,
        actor,
        release_ref: event.release_ref(),
    })
    .map_err(|error| Error::internal(format!("encode artifact: {error}")))?;
    audit
        .commit(
            AuditIntent::new(
                event,
                {
                    let mut all = checks.clone();
                    all.push(signer.authority_condition());
                    all.push(slot_check);
                    all
                },
                None,
            ),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Put(Item::new(slot, stored))],
            },
        )
        .await?;
    Ok(meta)
}

/// Return an artifact only when its publication receipt is accepted and still names the current
/// backend revision. The audit log is required to be bound to this backend.
pub async fn get_artifact(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    kind: &str,
    version: &str,
) -> Result<Option<ArtifactMeta>> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::internal(
            "audit backend is not bound to upgrade backend",
        ));
    }
    let item = match backend.get(&artifact_key(kind, version)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(Some(
        accepted_artifact(audit.as_ref(), item, kind, version)
            .await?
            .meta,
    ))
}

async fn accepted_artifact(
    audit: &dyn Log,
    item: Item,
    kind: &str,
    version: &str,
) -> Result<StoredArtifact> {
    let stored: StoredArtifact = serde_json::from_slice(&item.value)
        .map_err(|error| Error::internal(format!("decode artifact: {error}")))?;
    if stored.meta.kind != kind || stored.meta.version != version {
        return Err(Error::access_denied("artifact coordinates mismatch"));
    }
    let receipt = audit.check_release(&stored.release_ref).await?;
    if receipt.operation_id != stored.release_ref.operation_id
        || receipt.phase != stored.release_ref.phase
        || receipt.committed_revision != item.revision
    {
        return Err(Error::access_denied(
            "artifact publication revision mismatch",
        ));
    }
    Ok(stored)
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
    use async_trait::async_trait;
    use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, ReleaseRef};
    use pw_audit::{BackendLog, Log};
    use pw_backend::MemoryBackend;
    use pw_backend::{Batch, BatchReceipt};
    use pw_ca::Issuer;
    use pw_test_support::{required, TestResult};
    use std::sync::{Mutex, Weak};

    struct FaultLog {
        inner: BackendLog,
        fail: Mutex<Option<String>>,
        fail_after: Mutex<Option<String>>,
        rotation: Mutex<Option<Weak<pw_ca::CertAuthority>>>,
    }
    impl FaultLog {
        fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
            Arc::new(Self {
                inner: BackendLog::new(backend),
                fail: Mutex::new(None),
                fail_after: Mutex::new(None),
                rotation: Mutex::new(None),
            })
        }
        fn fail_once(&self, kind: &str) {
            if let Ok(mut guard) = self.fail.lock() {
                *guard = Some(kind.into());
            }
        }
        fn fail_after_once(&self, kind: &str) {
            if let Ok(mut guard) = self.fail_after.lock() {
                *guard = Some(kind.into());
            }
        }
        fn rotate_before_publish(&self, ca: Weak<pw_ca::CertAuthority>) {
            if let Ok(mut guard) = self.rotation.lock() {
                *guard = Some(ca);
            }
        }
    }
    #[async_trait]
    impl Log for FaultLog {
        async fn emit(&self, e: AuditEvent) -> Result<AuditReceipt> {
            self.inner.emit(e).await
        }
        async fn stage(&self, i: AuditIntent, b: Batch) -> Result<BatchReceipt> {
            self.inner.stage(i, b).await
        }
        async fn accept(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
            self.inner.accept(r).await
        }
        async fn commit(&self, i: AuditIntent, b: Batch) -> Result<AuditReceipt> {
            let fail = match self.fail.lock() {
                Ok(guard) => guard.as_deref() == Some(i.event.kind.as_str()),
                Err(_) => return Err(Error::internal("fault log lock poisoned")),
            };
            if fail {
                if let Ok(mut guard) = self.fail.lock() {
                    guard.take();
                }
                return Err(Error::unavailable("injected audit failure"));
            }
            if i.event.kind == "upgrade.artifact_registered" {
                let ca = match self.rotation.lock() {
                    Ok(mut guard) => guard.take(),
                    Err(_) => return Err(Error::internal("fault log lock poisoned")),
                };
                if let Some(ca) = ca {
                    if let Some(ca) = ca.upgrade() {
                        ca.rotate(pw_ca::CaType::Jwt, "artifact-race", "test", Vec::new())
                            .await?;
                    }
                }
            }
            let receipt = self.inner.commit(i, b).await?;
            let fail_after = match self.fail_after.lock() {
                Ok(mut guard) if guard.as_deref() == Some("upgrade.artifact_registered") => {
                    guard.take();
                    true
                }
                Ok(_) => false,
                Err(_) => return Err(Error::internal("fault log lock poisoned")),
            };
            if fail_after {
                return Err(Error::unavailable("response lost after audit commit"));
            }
            Ok(receipt)
        }
        async fn check_release(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
            self.inner.check_release(r).await
        }
        fn is_bound_to(&self, b: &dyn Backend) -> bool {
            self.inner.is_bound_to(b)
        }
        async fn search(&self, k: Option<String>, n: usize) -> Result<Vec<AuditEvent>> {
            self.inner.search(k, n).await
        }
    }
    async fn signer(
        backend: &Arc<dyn Backend>,
        audit: &Arc<dyn Log>,
    ) -> TestResult<pw_ca::JwtSigner> {
        let enc = pw_ca::Encryptor::from_master(b"upg-adminops-test")?;
        let ca =
            pw_ca::CertAuthority::load_or_init("test", enc, backend.clone(), audit.clone()).await?;
        Ok(ca.jwt_signer().await?)
    }

    #[tokio::test]
    async fn failed_or_unknown_publication_cannot_resign() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let log = FaultLog::new(backend.clone());
        let audit: Arc<dyn Log> = log.clone();
        let ca = Arc::new(
            pw_ca::CertAuthority::load_or_init(
                "test",
                pw_ca::Encryptor::from_master(b"upg-adminops-test")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let signer = ca.jwt_signer().await?;
        log.fail_once("upgrade.artifact_registered");
        assert!(matches!(
            register_artifact(ArtifactRegistration {
                backend: &backend, audit: &audit, actor: "alice", signer: &signer,
                kind: "relay", version: "2.0.0", artifact: b"bytes",
                context: crate::OperationContext { operation_id: "op-fail".into(), checks: Vec::new() },
            })
            .await,
            Err(Error::Unavailable(_))
        ));
        assert!(matches!(
            register_artifact(ArtifactRegistration {
                backend: &backend, audit: &audit, actor: "alice", signer: &signer,
                kind: "relay", version: "2.0.0", artifact: b"bytes",
                context: crate::OperationContext { operation_id: "op-fail".into(), checks: Vec::new() },
            })
            .await,
            Err(Error::Indeterminate(_))
        ));
        assert!(get_artifact(&backend, &audit, "relay", "2.0.0")
            .await?
            .is_none());
        assert_eq!(log.search(Some("jwt.signed".into()), 20).await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn jwt_rotation_before_publication_fences_artifact() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let log = FaultLog::new(backend.clone());
        let audit: Arc<dyn Log> = log.clone();
        let ca = Arc::new(
            pw_ca::CertAuthority::load_or_init(
                "test",
                pw_ca::Encryptor::from_master(b"upg-adminops-test")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let signer = ca.jwt_signer().await?;
        log.rotate_before_publish(Arc::downgrade(&ca));
        assert!(matches!(
            register_artifact(ArtifactRegistration {
                backend: &backend, audit: &audit, actor: "alice", signer: &signer,
                kind: "relay", version: "3.0.0", artifact: b"bytes",
                context: crate::OperationContext { operation_id: "op-race".into(), checks: Vec::new() },
            })
            .await,
            Err(Error::AlreadyExists(_))
        ));
        assert!(get_artifact(&backend, &audit, "relay", "3.0.0")
            .await?
            .is_none());
        assert_eq!(log.search(Some("jwt.signed".into()), 20).await?.len(), 1);
        let fresh_signer = ca.jwt_signer().await?;
        register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &fresh_signer,
            kind: "relay", version: "3.0.0", artifact: b"bytes",
            context: crate::OperationContext { operation_id: "op-fresh".into(), checks: Vec::new() },
        })
        .await?;
        assert_eq!(log.search(Some("jwt.signed".into()), 20).await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn committed_but_lost_publication_response_retries_without_resigning() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let log = FaultLog::new(backend.clone());
        let audit: Arc<dyn Log> = log.clone();
        let ca = Arc::new(
            pw_ca::CertAuthority::load_or_init(
                "test",
                pw_ca::Encryptor::from_master(b"upg-adminops-test")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let signer = ca.jwt_signer().await?;
        log.fail_after_once("upgrade.artifact_registered");
        let first = register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &signer,
            kind: "relay", version: "4.0.0", artifact: b"bytes",
            context: crate::OperationContext { operation_id: "op-lost".into(), checks: Vec::new() },
        })
        .await;
        assert!(matches!(first, Err(Error::Unavailable(_))));
        let retry = register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &signer,
            kind: "relay", version: "4.0.0", artifact: b"bytes",
            context: crate::OperationContext { operation_id: "op-lost".into(), checks: Vec::new() },
        })
        .await?;
        let stored = required(
            get_artifact(&backend, &audit, "relay", "4.0.0").await?,
            "artifact missing",
        )?;
        assert_eq!(retry, stored);
        assert_eq!(log.search(Some("jwt.signed".into()), 20).await?.len(), 1);
        Ok(())
    }
    #[tokio::test]
    async fn set_and_get_target_version() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        assert!(get_target_version(&backend, &audit, "relay")
            .await?
            .is_none());
        set_target_version(
            &backend,
            &audit,
            "alice",
            "relay",
            "1.2.0",
            "op-set",
            Vec::new(),
        )
        .await?;
        let tv = required(
            get_target_version(&backend, &audit, "relay").await?,
            "target version missing",
        )?;
        assert_eq!(tv.version, "1.2.0");
        Ok(())
    }

    #[tokio::test]
    async fn target_version_requires_accepted_actual_revision() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        backend
            .put(Item::new(
                version_key("relay"),
                serde_json::to_vec(&TargetVersion {
                    kind: "relay".into(),
                    version: "1.0.0".into(),
                })?,
            ))
            .await?;
        assert!(matches!(
            get_target_version(&backend, &audit, "relay").await,
            Err(Error::AccessDenied(_))
        ));
        set_target_version(
            &backend,
            &audit,
            "alice",
            "relay",
            "1.2.0",
            "accepted-version",
            Vec::new(),
        )
        .await?;
        let accepted = backend.get(&version_key("relay")).await?;
        backend.put(Item::new(accepted.key, accepted.value)).await?;
        assert!(matches!(
            get_target_version(&backend, &audit, "relay").await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn set_target_version_rejects_malformed_and_persists_nothing() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        for bad in ["1.2", "latest", "", "v1.2.3", "1.2.3.4"] {
            assert!(matches!(
                set_target_version(
                    &backend,
                    &audit,
                    "alice",
                    "relay",
                    bad,
                    "op-bad",
                    Vec::new()
                )
                .await,
                Err(Error::BadParameter(_))
            ));
        }
        assert!(get_target_version(&backend, &audit, "relay")
            .await?
            .is_none());
        set_target_version(
            &backend,
            &audit,
            "alice",
            "relay",
            "1.2.0",
            "op-set",
            Vec::new(),
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn register_artifact_signs_and_verifies_end_to_end() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let signer = signer(&backend, &audit).await?;
        let bytes = b"relay-binary-bytes-v1.2.0";
        let meta = register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &signer,
            kind: "relay", version: "1.2.0", artifact: bytes,
            context: crate::OperationContext { operation_id: "op-artifact".into(), checks: Vec::new() },
        })
        .await?;
        assert_eq!(meta.size, bytes.len() as u64);
        let stored = required(
            get_artifact(&backend, &audit, "relay", "1.2.0").await?,
            "artifact missing",
        )?;
        let recovered = required(inline_bytes(&stored)?, "artifact is not inline")?;
        assert_eq!(recovered, bytes);
        Ok(())
    }

    #[tokio::test]
    async fn register_artifact_rejects_oversized_inline() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let signer = signer(&backend, &audit).await?;
        let too_big = vec![0u8; pw_upgrade::MAX_INLINE_ARTIFACT + 1];
        assert!(matches!(
            register_artifact(ArtifactRegistration {
                backend: &backend, audit: &audit, actor: "alice", signer: &signer,
                kind: "relay", version: "9.9.9", artifact: &too_big,
                context: crate::OperationContext { operation_id: "op-big".into(), checks: Vec::new() },
            })
            .await,
            Err(Error::BadParameter(_))
        ));
        assert!(get_artifact(&backend, &audit, "relay", "9.9.9")
            .await?
            .is_none());
        Ok(())
    }
    #[tokio::test]
    async fn audit_binding_and_signing_fail_closed() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let other: Arc<dyn Backend> = MemoryBackend::new();
        let wrong_audit: Arc<dyn Log> = Arc::new(BackendLog::new(other));
        assert!(matches!(
            set_target_version(
                &backend,
                &wrong_audit,
                "alice",
                "relay",
                "1.2.3",
                "op-wrong",
                Vec::new(),
            )
            .await,
            Err(Error::Internal(_))
        ));

        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        assert!(get_target_version(&backend, &audit, "relay")
            .await?
            .is_none());
        let signer = signer(&backend, &audit).await?;
        assert!(register_artifact(ArtifactRegistration {
            backend: &backend, audit: &wrong_audit, actor: "alice", signer: &signer,
            kind: "relay", version: "1.2.3", artifact: b"artifact",
            context: crate::OperationContext { operation_id: "op-sign-fail".into(), checks: Vec::new() },
        })
        .await
        .is_err());
        assert!(get_artifact(&backend, &audit, "relay", "1.2.3")
            .await?
            .is_none());
        Ok(())
    }

    #[tokio::test]
    async fn artifact_slot_is_immutable_and_changed_bytes_cannot_replace_it() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let signer = signer(&backend, &audit).await?;
        register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &signer,
            kind: "relay", version: "1.2.3", artifact: b"first",
            context: crate::OperationContext { operation_id: "op-first".into(), checks: Vec::new() },
        })
        .await?;
        assert!(matches!(
            register_artifact(ArtifactRegistration {
                backend: &backend, audit: &audit, actor: "alice", signer: &signer,
                kind: "relay", version: "1.2.3", artifact: b"changed",
                context: crate::OperationContext { operation_id: "op-second".into(), checks: Vec::new() },
            })
            .await,
            Err(Error::AlreadyExists(_))
        ));
        let meta = required(
            get_artifact(&backend, &audit, "relay", "1.2.3").await?,
            "artifact missing",
        )?;
        assert_eq!(
            required(inline_bytes(&meta)?, "inline bytes missing")?,
            b"first"
        );
        Ok(())
    }

    #[tokio::test]
    async fn raw_record_rewrite_is_rejected_without_matching_publication_revision() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let signer = signer(&backend, &audit).await?;
        register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &signer,
            kind: "relay", version: "1.2.3", artifact: b"first",
            context: crate::OperationContext { operation_id: "op-rewrite".into(), checks: Vec::new() },
        })
        .await?;
        let key = artifact_key("relay", "1.2.3");
        let item = backend.get(&key).await?;
        backend.put(Item::new(key, item.value)).await?;
        assert!(get_artifact(&backend, &audit, "relay", "1.2.3")
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn same_operation_changed_request_is_rejected_before_publication() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let signer = signer(&backend, &audit).await?;
        register_artifact(ArtifactRegistration {
            backend: &backend, audit: &audit, actor: "alice", signer: &signer,
            kind: "relay", version: "1.2.3", artifact: b"first",
            context: crate::OperationContext { operation_id: "op-bound".into(), checks: Vec::new() },
        })
        .await?;
        assert!(matches!(
            register_artifact(ArtifactRegistration {
                backend: &backend, audit: &audit, actor: "alice", signer: &signer,
                kind: "relay", version: "1.2.4", artifact: b"changed",
                context: crate::OperationContext { operation_id: "op-bound".into(), checks: Vec::new() },
            })
            .await,
            Err(Error::AlreadyExists(_)) | Err(Error::AccessDenied(_))
        ));
        assert!(get_artifact(&backend, &audit, "relay", "1.2.4")
            .await?
            .is_none());
        Ok(())
    }
}

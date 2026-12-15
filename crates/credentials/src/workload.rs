//! Durable, guarded release of an issuer workload result.
//!
//! Authority admission and profile-specific signing belong to Auth. This module owns only the
//! conditional sealed-result commit and exact-digest replay boundary.
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{authority::AdmissionChecks, Backend, Batch, Condition, Item, Mutation};
use pw_ca::Encryptor;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

const PREFIX: &str = "/workload/issuer/results/";
const PURPOSE: &str = "workload-issuer-result-v1";

/// All authority predicates must already be present in `guards`. This type makes the release
/// boundary explicit and prevents callers from passing a generic credential authority.
pub struct WorkloadRelease<'a> {
    pub backend: &'a dyn Backend,
    pub audit: &'a dyn Log,
    pub encryptor: &'a Encryptor,
    pub guards: AdmissionChecks,
    pub operation: &'a str,
    pub digest: &'a str,
    pub expires: SystemTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredResult {
    digest: String,
    expires: SystemTime,
    checks: Vec<Condition>,
    sealed: Vec<u8>,
    event: AuditEvent,
}

fn result_key(operation: &str) -> Result<String> {
    if operation.is_empty()
        || operation.len() > 256
        || operation.bytes().any(|b| b.is_ascii_control())
    {
        return Err(Error::bad_parameter("invalid workload operation"));
    }
    Ok(format!(
        "{PREFIX}{:x}",
        Sha256::digest(operation.as_bytes())
    ))
}

fn binding(operation: &str, digest: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PURPOSE.len() + operation.len() + digest.len() + 2);
    bytes.extend_from_slice(PURPOSE.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(operation.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(digest.as_bytes());
    bytes
}

fn scope_hash(digest: &str, sealed: &[u8], expires: SystemTime) -> Result<String> {
    let encoded = serde_json::to_vec(&(PURPOSE, digest, sealed, expires))
        .map_err(|_| Error::internal("workload result scope encode"))?;
    Ok(format!("{:x}", Sha256::digest(encoded)))
}

struct Replay<'a> {
    backend: &'a dyn Backend,
    audit: &'a dyn Log,
    encryptor: &'a Encryptor,
    guards: AdmissionChecks,
    operation: &'a str,
    digest: &'a str,
    key: String,
    ceiling: SystemTime,
}

async fn replay(input: Replay<'_>) -> Result<Vec<u8>> {
    let Replay {
        backend,
        audit,
        encryptor,
        guards,
        operation,
        digest,
        key,
        ceiling,
    } = input;
    let expected_checks = guards.conditions().to_vec();
    guards
        .commit(|_| async move {
            let item = backend.get(&key).await?;
            let stored: StoredResult = serde_json::from_slice(&item.value)
                .map_err(|_| Error::unavailable("invalid workload result"))?;
            let release = stored.event.release_ref();
            let receipt = audit.check_release(&release).await?;
            let mut final_checks = expected_checks.clone();
            final_checks.push(Condition::Revision {
                key: item.key.clone(),
                revision: item.revision.clone(),
            });
            backend.watermark(&final_checks).await?;
            if stored.digest != digest
                || stored.checks != expected_checks
                || stored.expires > ceiling
                || stored.expires <= SystemTime::now()
                || receipt.committed_revision != item.revision
                || receipt.scope_hash.as_deref()
                    != Some(scope_hash(&stored.digest, &stored.sealed, stored.expires)?.as_str())
            {
                return Err(Error::access_denied(
                    "workload result replay changed or expired",
                ));
            }
            encryptor.open_workload_result(&binding(operation, digest), &stored.sealed)
        })
        .await
}

/// Seal and conditionally publish a signed result with a durable audit receipt.
/// Retries with the exact operation and digest return the original plaintext; changed retries
/// are rejected. No signer or credential authority is constructed here.
pub async fn release_workload<F>(deps: WorkloadRelease<'_>, sign: F) -> Result<Vec<u8>>
where
    F: FnOnce(SystemTime) -> Result<Vec<u8>>,
{
    if !deps.audit.is_bound_to(deps.backend) {
        return Err(Error::access_denied(
            "workload release backend and audit differ",
        ));
    }
    if deps.expires <= SystemTime::now() {
        return Err(Error::access_denied("workload release expired"));
    }
    if deps.digest.is_empty() {
        return Err(Error::bad_parameter("workload release digest required"));
    }
    let key = result_key(deps.operation)?;
    match deps.backend.get(&key).await {
        Ok(item) => {
            let stored: StoredResult = serde_json::from_slice(&item.value)
                .map_err(|_| Error::unavailable("invalid workload result"))?;
            if stored.digest != deps.digest {
                return Err(Error::already_exists("workload operation digest changed"));
            }
            return replay(Replay {
                backend: deps.backend,
                audit: deps.audit,
                encryptor: deps.encryptor,
                guards: deps.guards,
                operation: deps.operation,
                digest: deps.digest,
                key,
                ceiling: deps.expires,
            })
            .await;
        }
        Err(Error::NotFound(_)) => {}
        Err(error) => return Err(error),
    }
    let operation = deps.operation;
    let digest = deps.digest;
    let expires = deps.expires;
    let backend = deps.backend;
    let audit = deps.audit;
    let encryptor = deps.encryptor;
    let result_key = key;
    deps.guards
        .commit(move |conditions| async move {
            backend.watermark(&conditions).await?;
            let first = pw_audit::ReleaseRef {
                operation_id: operation.into(),
                phase: "release".into(),
            };
            let pending = audit.pending_write(&first, &result_key).await?;
            let mut batch_checks = vec![Condition::Absent {
                key: result_key.clone(),
            }];
            let (mut event, expires, recovering) = match pending {
                None => (
                    AuditEvent::new("workload.issuer_result_released")
                        .for_operation(operation, "release"),
                    expires,
                    false,
                ),
                Some(pending) => {
                    let intent = pending.intent;
                    if intent.event.kind() != "workload.issuer_result_released"
                        || intent.event.fields.get("digest").map(String::as_str) != Some(digest)
                        || intent.checks != conditions
                    {
                        return Err(Error::already_exists("workload operation changed"));
                    }
                    batch_checks.extend(pending.fences);
                    let deadline = intent
                        .expires
                        .ok_or_else(|| Error::access_denied("missing workload deadline"))?;
                    (intent.event, expires.min(deadline), true)
                }
            };
            let plaintext = sign(expires)?;
            let sealed = encryptor.seal_workload_result(&binding(operation, digest), &plaintext)?;
            let scope = scope_hash(digest, &sealed, expires)?;
            if recovering {
                // The original ciphertext was rolled back, not saved. Prepare a
                // distinct attempt but keep the elected event UUID and cursor:
                // audit's append-if-absent checks allow just one attempt to win.
                event.phase = format!("retry-{scope}");
            }
            let event = event.with("digest", digest).with("scope_hash", scope);
            let authority_checks = conditions;
            let record = StoredResult {
                digest: digest.into(),
                expires,
                checks: authority_checks.clone(),
                sealed,
                event: event.clone(),
            };
            let value = serde_json::to_vec(&record)
                .map_err(|_| Error::internal("workload result encode"))?;
            audit
                .commit(
                    AuditIntent::new(event, authority_checks, Some(expires)),
                    Batch {
                        operation_id: format!("{operation}:release"),
                        checks: batch_checks,
                        writes: vec![Mutation::Put(
                            Item::new(&result_key, value).with_expiry(expires),
                        )],
                    },
                )
                .await?;
            if expires <= SystemTime::now() {
                return Err(Error::access_denied(
                    "workload result expired during release",
                ));
            }
            Ok(plaintext)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_ca::Encryptor;
    use pw_locks::{BackendLockStore, LockStore};
    use pw_test_support::TestResult;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn replay_returns_sealed_result_without_resigning() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let locks = BackendLockStore::new(backend.clone()).await?;
        let encryptor = Encryptor::from_master(b"workload-test")?;
        let calls = Arc::new(AtomicUsize::new(0));
        let expires = SystemTime::now() + Duration::from_secs(60);
        let guards = locks.check_guarded("bot").await?;
        let first = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-1",
                digest: "digest-1",
                expires,
            },
            {
                let calls = calls.clone();
                move |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(b"signed-result".to_vec())
                }
            },
        )
        .await?;
        let guards = locks.check_guarded("bot").await?;
        let second = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-1",
                digest: "digest-1",
                expires: SystemTime::now() + Duration::from_secs(60),
            },
            |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"must-not-sign".to_vec())
            },
        )
        .await?;
        assert_eq!(first, second);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn changed_digest_is_rejected_before_signing() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let locks = BackendLockStore::new(backend.clone()).await?;
        let encryptor = Encryptor::from_master(b"workload-test")?;
        let guards = locks.check_guarded("bot").await?;
        release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-2",
                digest: "digest-a",
                expires: SystemTime::now() + Duration::from_secs(60),
            },
            |_| Ok(b"signed-result".to_vec()),
        )
        .await?;
        let guards = locks.check_guarded("bot").await?;
        let result = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-2",
                digest: "digest-b",
                expires: SystemTime::now() + Duration::from_secs(60),
            },
            |_| Ok(b"must-not-sign".to_vec()),
        )
        .await;
        assert!(matches!(result, Err(Error::AlreadyExists(_))));
        Ok(())
    }

    #[tokio::test]
    async fn signer_failure_does_not_publish_a_result() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let locks = BackendLockStore::new(backend.clone()).await?;
        let encryptor = Encryptor::from_master(b"workload-test")?;
        let guards = locks.check_guarded("bot").await?;
        let failed = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-failure",
                digest: "digest",
                expires: SystemTime::now() + Duration::from_secs(60),
            },
            |_| Err(Error::unavailable("signer failed")),
        )
        .await;
        assert!(matches!(failed, Err(Error::Unavailable(_))));
        let guards = locks.check_guarded("bot").await?;
        let recovered = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-failure",
                digest: "digest",
                expires: SystemTime::now() + Duration::from_secs(60),
            },
            |_| Ok(b"recovered".to_vec()),
        )
        .await?;
        assert_eq!(recovered, b"recovered");
        Ok(())
    }
    #[tokio::test]
    async fn stale_guard_at_commit_rejects_result() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let locks = BackendLockStore::new(backend.clone()).await?;
        let encryptor = Encryptor::from_master(b"workload-test")?;
        let guard_item = backend
            .put(Item::new("/workload/guard", b"v1".to_vec()))
            .await?;
        let mut guards = locks.check_guarded("bot").await?;
        guards.add_conditions(vec![Condition::Revision {
            key: guard_item.key.clone(),
            revision: guard_item.revision.clone(),
        }]);
        backend
            .put(Item::new("/workload/guard", b"v2".to_vec()))
            .await?;
        let result = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: &encryptor,
                guards,
                operation: "op-stale",
                digest: "digest",
                expires: SystemTime::now() + Duration::from_secs(60),
            },
            |_| Ok(b"must-not-publish".to_vec()),
        )
        .await;
        assert!(result.is_err());
        assert!(backend
            .get_range("/workload/issuer/results/", "/workload/issuer/results0", 0)
            .await?
            .is_empty());
        Ok(())
    }
    #[tokio::test]
    async fn conflicting_audit_operation_prevents_signing() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let locks = BackendLockStore::new(backend.clone()).await?;
        backend
            .create(Item::new(
                "/workload_identity/trust_domain",
                b"example.test".to_vec(),
            ))
            .await?;
        backend
            .create(Item::new("/workload_identity/enabled", br#""pending""#))
            .await?;
        let ca = pw_ca::CertAuthority::load_or_init(
            "test",
            Encryptor::from_master(b"test-result")?,
            backend.clone(),
            audit.clone(),
        )
        .await?;
        ca.init_workload_signers("example.test").await?;
        let signer = ca
            .active_workload_signer("example.test", pw_ca::workload::Purpose::Jwt)
            .await?;
        let expires = SystemTime::now() + Duration::from_secs(60);
        let mut guards = locks.check_guarded("bot").await?;
        guards.add_conditions(signer.authority_conditions().to_vec());
        audit
            .emit(AuditEvent::new("test.collision").for_operation("occupied", "release"))
            .await?;
        let mut signed = false;
        let released = release_workload(
            WorkloadRelease {
                backend: backend.as_ref(),
                audit: audit.as_ref(),
                encryptor: signer.encryptor(),
                guards,
                operation: "occupied",
                digest: "test-digest",
                expires,
            },
            |expires| {
                let svid =
                    signer.sign_jwt("spiffe://example.test/api", &["ledger".into()], expires)?;
                signed = true;
                Ok(svid.into_bytes())
            },
        )
        .await;
        assert!(!signed && matches!(released, Err(Error::AlreadyExists(_))));
        assert!(matches!(
            backend.get(&result_key("occupied")?).await,
            Err(Error::NotFound(_))
        ));
        assert!(audit
            .search(Some("workload.issuer_result_released".into()), 10)
            .await?
            .is_empty());
        Ok(())
    }
    #[tokio::test]
    async fn concurrent_replicas_commit_once_or_replay() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let locks = BackendLockStore::new(backend.clone()).await?;
        let encryptor = Encryptor::from_master(b"workload-test")?;
        let first_guards = locks.check_guarded("bot").await?;
        let second_guards = locks.check_guarded("bot").await?;
        let (first, second) = tokio::join!(
            release_workload(
                WorkloadRelease {
                    backend: backend.as_ref(),
                    audit: audit.as_ref(),
                    encryptor: &encryptor,
                    guards: first_guards,
                    operation: "op-race",
                    digest: "digest",
                    expires: SystemTime::now() + Duration::from_secs(60),
                },
                |_| Ok(b"result".to_vec()),
            ),
            release_workload(
                WorkloadRelease {
                    backend: backend.as_ref(),
                    audit: audit.as_ref(),
                    encryptor: &encryptor,
                    guards: second_guards,
                    operation: "op-race",
                    digest: "digest",
                    expires: SystemTime::now() + Duration::from_secs(60),
                },
                |_| Ok(b"result".to_vec()),
            ),
        );
        assert!(first.is_ok());
        assert!(second.is_ok() || matches!(second, Err(Error::AlreadyExists(_))));
        assert_eq!(
            audit
                .search(Some("workload.issuer_result_released".into()), 10)
                .await?
                .len(),
            1
        );
        Ok(())
    }
}

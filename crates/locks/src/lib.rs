//! Lock store: immediate access revocation for a principal (design.md §3.5; Requirement 5.5-6).
//!
//! [`LockStore::check_guarded`] is **fail-closed**: a present lock denies (403), and any backend error
//! other than "not found" surfaces as [`pw_errs::Error::Unavailable`] (503). Lock publication also
//! advances the durable browser revocation marker and captures the serving guard set. Success
//! requires accepted audit evidence and every covered guard's physical-stop acknowledgement.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod revocation;

use async_trait::async_trait;
use pw_audit::{AuditIntent, AuditReceipt, Log};
use pw_backend::authority::{
    AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch, CacheState, ContinuityLease,
};
use pw_backend::{Backend, ChangeCursor, Condition, Event, Item, PositionedWatch, Snapshot};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

const LOCK_PREFIX: &str = "/locks/";

/// A lock targeting a principal (user or node name).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lock {
    pub target: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<SystemTime>,
}

impl Lock {
    pub fn new(target: impl Into<String>, reason: impl Into<String>) -> Self {
        Lock {
            target: target.into(),
            reason: reason.into(),
            expires_at: None,
        }
    }
    fn is_active(&self, now: SystemTime) -> bool {
        match self.expires_at {
            Some(at) => now < at,
            None => true,
        }
    }
}

/// The lock-store contract.
#[async_trait]
pub trait LockStore: Send + Sync {
    /// Establish continuity, then read the current lock and return its conditional authority.
    async fn check_guarded(&self, principal: &str) -> Result<AdmissionChecks>;
    /// For authority bound to one named subject: fence its lock, account and revocation epoch
    /// without making the credential depend on mutations to unrelated subjects.
    async fn check_subject_guarded(&self, principal: &str) -> Result<AdmissionChecks>;
    fn cache_state(&self) -> CacheState;
    async fn create_audited(
        &self,
        lock: Lock,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let _ = (lock, audit, intent);
        Err(Error::unavailable(
            "lock store does not support audited mutations",
        ))
    }
    async fn delete_audited(
        &self,
        target: &str,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let _ = (target, audit, intent);
        Err(Error::unavailable(
            "lock store does not support audited mutations",
        ))
    }
    async fn subscribe_after(
        &self,
        principal: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch>;
    async fn list(&self) -> Result<Vec<Lock>>;
}

fn lock_key(target: &str) -> String {
    format!("{LOCK_PREFIX}{target}")
}

/// Migration fence: a label with a legacy lock must be reviewed, not admitted under a new ID.
pub fn unclaimed_alias(label: &str) -> Condition {
    Condition::Absent { key: lock_key(label) }
}

/// The half-open `[start, end)` range covering every lock key.
fn lock_range() -> (String, String) {
    let mut end = LOCK_PREFIX.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    (
        LOCK_PREFIX.to_string(),
        String::from_utf8(end).unwrap_or_else(|_| format!("{LOCK_PREFIX}\u{7f}")),
    )
}

/// A [`LockStore`] backed by the key-value backend.
pub struct BackendLockStore {
    backend: Arc<dyn Backend>,
    status: AuthorityStatus,
    monitor: AuthorityTask,
}

const GENERATION_KEY: &str = "/authority/generation/locks";

fn validate_snapshot(snapshot: &Snapshot) -> Result<()> {
    for item in snapshot
        .items
        .iter()
        .filter(|item| item.key.starts_with(LOCK_PREFIX))
    {
        serde_json::from_slice::<Lock>(&item.value)
            .map_err(|error| Error::internal(format!("invalid lock snapshot: {error}")))?;
    }
    Ok(())
}

async fn run_monitor(
    backend: Arc<dyn Backend>,
    status: AuthorityStatus,
    watch: AuthorityWatch,
    snapshot: Snapshot,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let mut initial = Some((watch, snapshot));
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let opened = match initial.take() {
            Some(generation) => Ok(generation),
            None => {
                AuthorityWatch::open(backend.clone(), LOCK_PREFIX, status.clone(), Vec::new()).await
            }
        };
        let (mut watch, snapshot) = match opened {
            Ok(generation) => generation,
            Err(error) => {
                if !matches!(error, Error::Unavailable(_) | Error::HistoryUnavailable(_)) {
                    return Err(error);
                }
                tracing::warn!(%error, "lock authority resynchronization failed");
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
                continue;
            }
        };
        let result: Result<()> = async {
            validate_snapshot(&snapshot)?;
            watch.applied()?;
            loop {
                let change = tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    result = watch.next() => result?,
                };
                if let Event::Put(item) = change.event {
                    serde_json::from_slice::<Lock>(&item.value).map_err(|error| {
                        Error::internal(format!("invalid lock change: {error}"))
                    })?;
                }
                watch.applied()?;
            }
        }
        .await;
        drop(watch);
        match result {
            Ok(()) => return Ok(()),
            Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_))) => {
                tracing::warn!(%error, "lock authority continuity lost");
            }
            Err(error) => return Err(error),
        }
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
        }
    }
}

impl BackendLockStore {
    pub async fn new(backend: Arc<dyn Backend>) -> Result<Self> {
        let status = AuthorityStatus::default();
        let monitor_backend = backend.clone();
        let monitor_status = status.clone();
        let (watch, snapshot) =
            AuthorityWatch::open(backend.clone(), LOCK_PREFIX, status.clone(), Vec::new()).await?;
        let task = AuthorityTask::spawn("lock authority monitor", move |cancel| {
            run_monitor(monitor_backend, monitor_status, watch, snapshot, cancel)
        });
        let store = BackendLockStore {
            backend,
            status,
            monitor: task,
        };
        store.monitor.wait_ready(&store.status).await?;
        Ok(store)
    }

    pub async fn supervise(&self, shutdown: tokio_util::sync::CancellationToken) -> Result<()> {
        self.monitor.supervise(shutdown).await
    }

    async fn generation_condition(&self, lease: &ContinuityLease) -> Result<Condition> {
        lease.check()?;
        match lease.guard(self.backend.get(GENERATION_KEY)).await {
            Ok(item) => Ok(Condition::Revision {
                key: item.key,
                revision: item.revision,
            }),
            Err(Error::NotFound(_)) => Ok(Condition::Absent {
                key: GENERATION_KEY.into(),
            }),
            Err(error) => Err(Error::unavailable(format!(
                "lock authority unavailable: {error}"
            ))),
        }
    }

    async fn subject_conditions(
        &self,
        principal: &str,
        lease: &ContinuityLease,
    ) -> Result<Vec<Condition>> {
        let mut conditions = revocation::subject_conditions(&self.backend, principal).await?;
        let key = lock_key(principal);
        match lease.guard(self.backend.get(&key)).await {
            Ok(item) => {
                let lock: Lock = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("lock decode: {e}")))?;
                if lock.is_active(SystemTime::now()) {
                    return Err(Error::access_denied("locked"));
                }
                conditions.push(Condition::Revision {
                    key,
                    revision: item.revision,
                });
            }
            Err(Error::NotFound(_)) => conditions.push(Condition::Absent { key }),
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "lock store unavailable: {error}"
                )))
            }
        }
        Ok(conditions)
    }

    fn generation_item() -> Item {
        Item::new(GENERATION_KEY, Vec::new())
    }
}

#[async_trait]
impl LockStore for BackendLockStore {
    async fn check_guarded(&self, principal: &str) -> Result<AdmissionChecks> {
        let lease = self.status.lease()?;
        let generation = self.generation_condition(&lease).await?;
        let mut conditions = self.subject_conditions(principal, &lease).await?;
        conditions.push(generation);
        Ok(AdmissionChecks::new(conditions, lease))
    }

    async fn check_subject_guarded(&self, principal: &str) -> Result<AdmissionChecks> {
        let lease = self.status.lease()?;
        let conditions = self.subject_conditions(principal, &lease).await?;
        Ok(AdmissionChecks::new(conditions, lease))
    }

    fn cache_state(&self) -> CacheState {
        self.status.state()
    }

    async fn create_audited(
        &self,
        lock: Lock,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let backend = self.backend.clone();
        let lease = self.status.lease()?;
        lease.check()?;
        let target = lock.target.clone();
        let generation = self.generation_condition(&lease).await?;
        let marker_key = revocation::subject_key(&target);
        let marker_condition = match backend.get(&marker_key).await {
            Ok(item) => Condition::Revision {
                key: marker_key.clone(),
                revision: item.revision,
            },
            Err(Error::NotFound(_)) => Condition::Absent {
                key: marker_key.clone(),
            },
            Err(error) => return Err(error),
        };
        let mut checks = intent.checks.clone();
        checks.extend([generation, marker_condition]);
        let mut item = Item::new(
            lock_key(&target),
            serde_json::to_vec(&lock)
                .map_err(|error| Error::internal(format!("lock encode: {error}")))?,
        );
        item.expires = lock.expires_at;
        let batch = pw_backend::Batch {
            operation_id: intent.event.operation_id.clone(),
            checks,
            writes: vec![
                pw_backend::Mutation::Put(item),
                pw_backend::Mutation::Put(Self::generation_item()),
            ],
        };
        revocation::revoke_subject(
            &backend,
            audit,
            &target,
            target.as_bytes(),
            intent,
            async move { Ok(batch) },
        )
        .await
    }

    async fn delete_audited(
        &self,
        target: &str,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable("audit log is not bound to lock backend"));
        }
        let lease = self.status.lease()?;
        let generation = self.generation_condition(&lease).await?;
        let key = lock_key(target);
        let current = self.backend.get(&key).await?;
        let mut checks = intent.checks.clone();
        checks.extend([
            generation,
            Condition::Revision {
                key: key.clone(),
                revision: current.revision.clone(),
            },
        ]);
        let batch = pw_backend::Batch {
            operation_id: intent.event.operation_id.clone(),
            checks,
            writes: vec![
                pw_backend::Mutation::Delete {
                    key,
                    expected_revision: Some(current.revision),
                },
                pw_backend::Mutation::Put(Self::generation_item()),
            ],
        };
        AdmissionChecks::new(Vec::new(), lease)
            .commit(|_| async move { audit.commit(intent, batch).await })
            .await
    }

    async fn subscribe_after(
        &self,
        principal: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch> {
        self.backend
            .subscribe_after(&lock_key(principal), cursor)
            .await
    }

    async fn list(&self) -> Result<Vec<Lock>> {
        let (start, end) = lock_range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let now = SystemTime::now();
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let lock: Lock = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("lock decode: {e}")))?;
            if lock.is_active(now) {
                out.push(lock);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::{AuditEvent, AuditIntent, BackendLog};
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    async fn seed(backend: &Arc<dyn Backend>, lock: Lock) -> TestResult {
        let mut item = Item::new(lock_key(&lock.target), serde_json::to_vec(&lock)?);
        item.expires = lock.expires_at;
        backend.put(item).await?;
        Ok(())
    }

    #[tokio::test]
    async fn guarded_reads_distinguish_missing_active_and_expired() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = BackendLockStore::new(backend.clone()).await?;
        assert!(store
            .check_guarded("alice")
            .await?
            .conditions()
            .iter()
            .any(|c| matches!(c, Condition::Absent { .. })));
        seed(&backend, Lock::new("alice", "incident")).await?;
        assert!(matches!(
            store.check_guarded("alice").await,
            Err(Error::AccessDenied(_))
        ));
        seed(
            &backend,
            Lock {
                target: "bob".into(),
                reason: "temporary".into(),
                expires_at: Some(SystemTime::now() - std::time::Duration::from_secs(1)),
            },
        )
        .await?;
        assert!(store.check_guarded("bob").await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn generation_change_rejects_prior_admission() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = BackendLockStore::new(backend.clone()).await?;
        let admission = store.check_guarded("alice").await?;
        backend.put(Item::new(GENERATION_KEY, Vec::new())).await?;
        backend
            .put(Item::new(
                lock_key("alice"),
                serde_json::to_vec(&Lock::new("alice", "race"))?,
            ))
            .await?;
        let result = admission
            .commit(|conditions| {
                let backend = backend.clone();
                async move {
                    backend
                        .conditional_batch(pw_backend::Batch {
                            operation_id: "stale-lock-admission".into(),
                            checks: conditions,
                            writes: Vec::new(),
                        })
                        .await
                        .map(|_| ())
                }
            })
            .await;
        assert!(
            result.is_err(),
            "namespace generation update must fence stale admissions"
        );
        Ok(())
    }

    #[tokio::test]
    async fn subject_grant_survives_only_unrelated_lock_cycles() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = BackendLockStore::new(backend.clone()).await?;
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let ledger = store.check_subject_guarded("ledger").await?;
        let payments = store.check_subject_guarded("payments").await?;
        let intent = |kind: &str| {
            AuditIntent::new(
                AuditEvent::new(kind).for_operation(kind, "commit"),
                vec![],
                None,
            )
        };
        store
            .create_audited(
                Lock::new("payments", "incident"),
                audit.clone(),
                intent("lock.created"),
            )
            .await?;
        backend.watermark(ledger.conditions()).await?;
        assert!(backend.watermark(payments.conditions()).await.is_err());
        store
            .delete_audited("payments", audit, intent("lock.deleted"))
            .await?;
        // The lock is absent again, but the old payments epoch must never be usable.
        assert!(backend.watermark(payments.conditions()).await.is_err());
        backend.watermark(ledger.conditions()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn audited_mutations_update_authority_generation() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = BackendLockStore::new(backend.clone()).await?;
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        let intent = AuditIntent::new(
            AuditEvent::new("lock.created").for_operation("lock-test", "commit"),
            Vec::new(),
            None,
        );
        store
            .create_audited(Lock::new("alice", "incident"), audit, intent)
            .await?;
        assert!(matches!(
            store.check_guarded("alice").await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn list_and_positioned_watch_remain_available() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = BackendLockStore::new(backend.clone()).await?;
        assert!(store.list().await?.is_empty());
        seed(&backend, Lock::new("alice", "incident")).await?;
        assert_eq!(store.list().await?.len(), 1);
        let mut positioned = store.subscribe_after("alice", None).await?;
        assert!(positioned.snapshot.is_some());
        seed(&backend, Lock::new("alice", "updated")).await?;
        let event =
            tokio::time::timeout(std::time::Duration::from_secs(2), positioned.events.next())
                .await
                .map_err(|error| format!("watch timed out: {error}"))?;
        assert!(event.is_some());
        Ok(())
    }
    #[tokio::test]
    async fn startup_backend_failure_is_fail_closed() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        backend.close().await?;
        assert!(BackendLockStore::new(backend).await.is_err());
        Ok(())
    }
}

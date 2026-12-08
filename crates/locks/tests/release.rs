use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt, MemoryBackend, Mutation};
use pw_errs::{Error, Result};
use pw_locks::revocation::{enroll_guard, subject_key};
use pw_locks::{BackendLockStore, Lock, LockStore};
use pw_test_support::TestResult;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

fn intent(op: &str) -> AuditIntent {
    AuditIntent::new(
        AuditEvent::new("lock.release").for_operation(op, "commit"),
        Vec::new(),
        None,
    )
}

async fn wait_for_active_lock(store: &BackendLockStore, target: &str) -> Result<()> {
    for _ in 0..128 {
        if matches!(
            store.check_guarded(target).await,
            Err(Error::AccessDenied(_))
        ) {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
    Err(Error::unavailable(
        "lock publication did not become visible",
    ))
}

struct AcceptFailure {
    inner: Arc<dyn Log>,
    after_commit: bool,
}
#[async_trait]
impl Log for AcceptFailure {
    async fn emit(&self, e: AuditEvent) -> Result<AuditReceipt> {
        self.inner.emit(e).await
    }
    async fn stage(&self, i: AuditIntent, b: Batch) -> Result<BatchReceipt> {
        self.inner.stage(i, b).await
    }
    async fn accept(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
        if self.after_commit {
            let _ = self.inner.accept(r).await?;
        }
        Err(Error::unavailable("injected acceptance failure"))
    }
    async fn commit(&self, i: AuditIntent, b: Batch) -> Result<AuditReceipt> {
        self.inner.commit(i, b).await
    }
    async fn check_release(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.check_release(r).await
    }
    fn is_bound_to(&self, b: &dyn Backend) -> bool {
        self.inner.is_bound_to(b)
    }
    async fn search(&self, k: Option<String>, n: usize) -> Result<Vec<pw_audit::AuditEvent>> {
        self.inner.search(k, n).await
    }
}

struct CommitFault {
    inner: BackendLog,
    fail: AtomicU8,
}
impl CommitFault {
    fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner: BackendLog::new(backend),
            fail: AtomicU8::new(0),
        })
    }
    fn before(&self) {
        self.fail.store(1, Ordering::SeqCst)
    }
    fn after(&self) {
        self.fail.store(2, Ordering::SeqCst)
    }
}
#[async_trait]
impl Log for CommitFault {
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
        if self
            .fail
            .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(Error::unavailable("injected before-commit failure"));
        }
        let receipt = self.inner.commit(i, b).await?;
        if self
            .fail
            .compare_exchange(2, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(Error::unavailable("injected lost commit response"));
        }
        Ok(receipt)
    }
    async fn check_release(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.check_release(r).await
    }
    fn is_bound_to(&self, b: &dyn Backend) -> bool {
        self.inner.is_bound_to(b)
    }
    async fn search(&self, k: Option<String>, n: usize) -> Result<Vec<pw_audit::AuditEvent>> {
        self.inner.search(k, n).await
    }
}

#[tokio::test]
async fn failed_acceptance_keeps_restrictive_lock() -> TestResult {
    for after in [false, true] {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = BackendLockStore::new(backend.clone()).await?;
        let audit: Arc<dyn Log> = Arc::new(AcceptFailure {
            inner: Arc::new(BackendLog::new(backend)),
            after_commit: after,
        });
        assert!(matches!(
            store
                .create_audited(
                    Lock::new("alice", "incident"),
                    audit,
                    intent("lock-failure")
                )
                .await,
            Err(Error::Unavailable(_))
        ));
        assert!(matches!(
            store.check_guarded("alice").await,
            Err(Error::AccessDenied(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn failed_unlock_commit_does_not_grant_access() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let store = BackendLockStore::new(backend.clone()).await?;
    let durable: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    store
        .create_audited(Lock::new("bob", "incident"), durable, intent("lock-create"))
        .await?;
    let fault = CommitFault::new(backend.clone());
    fault.before();
    assert!(matches!(
        store
            .delete_audited("bob", fault, intent("unlock-before"))
            .await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        store.check_guarded("bob").await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn committed_lost_unlock_response_still_grants_access() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let store = BackendLockStore::new(backend.clone()).await?;
    let durable: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    store
        .create_audited(
            Lock::new("carol", "incident"),
            durable,
            intent("lock-create-2"),
        )
        .await?;
    let fault = CommitFault::new(backend);
    fault.after();
    assert!(matches!(
        store
            .delete_audited("carol", fault, intent("unlock-lost"))
            .await,
        Err(Error::Unavailable(_))
    ));
    assert!(store.check_guarded("carol").await.is_ok());
    Ok(())
}

#[tokio::test]
async fn create_waits_for_guard_stop_ack_and_enforces_lock() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let store = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let guard = enroll_guard(&backend, "dana", Vec::new()).await?;
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let operation = intent("guard-pending");
    let pending = tokio::spawn({
        let store = store.clone();
        let audit = audit.clone();
        let operation = operation.clone();
        async move {
            store
                .create_audited(Lock::new("dana", "incident"), audit, operation)
                .await
        }
    });
    tokio::task::yield_now().await;
    wait_for_active_lock(&store, "dana").await?;
    assert!(!pending.is_finished());
    guard.acknowledge_stopped(&backend).await?;
    pending.await??;
    assert!(matches!(
        store.check_guarded("dana").await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn missing_guard_ack_expires_then_same_operation_retry_uses_cutoff() -> TestResult {
    tokio::time::pause();
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let store = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let guard = enroll_guard(&backend, "erin", Vec::new()).await?;
    let operation = intent("guard-retry");
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let pending = tokio::spawn({
        let store = store.clone();
        let audit = audit.clone();
        let operation = operation.clone();
        async move {
            store
                .create_audited(Lock::new("erin", "incident"), audit, operation)
                .await
        }
    });
    tokio::task::yield_now().await;
    wait_for_active_lock(&store, "erin").await?;
    assert!(matches!(pending.await?, Err(Error::Unavailable(_))));
    assert!(matches!(
        store.check_guarded("erin").await,
        Err(Error::AccessDenied(_))
    ));
    guard.acknowledge_stopped(&backend).await?;
    let retry_audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    store
        .create_audited(Lock::new("erin", "incident"), retry_audit, operation)
        .await?;
    assert!(matches!(
        store.check_guarded("erin").await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn deleting_guard_registration_and_allocator_cannot_fence_retry() -> TestResult {
    tokio::time::pause();
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let store = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let guard = enroll_guard(&backend, "faye", Vec::new()).await?;
    let operation = intent("guard-delete");
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let pending = tokio::spawn({
        let store = store.clone();
        let audit = audit.clone();
        let operation = operation.clone();
        async move {
            store
                .create_audited(Lock::new("faye", "incident"), audit, operation)
                .await
        }
    });
    tokio::task::yield_now().await;
    wait_for_active_lock(&store, "faye").await?;
    assert!(matches!(pending.await?, Err(Error::Unavailable(_))));
    let registration = backend.get(guard.id()).await?;
    let ledger_key = format!("{}/guards", subject_key("faye"));
    let ledger = backend.get(&ledger_key).await?;
    backend
        .conditional_batch(Batch {
            operation_id: "test-delete-guard-history".into(),
            checks: Vec::new(),
            writes: vec![
                Mutation::Delete {
                    key: registration.key,
                    expected_revision: Some(registration.revision),
                },
                Mutation::Delete {
                    key: ledger.key,
                    expected_revision: Some(ledger.revision),
                },
            ],
        })
        .await?;
    let retry_audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    assert!(matches!(
        store
            .create_audited(Lock::new("faye", "incident"), retry_audit, operation)
            .await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        store.check_guarded("faye").await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn failed_acceptance_still_waits_for_guard_ack() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let store = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let guard = enroll_guard(&backend, "gail", Vec::new()).await?;
    let audit: Arc<dyn Log> = Arc::new(AcceptFailure {
        inner: Arc::new(BackendLog::new(backend.clone())),
        after_commit: false,
    });
    let pending = tokio::spawn({
        let store = store.clone();
        let audit = audit.clone();
        async move {
            store
                .create_audited(
                    Lock::new("gail", "incident"),
                    audit,
                    intent("accept-pending"),
                )
                .await
        }
    });
    tokio::task::yield_now().await;
    wait_for_active_lock(&store, "gail").await?;
    assert!(!pending.is_finished());
    guard.acknowledge_stopped(&backend).await?;
    assert!(matches!(pending.await?, Err(Error::Unavailable(_))));
    Ok(())
}

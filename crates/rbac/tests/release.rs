use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt, Item, MemoryBackend};
use pw_errs::{Error, Result};
use pw_identity::{Identity, Traits};
use pw_rbac::{
    Action, BackendRoleStore, Checker, LabelSelector, ResourceKind, Role, RoleStore, Rule,
};
use pw_test_support::TestResult;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

fn role(name: &str, deny: bool) -> Role {
    let rule = Rule {
        resources: vec![ResourceKind::App],
        actions: vec![Action::Read],
        labels: LabelSelector::default(),
    };
    Role {
        name: name.into(),
        allow: vec![rule.clone()],
        deny: if deny { vec![rule] } else { Vec::new() },
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    }
}
fn identity(name: &str) -> Identity {
    Identity {
        username: "alice".into(),
        roles: vec![name.into()],
        traits: Traits::new(),
        mfa_verified: false,
    }
}
fn audit(backend: Arc<dyn Backend>) -> Arc<dyn Log> {
    Arc::new(BackendLog::new(backend))
}
fn intent(op: &str) -> AuditIntent {
    AuditIntent::new(
        AuditEvent::new("role.release").for_operation(op, "commit"),
        Vec::new(),
        None,
    )
}

struct ForwardingLog {
    inner: BackendLog,
    fail: AtomicU8,
}
impl ForwardingLog {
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
impl Log for ForwardingLog {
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
    async fn search(&self, k: Option<String>, n: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(k, n).await
    }
}

#[tokio::test]
async fn accepted_role_byte_rewrite_with_new_revision_is_rejected() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let log = audit(backend.clone());
    let store = BackendRoleStore::new(backend.clone(), log.clone(), Vec::new()).await?;
    store
        .put_audited(role("reader", false), log.clone(), intent("reader-put"))
        .await?;
    let item = backend.get("/roles/reader").await?;
    backend.put(Item::new(item.key, item.value)).await?;
    assert!(store
        .checker()
        .check_access(
            &identity("reader"),
            ResourceKind::App,
            Action::Read,
            &Default::default()
        )
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn pending_role_acceptance_is_rejected() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let log = audit(backend.clone());
    let store = BackendRoleStore::new(backend.clone(), log.clone(), Vec::new()).await?;
    let i = intent("pending-role");
    let value = serde_json::to_vec(
        &serde_json::json!({"role": role("pending", false), "release_ref": i.release_ref()}),
    )?;
    log.stage(
        i.clone(),
        Batch {
            operation_id: i.event.operation_id.clone(),
            checks: Vec::new(),
            writes: vec![pw_backend::Mutation::Put(Item::new(
                "/roles/pending",
                value,
            ))],
        },
    )
    .await?;
    assert!(matches!(
        store.get("pending").await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn missing_role_acceptance_is_rejected() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let log = audit(backend.clone());
    let store = BackendRoleStore::new(backend.clone(), log.clone(), Vec::new()).await?;
    store
        .put_audited(role("missing", false), log.clone(), intent("missing-role"))
        .await?;
    let markers = backend
        .get_range("/audit/releases/", "/audit/releases0", 0)
        .await?;
    for marker in markers {
        backend.delete(&marker.key).await?;
    }
    assert!(matches!(
        store.get("missing").await,
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn role_constructor_rejects_cross_backend_audit() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let other: Arc<dyn Backend> = MemoryBackend::new();
    assert!(matches!(
        BackendRoleStore::new(backend, audit(other), Vec::new()).await,
        Err(Error::Unavailable(_))
    ));
    Ok(())
}

#[tokio::test]
async fn malformed_authority_denies_a_previously_authorized_role() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let log = audit(backend.clone());
    let store = BackendRoleStore::new(backend.clone(), log.clone(), Vec::new()).await?;
    store
        .put_audited(role("cached", false), log.clone(), intent("cached-role"))
        .await?;
    assert!(store
        .checker()
        .check_access(
            &identity("cached"),
            ResourceKind::App,
            Action::Read,
            &Default::default()
        )
        .await
        .is_ok());
    let item = backend.get("/roles/cached").await?;
    backend
        .put(Item::new(item.key, b"invalid".to_vec()))
        .await?;
    assert!(store
        .checker()
        .check_access(
            &identity("cached"),
            ResourceKind::App,
            Action::Read,
            &Default::default()
        )
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn fresh_authority_resolves_lost_role_commit_responses() -> TestResult {
    for (after, op) in [(false, "role-before"), (true, "role-after")] {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let log = ForwardingLog::new(backend.clone());
        let store = BackendRoleStore::new(backend.clone(), log.clone(), Vec::new()).await?;
        if after {
            log.after();
        } else {
            log.before();
        }
        assert!(matches!(
            store
                .put_audited(role(op, false), log.clone(), intent(op))
                .await,
            Err(Error::Unavailable(_))
        ));
        let decision = store
            .checker()
            .check_access(
                &identity(op),
                ResourceKind::App,
                Action::Read,
                &Default::default(),
            )
            .await;
        if after {
            decision?
                .commit(|conditions| async move {
                    backend.watermark(&conditions).await?;
                    Ok(())
                })
                .await?;
        } else {
            assert!(matches!(decision, Err(Error::AccessDenied(_))));
        }
    }
    Ok(())
}

#[tokio::test]
async fn failed_deletion_of_restrictive_role_cannot_grant_access() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let durable = audit(backend.clone());
    let store = BackendRoleStore::new(backend.clone(), durable.clone(), Vec::new()).await?;
    store
        .put_audited(
            role("restrictive", true),
            durable.clone(),
            intent("restrictive-put"),
        )
        .await?;
    assert!(matches!(
        store
            .checker()
            .check_access(
                &identity("restrictive"),
                ResourceKind::App,
                Action::Read,
                &Default::default()
            )
            .await,
        Err(Error::AccessDenied(_))
    ));
    let failing = ForwardingLog::new(backend);
    failing.before();
    assert!(matches!(
        store
            .delete_audited("restrictive", failing, intent("restrictive-delete"))
            .await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        store
            .checker()
            .check_access(
                &identity("restrictive"),
                ResourceKind::App,
                Action::Read,
                &Default::default()
            )
            .await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}
#[tokio::test]
async fn config_role_bootstrap_failure_cannot_publish_store() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let log = ForwardingLog::new(backend.clone());
    log.before();
    assert!(matches!(
        BackendRoleStore::new(backend.clone(), log, vec![role("configured", false)]).await,
        Err(Error::Unavailable(_))
    ));
    assert!(backend.get("/roles/configured").await.is_err());
    Ok(())
}

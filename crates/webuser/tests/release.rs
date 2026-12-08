use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt, Item, MemoryBackend, Mutation};
use pw_errs::{Error, Result};
use pw_test_support::TestResult;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

const TEST_COST: u32 = 4;

fn store(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<pw_webuser::WebUserStore> {
    pw_webuser::WebUserStore::new(backend, TEST_COST, audit)
}
fn release(op: &str) -> ReleaseRef {
    ReleaseRef {
        operation_id: op.into(),
        phase: "mutation".into(),
    }
}

fn row(username: &str, password_hash: &str, roles: &[&str], release: ReleaseRef) -> Vec<u8> {
    serde_json::json!({
        "user": { "username": username, "roles": roles, "password_hash": password_hash },
        "release": release,
    })
    .to_string()
    .into_bytes()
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
    fn fail_before_commit(&self) {
        self.fail.store(1, Ordering::SeqCst);
    }
    fn fail_after_commit(&self) {
        self.fail.store(2, Ordering::SeqCst);
    }
    fn fail_accept(&self) {
        self.fail.store(3, Ordering::SeqCst);
    }
}

#[async_trait]
impl Log for ForwardingLog {
    async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        if self
            .fail
            .compare_exchange(3, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(Error::unavailable(
                "injected acceptance failure for webuser.deleted",
            ));
        }
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
        // Hooks are tied to the concrete release-bound event names under test.
        let is_created = intent.event.kind == "webuser.created";
        if intent.event.kind == "webuser.updated"
            && self
                .fail
                .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Err(Error::unavailable(
                "injected pre-commit failure for webuser.updated",
            ));
        }
        let receipt = self.inner.commit(intent, batch).await?;
        if is_created
            && self
                .fail
                .compare_exchange(2, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Err(Error::unavailable(
                "injected lost commit response for webuser.created",
            ));
        }
        Ok(receipt)
    }
    async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

#[tokio::test]
async fn raw_unaccepted_row_cannot_authenticate_read_or_list() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend.clone(), audit)?;
    backend
        .put(Item::new(
            "/web_users/raw",
            row(
                "raw",
                "$2b$04$invalid",
                &["admin"],
                release("never-accepted"),
            ),
        ))
        .await?;
    assert!(matches!(
        s.verify("raw", "password").await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(s.exists("raw").await, Err(Error::AccessDenied(_))));
    assert!(matches!(s.list().await, Err(Error::AccessDenied(_))));
    Ok(())
}

#[tokio::test]
async fn accepted_row_rewrite_with_fresh_revision_cannot_authenticate_read_or_list() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend.clone(), audit)?;
    s.put(
        "alice",
        vec!["admin".into()],
        "secret",
        "actor",
        "rewrite",
        Vec::new(),
    )
    .await?;
    let item = backend.get("/web_users/alice").await?;
    backend.put(Item::new(item.key, item.value)).await?;
    assert!(matches!(
        s.verify("alice", "secret").await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        s.exists("alice").await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(s.list().await, Err(Error::AccessDenied(_))));
    Ok(())
}

#[tokio::test]
async fn staged_pending_record_and_missing_acceptance_marker_are_denied() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend.clone(), audit.clone())?;
    let event = AuditEvent::new("webuser.created").for_operation("pending-stage", "mutation");
    audit
        .stage(
            AuditIntent::new(event, vec![], None),
            Batch {
                operation_id: "pending-stage".into(),
                checks: vec![],
                writes: vec![Mutation::Put(Item::new(
                    "/web_users/staged",
                    row(
                        "staged",
                        "$2b$04$invalid",
                        &["admin"],
                        release("pending-stage"),
                    ),
                ))],
            },
        )
        .await?;
    assert!(matches!(
        s.verify("staged", "password").await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(s.list().await, Err(Error::AccessDenied(_))));
    backend
        .put(Item::new(
            "/web_users/pending",
            row(
                "pending",
                "$2b$04$invalid",
                &["admin"],
                release("missing-marker"),
            ),
        ))
        .await?;
    assert!(matches!(
        s.verify("pending", "password").await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn cross_backend_constructor_denied() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let other: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(other));
    assert!(matches!(store(backend, audit), Err(Error::Unavailable(_))));
    Ok(())
}

#[tokio::test]
async fn password_only_update_changes_accepted_password() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend, audit)?;
    s.put(
        "alice",
        vec!["viewer".into()],
        "old",
        "actor",
        "create",
        Vec::new(),
    )
    .await?;
    s.update(
        "alice",
        None,
        Some("new"),
        "actor",
        "password-update",
        Vec::new(),
    )
    .await?;
    assert_eq!(s.verify("alice", "old").await?, None);
    assert_eq!(s.verify("alice", "new").await?, Some(vec!["viewer".into()]));
    Ok(())
}

#[tokio::test]
async fn combined_roles_password_update_is_atomic_on_precommit_failure() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = ForwardingLog::new(backend.clone());
    let s = store(backend, audit.clone())?;
    s.put(
        "alice",
        vec!["viewer".into()],
        "old",
        "actor",
        "create",
        Vec::new(),
    )
    .await?;
    audit.fail_before_commit();
    assert!(matches!(
        s.update(
            "alice",
            Some(vec!["admin".into()]),
            Some("new"),
            "actor",
            "atomic",
            Vec::new()
        )
        .await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(s.verify("alice", "old").await?, Some(vec!["viewer".into()]));
    assert_eq!(s.verify("alice", "new").await?, None);
    Ok(())
}

#[tokio::test]
async fn committed_lost_response_retry_returns_same_accepted_result_and_one_event() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = ForwardingLog::new(backend.clone());
    let s = store(backend, audit.clone())?;
    audit.fail_after_commit();
    assert!(matches!(
        s.put(
            "alice",
            vec!["admin".into()],
            "secret",
            "actor",
            "lost",
            Vec::new()
        )
        .await,
        Err(Error::Unavailable(_))
    ));
    s.put(
        "alice",
        vec!["admin".into()],
        "secret",
        "actor",
        "lost",
        Vec::new(),
    )
    .await?;
    assert_eq!(
        audit.search(Some("webuser.created".into()), 0).await?.len(),
        1
    );
    assert_eq!(
        s.verify("alice", "secret").await?,
        Some(vec!["admin".into()])
    );
    Ok(())
}

#[tokio::test]
async fn put_existing_returns_already_exists_and_update_missing_not_found() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend, audit)?;
    s.put("alice", vec![], "secret", "actor", "first", Vec::new())
        .await?;
    assert!(matches!(
        s.put("alice", vec![], "secret", "actor", "second", Vec::new())
            .await,
        Err(Error::AlreadyExists(_))
    ));
    assert!(matches!(
        s.update(
            "ghost",
            None,
            Some("secret"),
            "actor",
            "missing",
            Vec::new()
        )
        .await,
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn identical_operation_retry_after_later_update_or_delete_does_not_reapply() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend, audit.clone())?;
    s.put(
        "alice",
        vec!["viewer".into()],
        "old",
        "actor",
        "create",
        Vec::new(),
    )
    .await?;
    s.update(
        "alice",
        Some(vec!["admin".into()]),
        Some("first"),
        "actor",
        "original-update",
        Vec::new(),
    )
    .await?;
    s.update(
        "alice",
        Some(vec!["owner".into()]),
        Some("later"),
        "actor",
        "later-update",
        Vec::new(),
    )
    .await?;
    s.update(
        "alice",
        Some(vec!["admin".into()]),
        Some("first"),
        "actor",
        "original-update",
        Vec::new(),
    )
    .await?;
    assert_eq!(
        s.verify("alice", "later").await?,
        Some(vec!["owner".into()])
    );

    s.put(
        "gone",
        vec!["viewer".into()],
        "gone-pass",
        "actor",
        "original-create",
        Vec::new(),
    )
    .await?;
    let event = AuditEvent::new("webuser.deleted")
        .with("user", "gone")
        .with("actor", "actor")
        .for_operation("delete", "commit");
    let release = event.release_ref();
    let batch = s.prepare_delete("gone", &release).await?;
    audit
        .commit(AuditIntent::new(event, batch.checks.clone(), None), batch)
        .await?;
    s.put(
        "gone",
        vec!["viewer".into()],
        "gone-pass",
        "actor",
        "original-create",
        Vec::new(),
    )
    .await?;
    assert_eq!(s.verify("gone", "gone-pass").await?, None);
    Ok(())
}

#[tokio::test]
async fn same_operation_changed_request_actor_or_action_conflicts() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend, audit)?;
    s.put(
        "alice",
        vec!["viewer".into()],
        "secret",
        "actor",
        "bound",
        Vec::new(),
    )
    .await?;
    assert!(matches!(
        s.put(
            "alice",
            vec!["viewer".into()],
            "secret",
            "other",
            "bound",
            Vec::new()
        )
        .await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        s.put(
            "alice",
            vec!["admin".into()],
            "secret",
            "actor",
            "bound",
            Vec::new()
        )
        .await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        s.put(
            "alice",
            vec!["viewer".into()],
            "different",
            "actor",
            "bound",
            Vec::new()
        )
        .await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        s.update(
            "alice",
            Some(vec!["viewer".into()]),
            None,
            "actor",
            "bound",
            Vec::new()
        )
        .await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        s.update("alice", None, Some("secret"), "actor", "bound", Vec::new())
            .await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn bootstrap_repeated_config_unchanged_and_changed_username_works() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let s = store(backend, audit)?;
    s.ensure_admin_bootstrap(Some(("admin-one".into(), "password-one".into())))
        .await?;
    s.ensure_admin_bootstrap(Some(("admin-one".into(), "password-one".into())))
        .await?;
    assert_eq!(
        s.verify("admin-one", "password-one").await?,
        Some(vec!["admin".into()])
    );
    s.ensure_admin_bootstrap(Some(("admin-two".into(), "password-two".into())))
        .await?;
    assert_eq!(
        s.verify("admin-two", "password-two").await?,
        Some(vec!["admin".into()])
    );
    assert_eq!(
        s.verify("admin-one", "password-one").await?,
        Some(vec!["admin".into()])
    );
    Ok(())
}

#[tokio::test]
async fn deletion_is_denial_first_when_audit_acceptance_fails() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = ForwardingLog::new(backend.clone());
    let s = store(backend, audit.clone())?;
    s.put(
        "alice",
        vec!["admin".into()],
        "secret",
        "actor",
        "create",
        Vec::new(),
    )
    .await?;
    audit.fail_accept();
    let event = AuditEvent::new("webuser.deleted")
        .with("user", "alice")
        .with("actor", "actor")
        .for_operation("delete", "commit");
    let release = event.release_ref();
    let batch = s.prepare_delete("alice", &release).await?;
    assert_eq!(
        s.verify("alice", "secret").await?,
        Some(vec!["admin".into()])
    );
    audit
        .stage(AuditIntent::new(event, Vec::new(), None), batch)
        .await?;
    assert!(audit.accept(&release).await.is_err());
    assert!(s.verify("alice", "secret").await?.is_none());
    Ok(())
}

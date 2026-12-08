use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt, Item, MemoryBackend};
use pw_config::{ApplyOutcome, ConfigHandle, ConfigPatch, Root};
use pw_errs::{Error, Result};
use pw_test_support::{required, TestResult};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

const BASE: &str = r#"
version: v1
cluster_name: test-cluster
auth:
  max_join_attempts_per_ip: 10
  cert_ttl: 1h
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  join_token: "config-secret"
pathways:
  enabled: true
  default_backend: mock
  max_total: 100
sso:
  connectors:
    - name: oidc
      issuer: "https://issuer.example"
      client_id: client
      client_secret: oidc-secret
      redirect_uri: "https://proxy/callback"
"#;

fn base() -> TestResult<Root> {
    Ok(Root::from_yaml_str(BASE)?)
}
fn log(backend: &Arc<dyn Backend>) -> Arc<dyn Log> {
    Arc::new(BackendLog::new(backend.clone()))
}
fn patch(path: &str, value: Value) -> ConfigPatch {
    ConfigPatch {
        path: path.into(),
        value,
    }
}

fn digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("{:x}", h.finalize())
}

fn release_key(operation: &str, phase: &str) -> String {
    format!(
        "/audit/releases/{}/{}",
        digest(&[operation]),
        digest(&[phase])
    )
}

/// A real BackendLog remains the authority; this wrapper only drops or delays its response.
struct ForwardingLog {
    inner: BackendLog,
    fail: AtomicU8,
    cancellation: AtomicBool,
    reached: Notify,
    resume: Notify,
}

impl ForwardingLog {
    fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner: BackendLog::new(backend),
            fail: AtomicU8::new(0),
            cancellation: AtomicBool::new(false),
            reached: Notify::new(),
            resume: Notify::new(),
        })
    }
    fn fail_before_once(&self) {
        self.fail.store(1, Ordering::SeqCst);
    }
    fn fail_after_once(&self) {
        self.fail.store(2, Ordering::SeqCst);
    }
    fn pause_before_once(&self) {
        self.fail.store(3, Ordering::SeqCst);
    }
    fn cancel_after_commit(&self) {
        self.cancellation.store(true, Ordering::SeqCst);
    }
    async fn reached_commit(&self) {
        self.reached.notified().await;
    }
    fn resume_commit(&self) {
        self.cancellation.store(false, Ordering::SeqCst);
        self.resume.notify_one();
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
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
        if self
            .fail
            .compare_exchange(3, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.reached.notify_one();
            self.resume.notified().await;
        }
        if self
            .fail
            .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(Error::unavailable("injected before-commit failure"));
        }
        let receipt = self.inner.commit(intent, batch).await?;
        if self
            .fail
            .compare_exchange(2, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(Error::unavailable("injected lost commit response"));
        }
        if self.cancellation.load(Ordering::SeqCst) {
            self.reached.notify_one();
            self.resume.notified().await;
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
async fn losing_live_update_does_not_poison_future_admissions() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let delayed = ForwardingLog::new(backend.clone());
    let loser = ConfigHandle::new(base()?, backend.clone(), delayed.clone()).await?;
    let winner = ConfigHandle::new(base()?, backend.clone(), log(&backend)).await?;
    delayed.pause_before_once();
    let competing_update = async {
        delayed.reached_commit().await;
        winner
            .apply(
                patch("pathways.max_total", serde_json::json!(3)),
                "bob",
                "winner",
                Vec::new(),
            )
            .await?;
        delayed.resume_commit();
        Ok::<(), Error>(())
    };
    let (rejected, competing) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            loser.apply(
                patch("pathways.max_total", serde_json::json!(7)),
                "alice",
                "loser",
                Vec::new()
            ),
            competing_update
        )
    })
    .await?;
    competing?;
    assert!(matches!(rejected, Err(Error::AlreadyExists(_))));
    assert_eq!(
        loser
            .authority_snapshot()
            .await?
            .0
            .pathways
            .as_ref()
            .and_then(|policy| policy.max_total),
        Some(3)
    );
    loser
        .apply(
            patch("pathways.max_total", serde_json::json!(4)),
            "alice",
            "next-update",
            Vec::new(),
        )
        .await?;
    assert_eq!(
        winner
            .authority_snapshot()
            .await?
            .0
            .pathways
            .as_ref()
            .and_then(|policy| policy.max_total),
        Some(4)
    );
    Ok(())
}

async fn staged_handle(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    op: &str,
) -> TestResult<ConfigHandle> {
    let handle = ConfigHandle::new(base()?, backend, audit).await?;
    assert_eq!(
        handle
            .apply(
                patch("proxy.public_addr", serde_json::json!("new.example:443")),
                "alice",
                op,
                Vec::new()
            )
            .await?,
        ApplyOutcome::StagedPendingRestart
    );
    Ok(handle)
}

#[tokio::test]
async fn raw_overlay_rejected_by_restore_and_pending_paths() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = staged_handle(backend.clone(), audit.clone(), "raw-overlay").await?;
    backend
        .put(Item::new(
            "/config/overlay/proxy.public_addr",
            b"not-an-envelope".to_vec(),
        ))
        .await?;
    assert!(matches!(
        ConfigHandle::restore(base()?, backend.clone(), audit.clone()).await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        handle.pending_paths().await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn old_ref_rewrite_rejected_by_restore_and_pending_paths() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = staged_handle(backend.clone(), audit.clone(), "rewrite-overlay").await?;
    let item = backend.get("/config/overlay/proxy.public_addr").await?;
    backend.put(Item::new(item.key, item.value)).await?;
    assert!(matches!(
        ConfigHandle::restore(base()?, backend.clone(), audit.clone()).await,
        Err(Error::AccessDenied(_))
    ));
    assert!(matches!(
        handle.pending_paths().await,
        Err(Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn staged_pending_missing_marker_rejected() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = staged_handle(backend.clone(), audit.clone(), "missing-marker").await?;
    assert_eq!(
        handle.pending_paths().await?,
        vec!["proxy.public_addr".to_string()]
    );
    backend
        .delete(&release_key("missing-marker", "mutation"))
        .await?;
    assert!(matches!(
        ConfigHandle::restore(base()?, backend.clone(), audit.clone()).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        handle.pending_paths().await,
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn cross_backend_constructor_rejected() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();

    let other: Arc<dyn Backend> = MemoryBackend::new();
    assert!(matches!(
        ConfigHandle::new(base()?, backend, log(&other)).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        ConfigHandle::restore(base()?, MemoryBackend::new(), log(&other)).await,
        Err(Error::Unavailable(_))
    ));
    Ok(())
}
#[tokio::test]
async fn bootstrap_audit_failure_prevents_handle() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = ForwardingLog::new(backend.clone());
    audit.fail_before_once();
    assert!(matches!(
        ConfigHandle::new(base()?, backend.clone(), audit.clone()).await,
        Err(Error::Unavailable(_))
    ));
    audit.fail_before_once();
    assert!(matches!(
        ConfigHandle::restore(base()?, backend, audit).await,
        Err(Error::Unavailable(_))
    ));
    Ok(())
}

#[tokio::test]
async fn legitimate_changed_base_after_restart_is_accepted() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    staged_handle(backend.clone(), audit.clone(), "changed-base").await?;
    let mut changed = base()?;
    changed.cluster_name = "renamed-cluster".into();
    let restored = ConfigHandle::restore(changed, backend, audit).await?;
    assert_eq!(restored.snapshot()?.cluster_name, "renamed-cluster");
    Ok(())
}

#[tokio::test]
async fn identical_accepted_live_retry_after_newer_mutation_preserves_newer() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = ConfigHandle::new(base()?, backend, audit).await?;
    handle
        .apply(
            patch("pathways.max_total", serde_json::json!(7)),
            "alice",
            "live-retry",
            Vec::new(),
        )
        .await?;
    handle
        .apply(
            patch("pathways.max_total", serde_json::json!(9)),
            "alice",
            "newer-live",
            Vec::new(),
        )
        .await?;
    assert_eq!(
        handle
            .apply(
                patch("pathways.max_total", serde_json::json!(7)),
                "alice",
                "live-retry",
                Vec::new()
            )
            .await?,
        ApplyOutcome::AppliedLive
    );
    assert_eq!(
        handle
            .snapshot()?
            .pathways
            .as_ref()
            .and_then(|p| p.max_total),
        Some(9)
    );
    Ok(())
}

#[tokio::test]
async fn changed_value_path_actor_same_operation_conflicts() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = ConfigHandle::new(base()?, backend, audit).await?;
    handle
        .apply(
            patch("pathways.max_total", serde_json::json!(7)),
            "alice",
            "bound-op",
            Vec::new(),
        )
        .await?;
    for request in [
        patch("pathways.max_total", serde_json::json!(8)),
        patch("pathways.default_backend", serde_json::json!("other")),
    ] {
        assert!(matches!(
            handle.apply(request, "alice", "bound-op", Vec::new()).await,
            Err(Error::AlreadyExists(_))
        ));
    }
    assert!(matches!(
        handle
            .apply(
                patch("pathways.max_total", serde_json::json!(7)),
                "bob",
                "bound-op",
                Vec::new()
            )
            .await,
        Err(Error::AlreadyExists(_))
    ));
    Ok(())
}

#[tokio::test]
async fn two_concurrent_local_live_changes_both_preserved() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = Arc::new(ConfigHandle::new(base()?, backend, audit).await?);
    let left = {
        let h = handle.clone();
        tokio::spawn(async move {
            h.apply(
                patch("pathways.max_total", serde_json::json!(7)),
                "a",
                "concurrent-a",
                Vec::new(),
            )
            .await
        })
    };
    let right = {
        let h = handle.clone();
        tokio::spawn(async move {
            h.apply(
                patch("auth.cert_ttl", serde_json::json!("2h")),
                "b",
                "concurrent-b",
                Vec::new(),
            )
            .await
        })
    };
    left.await??;
    right.await??;
    let snapshot = handle.snapshot()?;
    assert_eq!(
        snapshot.pathways.as_ref().and_then(|p| p.max_total),
        Some(7)
    );
    assert_eq!(
        snapshot.auth.as_ref().and_then(|a| a.cert_ttl.as_deref()),
        Some("2h")
    );
    Ok(())
}

#[tokio::test]
async fn failed_commit_snapshot_fails_closed_then_same_op_retry_succeeds() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = ForwardingLog::new(backend.clone());
    let handle = ConfigHandle::new(base()?, backend, audit.clone()).await?;
    audit.fail_before_once();
    assert!(matches!(
        handle
            .apply(
                patch("pathways.max_total", serde_json::json!(7)),
                "alice",
                "fail-before",
                Vec::new()
            )
            .await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(handle.snapshot(), Err(Error::Unavailable(_))));
    assert!(matches!(
        handle
            .apply(
                patch("pathways.max_total", serde_json::json!(7)),
                "alice",
                "fail-before",
                Vec::new()
            )
            .await,
        Ok(ApplyOutcome::AppliedLive)
    ));
    assert_eq!(
        handle
            .snapshot()?
            .pathways
            .as_ref()
            .and_then(|p| p.max_total),
        Some(7)
    );
    Ok(())
}

#[tokio::test]
async fn committed_lost_response_and_cancellation_retain_pending_change_without_duplicate_evidence(
) -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = ForwardingLog::new(backend.clone());
    let handle = Arc::new(ConfigHandle::new(base()?, backend.clone(), audit.clone()).await?);
    audit.fail_after_once();
    assert!(matches!(
        handle
            .apply(
                patch("proxy.public_addr", serde_json::json!("lost.example:443")),
                "alice",
                "lost-response",
                Vec::new()
            )
            .await,
        Err(Error::Unavailable(_))
    ));
    let restored = ConfigHandle::restore(base()?, backend.clone(), audit.clone()).await?;
    assert_eq!(
        restored
            .snapshot()?
            .proxy
            .as_ref()
            .map(|p| p.public_addr.as_str()),
        Some("lost.example:443")
    );
    assert_eq!(
        audit.search(Some("config.changed".into()), 0).await?.len(),
        1
    );
    assert_eq!(
        handle
            .apply(
                patch("proxy.public_addr", serde_json::json!("lost.example:443")),
                "alice",
                "lost-response",
                Vec::new()
            )
            .await?,
        ApplyOutcome::StagedPendingRestart
    );
    audit.cancel_after_commit();
    let task = {
        let h = handle.clone();
        tokio::spawn(async move {
            h.apply(
                patch(
                    "proxy.public_addr",
                    serde_json::json!("cancelled.example:443"),
                ),
                "alice",
                "cancelled",
                Vec::new(),
            )
            .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), audit.reached_commit()).await?;
    task.abort();
    assert!(matches!(task.await, Err(error) if error.is_cancelled()));
    audit.resume_commit();
    assert!(matches!(
        handle
            .apply(
                patch(
                    "proxy.public_addr",
                    serde_json::json!("cancelled.example:443")
                ),
                "alice",
                "cancelled",
                Vec::new()
            )
            .await,
        Ok(ApplyOutcome::StagedPendingRestart)
    ));
    let restored = ConfigHandle::restore(base()?, backend, audit.clone()).await?;
    assert_eq!(
        restored
            .snapshot()?
            .proxy
            .as_ref()
            .map(|p| p.public_addr.as_str()),
        Some("cancelled.example:443")
    );
    assert_eq!(
        audit.search(Some("config.changed".into()), 0).await?.len(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn audit_metadata_excludes_plaintext_config_secrets_and_raw_value_digest() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit = log(&backend);
    let handle = ConfigHandle::new(base()?, backend.clone(), audit.clone()).await?;
    handle
        .apply(
            patch("proxy.public_addr", serde_json::json!("safe.example:443")),
            "alice",
            "metadata-op",
            Vec::new(),
        )
        .await?;
    let events = audit.search(Some("config.changed".into()), 0).await?;
    let event = required(events.first().cloned(), "config.changed event")?;
    let encoded = serde_json::to_string(&event)?;
    assert!(!encoded.contains("config-secret"));
    assert!(!encoded.contains("oidc-secret"));
    assert!(!encoded.contains("safe.example:443"));
    assert!(!encoded.contains(&digest(&["safe.example:443"])));
    let descriptor = backend
        .get(&format!(
            "/config/operations/{:x}",
            Sha256::digest(b"metadata-op")
        ))
        .await?;
    assert!(!String::from_utf8_lossy(&descriptor.value).contains("config-secret"));
    Ok(())
}

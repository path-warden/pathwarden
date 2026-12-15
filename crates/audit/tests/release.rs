use async_trait::async_trait;
use pw_audit::{events, AuditEvent, AuditIntent, BackendLog, BufferLog, Log, MetricsLog};
use pw_backend::{
    Backend, BackendWatermark, Batch, BatchReceipt, ChangeCursor, Condition, Item, MemoryBackend,
    PositionedWatch,
};
use pw_test_support::{required, TestResult};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn state_batch(operation_id: &str, key: &str, value: &str) -> Batch {
    Batch {
        operation_id: operation_id.into(),
        checks: vec![Condition::Absent { key: key.into() }],
        writes: vec![pw_backend::Mutation::Put(Item::new(
            key,
            value.as_bytes().to_vec(),
        ))],
    }
}
fn intent(operation: &str, phase: &str, expiry: Option<SystemTime>) -> AuditIntent {
    AuditIntent::new(
        AuditEvent::new(events::PATHWAY_CREATED).for_operation(operation, phase),
        vec![],
        expiry,
    )
}
async fn denied<T>(result: pw_errs::Result<T>) -> TestResult {
    assert!(result.is_err(), "operation unexpectedly succeeded");
    Ok(())
}

#[tokio::test]
async fn sqlite_submillisecond_expiry_releases_and_retries_without_changing_identity() -> TestResult
{
    let backend = pw_backend_sqlite::SqliteBackend::memory().await?;
    let log = BackendLog::new(backend.clone());
    let expiry = UNIX_EPOCH
        + Duration::from_secs(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 60)
        + Duration::from_nanos(123_456_789);
    let original = intent("sqlite-expiry", "grant", Some(expiry));
    let batch = state_batch("sqlite-expiry-state", "/state/grant", "usable");
    let receipt = log.commit(original.clone(), batch.clone()).await?;
    assert_eq!(log.check_release(&original.release_ref()).await?, receipt);
    let reader = BackendLog::new(backend.clone());
    assert_eq!(
        reader.commit(original.clone(), batch.clone()).await?,
        receipt
    );
    assert_eq!(backend.get("/state/grant").await?.value, b"usable");

    // Storage precision must not collapse distinct immutable operation requests.
    let changed = AuditIntent {
        expires: Some(expiry + Duration::from_nanos(1)),
        ..original
    };
    assert!(matches!(
        reader.commit(changed, batch).await,
        Err(pw_errs::Error::AlreadyExists(_))
    ));
    backend.close().await?;
    Ok(())
}

#[tokio::test]
async fn stage_is_pending_until_accept_then_reader_observes_stamped_release() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let release = intent("stage-grant", "grant", None).release_ref();
    let staged = log
        .stage(
            intent("stage-grant", "grant", None),
            state_batch("stage-state", "/state/grant", "usable"),
        )
        .await?;
    let state = backend.get("/state/grant").await?;
    assert_eq!(staged.commit_revision, state.revision);
    denied(log.check_release(&release).await).await?;
    assert!(log
        .search(Some(events::PATHWAY_CREATED.into()), 0)
        .await?
        .is_empty());
    let receipt = log.accept(&release).await?;
    assert_eq!(receipt.committed_revision, state.revision);
    let reader = BackendLog::new(backend);
    assert_eq!(reader.check_release(&release).await?, receipt);
    let event = required(
        reader
            .search(Some(events::PATHWAY_CREATED.into()), 0)
            .await?
            .first()
            .cloned(),
        "accepted event",
    )?;
    assert_eq!(
        event.committed_revision.as_deref(),
        Some(receipt.committed_revision.as_str())
    );
    Ok(())
}

#[tokio::test]
async fn staged_self_written_authority_binding_accepts_but_interference_denies() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let authority = backend
        .put(Item::new("/authority/generation", b"one".to_vec()))
        .await?;

    let self_written = AuditIntent::new(
        AuditEvent::new(events::PATHWAY_CREATED).for_operation("self-written-generation", "grant"),
        vec![Condition::Revision {
            key: authority.key.clone(),
            revision: authority.revision.clone(),
        }],
        None,
    );
    let batch = Batch {
        operation_id: "self-written-generation-state".into(),
        checks: vec![Condition::Revision {
            key: authority.key.clone(),
            revision: authority.revision.clone(),
        }],
        writes: vec![pw_backend::Mutation::Put(Item::new(
            "/authority/generation",
            b"two".to_vec(),
        ))],
    };
    let release = self_written.release_ref();
    log.stage(self_written, batch).await?;
    log.accept(&release).await?;

    let authority = backend.get("/authority/generation").await?;
    let interfered = AuditIntent::new(
        AuditEvent::new(events::PATHWAY_CREATED).for_operation("interfered-generation", "grant"),
        vec![Condition::Revision {
            key: authority.key.clone(),
            revision: authority.revision.clone(),
        }],
        None,
    );
    let batch = Batch {
        operation_id: "interfered-generation-state".into(),
        checks: vec![Condition::Revision {
            key: authority.key.clone(),
            revision: authority.revision.clone(),
        }],
        writes: vec![pw_backend::Mutation::Put(Item::new(
            "/state/grant",
            b"usable".to_vec(),
        ))],
    };
    let release = interfered.release_ref();
    log.stage(interfered, batch).await?;
    backend
        .put(Item::new("/authority/generation", b"three".to_vec()))
        .await?;
    denied(log.accept(&release).await).await?;
    Ok(())
}

#[tokio::test]
async fn replacing_staged_state_before_accept_denies_and_has_no_success_event() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let release = intent("replace-stage", "grant", None).release_ref();
    log.stage(
        intent("replace-stage", "grant", None),
        state_batch("replace-state", "/state/grant", "one"),
    )
    .await?;
    let current = backend.get("/state/grant").await?;
    backend
        .put(Item::new("/state/grant", b"two".to_vec()))
        .await?;
    assert_ne!(
        current.revision,
        backend.get("/state/grant").await?.revision
    );
    denied(log.accept(&release).await).await?;
    assert!(log.search(None, 0).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn changed_authority_revision_denies_accept_and_retains_recovery_intent() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    backend
        .put(Item::new("/authority/rev", b"a".to_vec()))
        .await?;
    let authority = backend.get("/authority/rev").await?;
    let release = AuditIntent::new(
        AuditEvent::new("grant").for_operation("authority-change", "grant"),
        vec![Condition::Revision {
            key: authority.key.clone(),
            revision: authority.revision.clone(),
        }],
        None,
    )
    .release_ref();
    log.stage(
        AuditIntent::new(
            AuditEvent::new("grant").for_operation("authority-change", "grant"),
            vec![Condition::Revision {
                key: authority.key.clone(),
                revision: authority.revision,
            }],
            None,
        ),
        state_batch("authority-state", "/state/grant", "yes"),
    )
    .await?;
    backend
        .put(Item::new("/authority/rev", b"b".to_vec()))
        .await?;
    denied(log.accept(&release).await).await?;
    assert_eq!(
        backend
            .get_range("/audit/intents/", "/audit/intents0", 0)
            .await?
            .len(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn expired_intent_remains_pending_but_cannot_be_accepted_or_released() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend);
    let expiry = SystemTime::now() + Duration::from_millis(20);
    let release = intent("expires", "grant", Some(expiry)).release_ref();
    log.stage(
        intent("expires", "grant", Some(expiry)),
        state_batch("expires-state", "/state/grant", "pending"),
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(40)).await;
    denied(log.accept(&release).await).await?;
    denied(log.check_release(&release).await).await?;
    Ok(())
}

struct FailFinal {
    inner: Arc<dyn Backend>,
    fail: AtomicBool,
    lose_reply: bool,
}
#[async_trait]
impl Backend for FailFinal {
    async fn create(&self, x: Item) -> pw_errs::Result<Item> {
        self.inner.create(x).await
    }
    async fn put(&self, x: Item) -> pw_errs::Result<Item> {
        self.inner.put(x).await
    }
    async fn get(&self, x: &str) -> pw_errs::Result<Item> {
        self.inner.get(x).await
    }
    async fn delete(&self, x: &str) -> pw_errs::Result<()> {
        self.inner.delete(x).await
    }
    async fn delete_range(&self, a: &str, b: &str) -> pw_errs::Result<()> {
        self.inner.delete_range(a, b).await
    }
    async fn get_range(&self, a: &str, b: &str, n: usize) -> pw_errs::Result<Vec<Item>> {
        self.inner.get_range(a, b, n).await
    }
    async fn compare_and_swap(&self, a: Item, b: Item) -> pw_errs::Result<Item> {
        self.inner.compare_and_swap(a, b).await
    }
    async fn subscribe_after(
        &self,
        p: &str,
        c: Option<ChangeCursor>,
    ) -> pw_errs::Result<PositionedWatch> {
        self.inner.subscribe_after(p, c).await
    }
    async fn conditional_batch(&self, batch: Batch) -> pw_errs::Result<BatchReceipt> {
        if !batch.operation_id.starts_with("audit:prepare:")
            && self.fail.swap(false, Ordering::SeqCst)
        {
            if self.lose_reply {
                self.inner.conditional_batch(batch).await?;
            }
            return Err(pw_errs::Error::unavailable(
                "injected final transaction failure",
            ));
        }
        self.inner.conditional_batch(batch).await
    }
    async fn watermark(&self, checks: &[Condition]) -> pw_errs::Result<BackendWatermark> {
        self.inner.watermark(checks).await
    }
    async fn close(&self) -> pw_errs::Result<()> {
        self.inner.close().await
    }
}

#[tokio::test]
async fn failed_final_commit_keeps_intent_and_retry_is_exactly_idempotent() -> TestResult {
    let backend = MemoryBackend::new();
    let failing: Arc<dyn Backend> = Arc::new(FailFinal {
        inner: backend.clone(),
        fail: AtomicBool::new(true),
        lose_reply: false,
    });
    let log = BackendLog::new(failing);
    let proposed = intent("retry-commit", "grant", None);
    let release = proposed.release_ref();
    let batch = state_batch("retry-state", "/state/grant", "yes");
    denied(log.commit(proposed.clone(), batch.clone()).await).await?;
    assert!(backend.get("/state/grant").await.is_err());
    assert!(log.search(None, 0).await?.is_empty());
    assert_eq!(
        backend
            .get_range("/audit/intents/", "/audit/intents0", 0)
            .await?
            .len(),
        1
    );
    let receipt = log.commit(proposed.clone(), batch.clone()).await?;
    assert_eq!(
        backend.get("/state/grant").await?.revision,
        receipt.committed_revision
    );
    assert_eq!(log.search(None, 0).await?.len(), 1);
    let mut timestamp_changed = proposed.clone();
    timestamp_changed.event.time = UNIX_EPOCH + Duration::from_secs(99);
    assert_eq!(log.commit(timestamp_changed, batch.clone()).await?, receipt);
    assert_eq!(log.commit(proposed, batch).await?, receipt);
    let changed = state_batch("retry-state", "/state/grant", "different");
    denied(
        log.commit(intent("retry-commit", "grant", None), changed)
            .await,
    )
    .await?;
    assert_eq!(log.check_release(&release).await?, receipt);
    Ok(())
}

#[tokio::test]
async fn lost_commit_reply_recovers_the_durable_receipt_without_duplicate_event() -> TestResult {
    let backend = MemoryBackend::new();
    let failing: Arc<dyn Backend> = Arc::new(FailFinal {
        inner: backend.clone(),
        fail: AtomicBool::new(true),
        lose_reply: true,
    });
    let log = BackendLog::new(failing);
    let proposed = intent("lost-commit-reply", "grant", None);
    let batch = state_batch("lost-reply-state", "/state/grant", "yes");
    let first = log.commit(proposed.clone(), batch.clone()).await;
    let reopened = BackendLog::new(backend.clone());
    let receipt = reopened.commit(proposed.clone(), batch).await?;
    if let Ok(first) = first {
        assert_eq!(first, receipt);
    }
    assert_eq!(
        backend.get("/state/grant").await?.revision,
        receipt.committed_revision
    );
    assert_eq!(
        reopened.check_release(&proposed.release_ref()).await?,
        receipt
    );
    assert_eq!(reopened.search(None, 0).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn standalone_emit_and_forged_pending_marker_never_authorize_release() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let event = AuditEvent::new("session.result").for_operation("standalone", "result");
    let release = event.release_ref();
    log.emit(event).await?;
    denied(log.check_release(&release).await).await?;
    let forged = intent("forged", "grant", None);
    let forged_ref = forged.release_ref();
    log.stage(forged, state_batch("forged-state", "/state/grant", "yes"))
        .await?;
    let mut marker = required(
        backend
            .get_range("/audit/releases/", "/audit/releases0", 1)
            .await?
            .pop(),
        "pending marker",
    )?;
    let mut json: serde_json::Value = serde_json::from_slice(&marker.value)?;
    json["accepted"] = serde_json::Value::Bool(true);
    json["release_authorized"] = serde_json::Value::Bool(true);
    marker.value = serde_json::to_vec(&json)?;
    backend.put(marker).await?;
    denied(log.check_release(&forged_ref).await).await?;
    Ok(())
}

#[tokio::test]
async fn identical_timestamp_concurrent_handles_preserve_both_and_retry_one_event() -> TestResult {
    let backend = MemoryBackend::new();
    let a = BackendLog::new(backend.clone());
    let b = BackendLog::new(backend.clone());
    let fixed = UNIX_EPOCH + Duration::from_secs(1234);
    let event = AuditEvent::new("concurrent").for_operation("same-op", "phase");
    let event = AuditEvent {
        time: fixed,
        ..event
    };
    let (ra, rb) = tokio::join!(a.emit(event.clone()), b.emit(event.clone()));
    assert_eq!(ra?, rb?);
    let unique = AuditEvent {
        time: fixed,
        ..AuditEvent::new("concurrent").for_operation("other-op", "phase")
    };
    a.emit(unique).await?;
    assert_eq!(a.search(None, 0).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn independent_authorities_elect_unique_events_and_recover_each_prior_receipt() -> TestResult
{
    let a = BackendLog::new(MemoryBackend::new());
    let b = BackendLog::new(MemoryBackend::new());
    let event = || AuditEvent::new("authority.bootstrap").for_operation("bootstrap", "outcome");
    let left = a.emit(event()).await?;
    let right = b.emit(event()).await?;
    assert_ne!(left.event_id, right.event_id);
    assert_eq!(a.emit(event()).await?, left);
    assert_eq!(b.emit(event()).await?, right);
    assert_eq!(a.search(None, 0).await?.len(), 1);
    assert_eq!(b.search(None, 0).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn serde_rejects_secret_and_oversized_emit_writes_nothing() -> TestResult {
    let event = AuditEvent::new("safe").with("secret", "do-not-store");
    let wire = serde_json::to_vec(&event)?;
    assert!(serde_json::from_slice::<AuditEvent>(&wire).is_err());
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend);
    let huge = AuditEvent::new("huge").with("value", "x".repeat(1024 * 1024));
    assert!(log.emit(huge).await.is_err());
    assert!(log.search(None, 0).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn byte_counters_are_metadata_but_payloads_and_secrets_remain_rejected() -> TestResult {
    let log = BackendLog::new(MemoryBackend::new());
    for (key, value) in [
        ("size_bytes", "5"),
        ("bytes_read", "0"),
        ("bytes", "18446744073709551615"),
    ] {
        log.emit(AuditEvent::new("counter").with(key, value))
            .await?;
    }
    for (key, value) in [
        ("size_bytes", "session-output"),
        ("size_bytes", "18446744073709551616"),
        ("bytes", "raw-output"),
        ("password_bytes", "42"),
        ("private_key_bytes", "42"),
        ("body_bytes", "42"),
    ] {
        let event = AuditEvent::new("rejected").with(key, value);
        assert!(serde_json::from_slice::<AuditEvent>(&serde_json::to_vec(&event)?).is_err());
        assert!(log.emit(event).await.is_err());
    }
    assert_eq!(log.search(None, 0).await?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn baseline_buffer_metrics_and_durable_range_behavior() -> TestResult {
    let buffer = BufferLog::new(2);
    buffer.emit(AuditEvent::new("a")).await?;
    buffer.emit(AuditEvent::new("b")).await?;
    buffer.emit(AuditEvent::new("c")).await?;
    let all = buffer.search(None, 0).await?;
    assert_eq!(buffer.search(Some("c".into()), 0).await?.len(), 1);
    let bounded = BufferLog::new(0);
    bounded.emit(AuditEvent::new("bounded")).await?;
    assert_eq!(bounded.search(None, 0).await?.len(), 1);
    assert!(
        all.iter().any(|e| e.kind == events::BUFFER_OVERFLOW)
            && all.iter().any(|e| e.kind == "c")
            && !all.iter().any(|e| e.kind == "a")
    );
    let inner: Arc<dyn Log> = Arc::new(BackendLog::new(MemoryBackend::new()));
    let metrics = Arc::new(pw_metrics::Metrics::new());
    let counted = MetricsLog::new(inner, metrics.clone());
    counted.emit(AuditEvent::new(events::CERT_ISSUED)).await?;
    counted.emit(AuditEvent::new(events::AUTH_FAILURE)).await?;
    counted
        .emit(AuditEvent::new(events::PATHWAY_CREATED))
        .await?;
    assert_eq!(
        (
            metrics.certs_issued(),
            metrics.auth_failures(),
            metrics.pathways_created()
        ),
        (1, 1, 1)
    );
    counted.emit(AuditEvent::new("okta.assignment.readback_unavailable").with("subject", "fixture-subject")).await?;
    counted.emit(AuditEvent::new("okta.assignment.revoke_intent")).await?;
    let pending = pw_metrics::MetricsSnapshot::assemble(&metrics, &[], &[], &[], 0);
    assert_eq!(pending.okta_delivery_failures, 1);
    assert_eq!(pending.okta_assignments_drained, 0);
    counted.emit(AuditEvent::new("okta.assignment.drained")).await?;
    let text = pw_metrics::MetricsSnapshot::assemble(&metrics, &[], &[], &[], 0).to_prometheus();
    assert!(text.contains("\npathwarden_okta_assignments_drained_total 1\n"));
    assert!(!text.contains("fixture-subject"));
    let backend = MemoryBackend::new();
    let durable = BackendLog::new(backend.clone());
    let first = AuditEvent {
        time: UNIX_EPOCH + Duration::from_secs(1),
        ..AuditEvent::new("range")
    };
    let second = AuditEvent {
        time: UNIX_EPOCH + Duration::from_secs(2),
        ..AuditEvent::new("range")
    };
    durable.emit(first).await?;
    durable.emit(second).await?;
    let reopened = BackendLog::new(backend);
    assert_eq!(reopened.search(Some("range".into()), 0).await?.len(), 2);
    let page = reopened.search_range(0, 10_000, None, 1).await?;
    let cursor = required(page.first().map(AuditEvent::cursor), "range cursor")?;
    assert_eq!(
        reopened
            .search_range(0, 10_000, Some(&cursor), 1)
            .await?
            .len(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn accepted_scope_is_immutable_and_survives_reopen() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let scope = "a".repeat(64);
    let mut proposed = intent("scoped-runtime", "provision", None);
    proposed
        .event
        .fields
        .insert("scope_hash".into(), scope.clone());
    let batch = state_batch("scoped-runtime-state", "/state/runtime", "pending");
    let receipt = log.commit(proposed.clone(), batch.clone()).await?;
    assert_eq!(receipt.scope_hash.as_deref(), Some(scope.as_str()));
    let reopened = BackendLog::new(backend);
    assert_eq!(
        reopened.check_release(&proposed.release_ref()).await?,
        receipt
    );
    assert_eq!(
        reopened.commit(proposed.clone(), batch.clone()).await?,
        receipt
    );
    proposed
        .event
        .fields
        .insert("scope_hash".into(), "b".repeat(64));
    assert!(matches!(
        reopened.commit(proposed, batch).await,
        Err(pw_errs::Error::AlreadyExists(_))
    ));
    Ok(())
}

#[tokio::test]
async fn committed_state_proof_is_not_a_live_release() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let mut switch = intent(
        "rotation",
        "switch",
        Some(SystemTime::now() + Duration::from_secs(30)),
    );
    let scope = "a".repeat(64);
    switch
        .event
        .fields
        .insert("scope_hash".into(), scope.clone());
    let release = switch.release_ref();
    let receipt = log
        .commit(switch, state_batch("rotate", "/manifest", "generation-2"))
        .await?;
    let guards = backend
        .get_range("/audit/guards/", "/audit/guards0", 0)
        .await?;
    let [guard] = guards.as_slice() else {
        return Err("expected one switch guard".into());
    };
    backend.delete(&guard.key).await?;
    assert!(log.check_release(&release).await.is_err());
    log.verify_committed_state(&release, &receipt.committed_revision, &scope)
        .await?;
    assert!(log
        .verify_committed_state(&release, "another-revision", &scope)
        .await
        .is_err());
    assert!(log
        .verify_committed_state(&release, &receipt.committed_revision, "other")
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn diagnostic_capacity_cannot_exceed_hard_event_limit() -> TestResult {
    let log = BufferLog::new(usize::MAX);
    for index in 0..1025 {
        log.emit(AuditEvent::new("bounded").with("index", index.to_string()))
            .await?;
    }
    let events = log.search(None, usize::MAX).await?;
    assert_eq!(events.len(), 1024);
    assert!(events
        .iter()
        .any(|event| event.kind == events::BUFFER_OVERFLOW));
    assert!(events.iter().any(|event| event
        .fields
        .get("index")
        .is_some_and(|index| index == "1024")));
    Ok(())
}

#[tokio::test]
async fn one_operation_can_commit_and_stage_distinct_phases() -> TestResult {
    let backend = MemoryBackend::new();
    let log = BackendLog::new(backend.clone());
    let operation = "multi-phase";
    let effect = intent(operation, "effect", None);
    let effect_batch = state_batch(operation, "/state/effect", "authorized");
    let first = log.commit(effect.clone(), effect_batch.clone()).await?;
    let outcome = intent(operation, "outcome", None);
    let second = log
        .commit(
            outcome.clone(),
            state_batch(operation, "/state/result", "ready"),
        )
        .await?;
    assert_ne!(first.committed_revision, second.committed_revision);
    let denial = intent(operation, "denial", None);
    let mut denial_batch = state_batch(operation, "/state/result", "denied");
    denial_batch.checks = vec![Condition::Revision {
        key: "/state/result".into(),
        revision: backend.get("/state/result").await?.revision,
    }];
    log.stage(denial.clone(), denial_batch).await?;
    let third = log.accept(&denial.release_ref()).await?;
    assert_eq!(log.commit(effect, effect_batch).await?, first);
    assert_eq!(log.check_release(&outcome.release_ref()).await?, second);
    assert_eq!(log.check_release(&denial.release_ref()).await?, third);
    assert_eq!(backend.get("/state/result").await?.value, b"denied");
    assert_eq!(log.search(None, 0).await?.len(), 3);
    Ok(())
}

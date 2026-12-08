use async_trait::async_trait;
use pw_backend::authority::{AuthorityStatus, AuthorityTask, AuthorityWatch, CacheState};
use pw_backend::{
    Backend, BackendWatermark, Batch, BatchReceipt, ChangeCursor, Condition, Item, MemoryBackend,
    PositionedWatch,
};
use pw_errs::{Error, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::sync::{oneshot, Notify};
use tokio::time::{advance, Instant};

async fn open_watch(
    backend: Arc<dyn Backend>,
    status: AuthorityStatus,
    checks: Vec<Condition>,
) -> Result<(AuthorityWatch, pw_backend::Snapshot)> {
    AuthorityWatch::open(backend, "/authority/", status, checks).await
}

async fn ready_watch(
    backend: Arc<MemoryBackend>,
    status: AuthorityStatus,
) -> Result<(AuthorityWatch, AuthorityStatus)> {
    let (mut watch, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    watch.applied()?;
    advance(std::time::Duration::from_secs(1)).await;
    backend
        .put(Item::new("/authority/key", b"one".to_vec()))
        .await?;
    let _ = watch.next().await?;
    watch.applied()?;
    assert!(matches!(status.state(), CacheState::Consistent { .. }));
    Ok((watch, status))
}

#[tokio::test(start_paused = true)]
async fn snapshot_and_change_do_not_authorize_before_application_and_fresh_watermark() -> Result<()>
{
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (mut watch, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    assert!(status.lease().is_err());
    assert!(watch.next().await.is_err());
    assert!(status.lease().is_err());

    drop(watch);
    let (mut watch, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    watch.applied()?;
    assert!(
        status.lease().is_err(),
        "application without a fresh watermark cannot authorize"
    );
    backend
        .put(Item::new("/authority/key", b"one".to_vec()))
        .await?;
    let _ = watch.next().await?;
    assert!(
        status.lease().is_err(),
        "the change covering the watermark is not applied yet"
    );
    watch.applied()?;
    let lease = status.lease()?;
    lease.check()?;
    backend
        .put(Item::new("/authority/key-2", b"two".to_vec()))
        .await?;
    let _ = watch.next().await?;
    assert!(
        watch.next().await.is_err(),
        "advancing past unapplied authority must fail closed"
    );
    assert!(
        lease.check().is_err(),
        "an ordering failure must invalidate existing leases"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn excluded_progress_does_not_refresh_backend_freshness() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch, status) = ready_watch(backend.clone(), status).await?;
    let lease = status.lease()?;

    advance(std::time::Duration::from_secs(2)).await;
    backend
        .put(Item::new("/other/key", b"excluded".to_vec()))
        .await?;
    let task = tokio::spawn(async move {
        let mut watch = watch;
        watch.next().await
    });
    tokio::task::yield_now().await;
    assert!(lease.check().is_ok());
    advance(std::time::Duration::from_millis(100)).await;
    tokio::task::yield_now().await;
    assert!(lease.check().is_ok());
    task.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unchanged_real_round_trips_keep_watch_ready() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch, status) = ready_watch(backend.clone(), status).await?;
    let lease = status.lease()?;
    let monitor = tokio::spawn(async move {
        let mut watch = watch;
        loop {
            match watch.next().await {
                Ok(_) => watch.applied()?,
                Err(error) => return Err::<(), _>(error),
            }
        }
    });
    for value in 0..4 {
        advance(std::time::Duration::from_secs(1)).await;
        backend
            .put(Item::new("/authority/key", value.to_string().into_bytes()))
            .await?;
        tokio::task::yield_now().await;
        assert!(lease.check().is_ok());
        assert!(matches!(status.state(), CacheState::Consistent { .. }));
    }
    monitor.abort();
    Ok(())
}

#[derive(Clone, Copy)]
enum WatermarkFault {
    Fail,
    Stall,
    Stale,
    Generation,
}

struct FaultBackend {
    inner: Arc<MemoryBackend>,
    fault: WatermarkFault,
    gate: Arc<Notify>,
    armed: AtomicBool,
}

impl FaultBackend {
    fn new(inner: Arc<MemoryBackend>, fault: WatermarkFault) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fault,
            gate: Arc::new(Notify::new()),
            armed: AtomicBool::new(true),
        })
    }
    fn healthy_then_stall(inner: Arc<MemoryBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fault: WatermarkFault::Stall,
            gate: Arc::new(Notify::new()),
            armed: AtomicBool::new(false),
        })
    }
    fn arm(&self) {
        self.armed.store(true, Ordering::Release);
    }
}

#[async_trait]
impl Backend for FaultBackend {
    async fn create(&self, x: Item) -> Result<Item> {
        self.inner.create(x).await
    }
    async fn put(&self, x: Item) -> Result<Item> {
        self.inner.put(x).await
    }
    async fn get(&self, x: &str) -> Result<Item> {
        self.inner.get(x).await
    }
    async fn delete(&self, x: &str) -> Result<()> {
        self.inner.delete(x).await
    }
    async fn delete_range(&self, a: &str, b: &str) -> Result<()> {
        self.inner.delete_range(a, b).await
    }
    async fn get_range(&self, a: &str, b: &str, n: usize) -> Result<Vec<Item>> {
        self.inner.get_range(a, b, n).await
    }
    async fn compare_and_swap(&self, a: Item, b: Item) -> Result<Item> {
        self.inner.compare_and_swap(a, b).await
    }
    async fn subscribe_after(&self, p: &str, c: Option<ChangeCursor>) -> Result<PositionedWatch> {
        self.inner.subscribe_after(p, c).await
    }
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
        self.inner.conditional_batch(batch).await
    }
    async fn watermark(&self, checks: &[Condition]) -> Result<BackendWatermark> {
        if !self.armed.load(Ordering::Acquire) {
            return self.inner.watermark(checks).await;
        }
        match self.fault {
            WatermarkFault::Fail => Err(Error::unavailable("injected watermark failure")),
            WatermarkFault::Stall => {
                self.gate.notified().await;
                Err(Error::unavailable("injected watermark stall released"))
            }
            WatermarkFault::Stale => {
                let mut w = self.inner.watermark(checks).await?;
                w.observed_at = Instant::now() - std::time::Duration::from_secs(4);
                Ok(w)
            }
            WatermarkFault::Generation => {
                let mut w = self.inner.watermark(checks).await?;
                let (_, seq) = w.cursor.backend_parts();
                w.cursor = ChangeCursor::from_backend_parts(uuid::Uuid::new_v4(), seq);
                Ok(w)
            }
        }
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_watermark_is_retried_before_the_next_heartbeat() -> Result<()> {
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    let backend = FaultBackend::new(MemoryBackend::new(), WatermarkFault::Stall);
    let status = AuthorityStatus::default();
    let (mut watch, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    watch.applied()?;
    advance(std::time::Duration::from_millis(1)).await;
    {
        let next = watch.next();
        tokio::pin!(next);
        assert!(poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx))).await.is_pending());
    }
    backend.armed.store(false, Ordering::Release);
    tokio::time::timeout(
        pw_backend::authority::HEARTBEAT_INTERVAL / 2,
        async {
            tokio::select! {
                result = watch.next() => {
                    result?;
                    Err(Error::internal("unexpected change in idle authority"))
                }
                result = status.wait_ready() => {
                    result?.check()
                }
            }
        },
    )
    .await
    .map_err(|_| Error::internal("cancelled freshness check waited for another heartbeat"))??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn failed_stale_and_generation_watermarks_fail_closed() -> Result<()> {
    for fault in [
        WatermarkFault::Fail,
        WatermarkFault::Stale,
        WatermarkFault::Generation,
    ] {
        let memory = MemoryBackend::new();
        let backend = FaultBackend::new(memory, fault);
        let status = AuthorityStatus::default();
        let (mut watch, _) = open_watch(backend, status.clone(), Vec::new()).await?;
        watch.applied()?;
        advance(std::time::Duration::from_secs(1)).await;
        assert!(watch.next().await.is_err());
        assert!(matches!(status.state(), CacheState::Invalid { .. }));
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stalled_watermark_fails_at_three_second_bound() -> Result<()> {
    let memory = MemoryBackend::new();
    let backend = FaultBackend::new(memory, WatermarkFault::Stall);
    let status = AuthorityStatus::default();
    let (mut watch, _) = open_watch(backend, status.clone(), Vec::new()).await?;
    watch.applied()?;
    advance(std::time::Duration::from_secs(1)).await;
    let task = tokio::spawn(async move { watch.next().await });
    advance(std::time::Duration::from_secs(3)).await;
    assert!(task.await.map_err(|_| Error::unavailable("join"))?.is_err());
    assert!(matches!(status.state(), CacheState::Invalid { .. }));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn heartbeat_predicates_fence_changed_authority() -> Result<()> {
    let backend = MemoryBackend::new();
    let original = backend
        .put(Item::new("/authority/revision", b"v1".to_vec()))
        .await?;
    let status = AuthorityStatus::default();
    let (mut watch, _) = open_watch(
        backend.clone(),
        status.clone(),
        vec![Condition::Revision {
            key: original.key.clone(),
            revision: original.revision.clone(),
        }],
    )
    .await?;
    watch.applied()?;
    advance(std::time::Duration::from_secs(1)).await;
    backend
        .put(Item::new("/authority/revision", b"v2".to_vec()))
        .await?;
    advance(std::time::Duration::from_secs(1)).await;
    assert!(watch.next().await.is_err());
    assert!(matches!(status.state(), CacheState::Invalid { .. }));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn dropped_watch_and_lost_stream_cancel_leases() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch, status) = ready_watch(backend.clone(), status).await?;
    let lease = status.lease()?;
    drop(watch);
    assert!(lease.check().is_err());
    assert!(matches!(status.state(), CacheState::Invalid { .. }));
    backend.close().await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reset_cancels_old_lease_and_old_owner_cannot_touch_successor() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch1, status) = ready_watch(backend.clone(), status).await?;
    let old = status.lease()?;
    let (watch2, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    assert!(old.check().is_err());
    drop(watch1);
    assert!(matches!(status.state(), CacheState::Recovering));
    drop(watch2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn guard_cancels_blocked_admission_independently_of_watch_polling() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch, status) = ready_watch(backend, status).await?;
    let lease = status.lease()?;
    let (tx, rx) = oneshot::channel::<()>();
    let admission = tokio::spawn(async move {
        lease
            .guard(async {
                let _ = rx.await;
                Ok::<_, Error>(())
            })
            .await
    });
    advance(std::time::Duration::from_secs(3)).await;
    assert!(admission
        .await
        .map_err(|_| Error::unavailable("join"))?
        .is_err());
    drop(tx);
    drop(watch);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn wait_ready_enrolls_before_first_admission_check() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (mut watch, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    watch.applied()?;
    advance(std::time::Duration::from_secs(1)).await;
    let waiting = tokio::spawn({
        let status = status.clone();
        async move { status.wait_ready().await }
    });
    backend
        .put(Item::new("/authority/key", b"one".to_vec()))
        .await?;
    let _ = watch.next().await?;
    watch.applied()?;
    advance(std::time::Duration::from_secs(1)).await;
    assert!(waiting
        .await
        .map_err(|_| Error::unavailable("join"))?
        .is_ok());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn admission_checks_fence_real_conditional_batch_and_any_dependency_loss() -> Result<()> {
    let backend = MemoryBackend::new();
    let status_a = AuthorityStatus::default();
    let (_watch_a, status_a) = ready_watch(backend.clone(), status_a).await?;
    let lease_a = status_a.lease()?;
    let status_b = AuthorityStatus::default();
    let (watch_b, status_b) = ready_watch(backend.clone(), status_b).await?;
    let lease_b = status_b.lease()?;

    let mut checks = pw_backend::authority::AdmissionChecks::new(
        vec![Condition::Absent {
            key: "/admission/once".into(),
        }],
        lease_a,
    );
    checks.extend(pw_backend::authority::AdmissionChecks::new(
        Vec::new(),
        lease_b,
    ));
    assert_eq!(checks.conditions().len(), 1);
    checks.add_conditions(vec![Condition::Absent {
        key: "/admission/second".into(),
    }]);
    checks.check()?;
    let commit_backend = backend.clone();
    let receipt = checks
        .commit(|conditions| async move {
            commit_backend
                .conditional_batch(Batch {
                    operation_id: "admission-real-batch".into(),
                    checks: conditions,
                    writes: vec![pw_backend::Mutation::Put(Item::new(
                        "/admission/once",
                        b"committed".to_vec(),
                    ))],
                })
                .await
        })
        .await?;
    assert_eq!(receipt.operation_id, "admission-real-batch");
    assert!(backend.get("/admission/once").await.is_ok());

    let status_c = AuthorityStatus::default();
    let (watch_c, status_c) = ready_watch(backend.clone(), status_c).await?;
    let lease_c = status_c.lease()?;
    let status_d = AuthorityStatus::default();
    let (watch_d, status_d) = ready_watch(backend.clone(), status_d).await?;
    let lease_d = status_d.lease()?;
    let mut dependent = pw_backend::authority::AdmissionChecks::new(Vec::new(), lease_c);
    dependent.extend(pw_backend::authority::AdmissionChecks::new(
        Vec::new(),
        lease_d,
    ));
    drop(watch_c);
    assert!(dependent.check().is_err());
    let rejected_backend = backend.clone();
    assert!(dependent
        .commit(|conditions| async move {
            rejected_backend
                .conditional_batch(Batch {
                    operation_id: "must-not-run".into(),
                    checks: conditions,
                    writes: Vec::new(),
                })
                .await
        })
        .await
        .is_err());
    drop(watch_b);
    drop(watch_d);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn excluded_progress_cannot_refresh_after_watermark_fault_arms() -> Result<()> {
    let memory = MemoryBackend::new();
    let backend = FaultBackend::healthy_then_stall(memory.clone());
    let status = AuthorityStatus::default();
    let (mut watch, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    watch.applied()?;
    memory
        .put(Item::new("/authority/key", b"one".to_vec()))
        .await?;
    let _ = watch.next().await?;
    watch.applied()?;
    let lease = status.lease()?;
    memory
        .put(Item::new("/excluded/key", b"x".to_vec()))
        .await?;
    backend.arm();
    let task = tokio::spawn(async move { watch.next().await });
    tokio::task::yield_now().await;
    advance(std::time::Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(lease.check().is_err());
    assert!(task.await.map_err(|_| Error::unavailable("join"))?.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn live_stream_loss_cancels_lease() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch, status) = ready_watch(backend.clone(), status).await?;
    let lease = status.lease()?;
    let task = tokio::spawn(async move {
        let mut watch = watch;
        watch.next().await
    });
    backend.close().await?;
    assert!(task.await.map_err(|_| Error::unavailable("join"))?.is_err());
    assert!(lease.check().is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn successor_watch_can_become_ready_after_reset() -> Result<()> {
    let backend = MemoryBackend::new();
    let status = AuthorityStatus::default();
    let (watch1, status) = ready_watch(backend.clone(), status).await?;
    let old = status.lease()?;
    let (mut watch2, _) = open_watch(backend.clone(), status.clone(), Vec::new()).await?;
    assert!(old.check().is_err());
    watch2.applied()?;
    backend
        .put(Item::new("/authority/recovered", b"yes".to_vec()))
        .await?;
    let _ = watch2.next().await?;
    watch2.applied()?;
    assert!(status.lease()?.check().is_ok());
    drop(watch1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn multi_dependency_commit_cancels_while_operation_is_blocked() -> Result<()> {
    let backend = MemoryBackend::new();
    let status_a = AuthorityStatus::default();
    let (watch_a, status_a) = ready_watch(backend.clone(), status_a).await?;
    let status_b = AuthorityStatus::default();
    let (watch_b, status_b) = ready_watch(backend.clone(), status_b).await?;
    let mut checks = pw_backend::authority::AdmissionChecks::new(Vec::new(), status_a.lease()?);
    checks.extend(pw_backend::authority::AdmissionChecks::new(
        Vec::new(),
        status_b.lease()?,
    ));
    let (started, started_rx) = oneshot::channel::<()>();
    let (release_tx, release) = oneshot::channel::<()>();
    let operation = tokio::spawn(async move {
        checks
            .commit(|conditions| async move {
                let _ = conditions;
                let _ = started.send(());
                let _ = release.await;
                Ok::<_, Error>(())
            })
            .await
    });
    started_rx
        .await
        .map_err(|_| Error::unavailable("operation did not start"))?;
    drop(watch_a);
    assert!(operation
        .await
        .map_err(|_| Error::unavailable("join"))?
        .is_err());
    drop(release_tx);
    drop(watch_b);
    Ok(())
}

#[tokio::test]
async fn completed_authority_cannot_be_reclassified_by_late_cancellation() -> Result<()> {
    let task = AuthorityTask::spawn("early-return", |_| async { Ok(()) });
    task.stopped().await;
    task.cancel();
    let result = task
        .supervise(tokio_util::sync::CancellationToken::new())
        .await;
    assert!(matches!(result, Err(Error::Internal(ref cause)) if cause.contains("early-return")));
    Ok(())
}

#[tokio::test]
async fn authority_panic_is_joined_as_a_named_failure() -> Result<()> {
    let task = AuthorityTask::spawn("panicking-watch", |_| async {
        std::panic::resume_unwind(Box::new("injected authority panic"))
    });
    let result = task
        .supervise(tokio_util::sync::CancellationToken::new())
        .await;
    assert!(matches!(result, Err(Error::Internal(ref cause)) if cause.contains("panicking-watch")));
    Ok(())
}

struct ReleasedOnDrop(Arc<AtomicBool>);

impl Drop for ReleasedOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test(start_paused = true)]
async fn authority_own_cancellation_enforces_deadline_and_joins_abort() -> Result<()> {
    let released = Arc::new(AtomicBool::new(false));
    let resource = ReleasedOnDrop(released.clone());
    let task = AuthorityTask::spawn("stalled-watch", move |_| async move {
        let _resource = resource;
        std::future::pending::<Result<()>>().await
    });
    task.cancel();
    let start = Instant::now();
    let result = task
        .supervise(tokio_util::sync::CancellationToken::new())
        .await;
    assert!(matches!(result, Err(Error::Internal(ref cause)) if cause.contains("stalled-watch")));
    assert_eq!(start.elapsed(), std::time::Duration::from_secs(30));
    assert!(
        released.load(Ordering::Acquire),
        "forced abort must be joined before returning"
    );
    Ok(())
}

#[tokio::test]
async fn cooperative_authority_cancellation_is_successful() -> Result<()> {
    let task = AuthorityTask::spawn("cooperative-watch", |cancel| async move {
        cancel.cancelled().await;
        Ok(())
    });
    task.cancel();
    task.supervise(tokio_util::sync::CancellationToken::new())
        .await
}

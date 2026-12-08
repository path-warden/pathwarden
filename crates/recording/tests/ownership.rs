use async_trait::async_trait;
use parking_lot::Mutex;
use pw_audit::{BackendLog, Log};
use pw_backend::{
    Backend, BackendWatermark, Batch, BatchReceipt, ChangeCursor, Condition, Item, MemoryBackend,
    PositionedWatch,
};
use pw_errs::{Error, Result};
use pw_recording::{
    format::reassemble_output, index::RecordingState, replay_frames, BackendRecorder,
    FailurePolicy, ForwardingRecorder, PolicyRecorder, RecordingStore,
};
use pw_session::{CloseReason, Recorder, SessionKind, SessionMeta};
use pw_test_support::{required, TestResult};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::Notify;

// Fail immediately before commit, lose an ACK after commit, suspend an ACK until cancellation,
// or leave an operation unresolved. All non-faulted operations use the real transactional backend.
const BEFORE: u8 = 1;
const LOST_ACK: u8 = 2;
const CANCEL_ACK: u8 = 3;
const STALL: u8 = 4;
const START_FAILURE: u8 = 5;
const START_HOLD: u8 = 6;

struct FaultBackend {
    inner: Arc<dyn Backend>,
    mode: AtomicU8,
    attempted: Notify,
    delayed: Mutex<Option<Batch>>,
}

impl FaultBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBackend::new(),
            mode: AtomicU8::new(0),
            attempted: Notify::new(),
            delayed: Mutex::new(None),
        })
    }
}

#[async_trait]
impl Backend for FaultBackend {
    async fn create(&self, item: Item) -> Result<Item> {
        self.inner.create(item).await
    }
    async fn put(&self, item: Item) -> Result<Item> {
        self.inner.put(item).await
    }
    async fn get(&self, key: &str) -> Result<Item> {
        self.inner.get(key).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }
    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        self.inner.delete_range(start, end).await
    }
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        self.inner.get_range(start, end, limit).await
    }
    async fn compare_and_swap(&self, expected: Item, replace: Item) -> Result<Item> {
        self.inner.compare_and_swap(expected, replace).await
    }
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch> {
        self.inner.subscribe_after(prefix, cursor).await
    }
    async fn watermark(&self, checks: &[Condition]) -> Result<BackendWatermark> {
        self.inner.watermark(checks).await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
        if batch.operation_id.ends_with(":start") {
            let mode = self.mode.load(Ordering::SeqCst);
            if mode == START_FAILURE {
                return Err(Error::unavailable("injected admission failure"));
            }
            if mode == START_HOLD {
                self.inner.conditional_batch(batch).await?;
                self.attempted.notify_one();
                return std::future::pending().await;
            }
        }
        if !batch.operation_id.contains(":chunk:") {
            return self.inner.conditional_batch(batch).await;
        }
        let mode = self.mode.load(Ordering::SeqCst);
        if mode == STALL {
            self.delayed.lock().get_or_insert_with(|| batch.clone());
            self.attempted.notify_one();
            return std::future::pending().await;
        }
        let mode = self.mode.swap(0, Ordering::SeqCst);
        if mode == BEFORE {
            return Err(Error::unavailable("injected pre-commit failure"));
        }
        let receipt = self.inner.conditional_batch(batch).await?;
        if mode == LOST_ACK {
            return Err(Error::unavailable("injected lost commit ACK"));
        }
        if mode == CANCEL_ACK {
            self.attempted.notify_one();
            return std::future::pending().await;
        }
        Ok(receipt)
    }
}

fn meta(id: &str) -> SessionMeta {
    SessionMeta::new(id, SessionKind::SshPty, "alice", "node")
}
fn recorder(backend: Arc<dyn Backend>, threshold: usize) -> Arc<BackendRecorder> {
    let audit = Arc::new(BackendLog::new(backend.clone()));
    Arc::new(BackendRecorder::new(backend, audit, 1 << 20).with_flush_bytes(threshold))
}
async fn output(backend: Arc<dyn Backend>, id: &str) -> TestResult<Vec<u8>> {
    Ok(reassemble_output(
        &RecordingStore::new(backend).stream_events(id, 0).await?,
    )?)
}

#[tokio::test(start_paused = true)]
async fn idle_output_flushes_without_another_write_or_close() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let rec = recorder(backend.clone(), 64 * 1024);
    rec.start(&meta("idle")).await?;
    rec.write("idle", &[0, 255, 10]).await?;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(output(backend.clone(), "idle").await?, [0, 255, 10]);
    rec.close("idle").await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retries_preserve_prefix_and_tail_across_both_commit_boundaries() -> TestResult {
    for mode in [BEFORE, LOST_ACK] {
        let backend = FaultBackend::new();
        let rec = recorder(backend.clone(), 1);
        rec.start(&meta("retry")).await?;
        backend.mode.store(mode, Ordering::SeqCst);
        assert!(rec.write("retry", b"first").await.is_err());
        // This tail is accepted while the frozen prefix awaits its retry interval. Neither error
        // is permission for the caller to replay user bytes: storage retries own that responsibility.
        assert!(rec.write("retry", b"second").await.is_err());
        rec.close("retry").await?;
        assert_eq!(output(backend.clone(), "retry").await?, b"firstsecond");
        let index = RecordingStore::new(backend).get("retry").await?;
        assert_eq!(index.size_bytes, 11);
        assert_eq!(index.chunk_count, 2);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancelled_flush_keeps_committed_prefix_and_marks_interruption() -> TestResult {
    let backend = FaultBackend::new();
    let rec = recorder(backend.clone(), 1);
    rec.start(&meta("cancel-write")).await?;
    backend.mode.store(CANCEL_ACK, Ordering::SeqCst);
    let writer = rec.clone();
    let write = tokio::spawn(async move { writer.write("cancel-write", b"owned bytes").await });
    backend.attempted.notified().await;
    write.abort();
    assert!(write.await.is_err());
    rec.close("cancel-write").await?;
    assert_eq!(
        output(backend.clone(), "cancel-write").await?,
        b"owned bytes"
    );
    let index = RecordingStore::new(backend).get("cancel-write").await?;
    assert_eq!(index.chunk_count, 1);
    assert_eq!(index.state, RecordingState::Interrupted);
    assert_eq!(index.close_reason, Some(CloseReason::Interrupted));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancelling_close_does_not_cancel_owned_finalization() -> TestResult {
    let backend = FaultBackend::new();
    let rec = recorder(backend.clone(), 64 * 1024);
    rec.start(&meta("cancel-close")).await?;
    rec.write("cancel-close", b"close owns me").await?;
    backend.mode.store(STALL, Ordering::SeqCst);
    let closer = rec.clone();
    let close = tokio::spawn(async move { closer.close("cancel-close").await });
    backend.attempted.notified().await;
    close.abort();
    assert!(close.await.is_err());
    backend.mode.store(0, Ordering::SeqCst);
    rec.close("cancel-close").await?;
    assert_eq!(output(backend, "cancel-close").await?, b"close owns me");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn capacity_failure_is_terminal_and_fences_late_chunk_commit() -> TestResult {
    let backend = FaultBackend::new();
    let rec = recorder(backend.clone(), 1);
    rec.start(&meta("capacity")).await?;
    backend.mode.store(STALL, Ordering::SeqCst);
    assert!(rec.write("capacity", &vec![1; 32 * 1024]).await.is_err());
    assert!(rec.write("capacity", &vec![2; 32 * 1024]).await.is_err());
    assert!(rec.write("capacity", b"must not enter").await.is_err());
    let started = tokio::time::Instant::now();
    assert!(rec.close("capacity").await.is_err());
    assert!(started.elapsed() <= Duration::from_secs(5));
    assert!(rec.close("capacity").await.is_err());
    let index = RecordingStore::new(backend.clone()).get("capacity").await?;
    assert_eq!(index.state, RecordingState::Interrupted);
    assert_eq!(index.size_bytes, 0);
    let delayed = required(backend.delayed.lock().take(), "delayed chunk operation")?;
    assert!(matches!(
        backend.inner.conditional_batch(delayed).await,
        Err(Error::AlreadyExists(_))
    ));
    assert_eq!(output(backend, "capacity").await?, b"");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pending_retry_lifetime_ends_without_an_external_close() -> TestResult {
    let backend = FaultBackend::new();
    let rec = recorder(backend.clone(), 1);
    rec.start(&meta("expires")).await?;
    backend.mode.store(STALL, Ordering::SeqCst);
    assert!(rec.write("expires", b"never acknowledged").await.is_err());
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    let index = RecordingStore::new(backend).get("expires").await?;
    assert_eq!(index.state, RecordingState::Interrupted);
    assert!(rec.write("expires", b"late output").await.is_err());
    assert!(rec.close("expires").await.is_err());
    Ok(())
}

#[tokio::test]
async fn durable_close_receipt_survives_retention_and_prevents_id_reuse() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let rec = recorder(backend.clone(), 1);
    rec.start(&meta("receipt")).await?;
    rec.write("receipt", b"recorded").await?;
    rec.close("receipt").await?;
    rec.close("receipt").await?;
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    assert_eq!(
        pw_recording::run_retention_sweep(&backend, &audit, Duration::ZERO, u64::MAX).await?,
        1
    );
    assert!(matches!(
        RecordingStore::new(backend.clone()).get("receipt").await,
        Err(Error::NotFound(_))
    ));
    rec.close("receipt").await?;
    assert!(rec.start(&meta("receipt")).await.is_err());
    let replacement = recorder(backend, 1);
    assert!(replacement.start(&meta("receipt")).await.is_err());
    Ok(())
}

#[tokio::test]
async fn simultaneous_recorders_cannot_share_one_session_chunk_namespace() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let first = recorder(backend.clone(), 1);
    let second = recorder(backend.clone(), 1);
    first.start(&meta("exclusive")).await?;
    assert!(second.start(&meta("exclusive")).await.is_err());
    first.write("exclusive", b"authorized writer").await?;
    first.close("exclusive").await?;
    assert_eq!(output(backend, "exclusive").await?, b"authorized writer");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn policy_owns_idle_failure_and_only_strict_stops_user_io() -> TestResult {
    for mode in [FailurePolicy::Strict, FailurePolicy::BestEffort] {
        let backend = FaultBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let policy = PolicyRecorder::new(recorder(backend.clone(), 64 * 1024), audit.clone(), mode);
        policy.start(&meta("idle-policy")).await?;
        policy.write("idle-policy", &[0, 255, 10]).await?;
        backend.mode.store(BEFORE, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(2)).await;
        let stopped = tokio::time::timeout(Duration::from_millis(1), policy.failed("idle-policy"))
            .await
            .is_ok();
        assert_eq!(stopped, mode == FailurePolicy::Strict);
        assert_eq!(
            policy
                .write("idle-policy", b"unrecorded later output")
                .await
                .is_err(),
            stopped
        );
        assert_eq!(policy.close("idle-policy").await.is_err(), stopped);
        assert_eq!(policy.close("idle-policy").await.is_err(), stopped);
        assert_eq!(output(backend.clone(), "idle-policy").await?, [0, 255, 10]);
        assert_eq!(
            RecordingStore::new(backend).get("idle-policy").await?.state,
            RecordingState::Interrupted
        );
        assert_eq!(
            audit
                .search(Some(pw_audit::events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            1
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn failed_admission_never_proves_a_successful_close() -> TestResult {
    for mode in [FailurePolicy::Strict, FailurePolicy::BestEffort] {
        let backend = FaultBackend::new();
        backend.mode.store(START_FAILURE, Ordering::SeqCst);
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let policy = PolicyRecorder::new(recorder(backend.clone(), 1), audit.clone(), mode);
        assert_eq!(
            policy.start(&meta("not-admitted")).await.is_err(),
            mode == FailurePolicy::Strict
        );
        assert_eq!(
            policy.write("not-admitted", b"user output").await.is_err(),
            mode == FailurePolicy::Strict
        );
        assert!(policy.close("not-admitted").await.is_err());
        assert!(policy.close("not-admitted").await.is_err());
        assert!(matches!(
            RecordingStore::new(backend).get("not-admitted").await,
            Err(Error::NotFound(_))
        ));
        assert_eq!(
            audit
                .search(Some(pw_audit::events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            1
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancelling_policy_write_cannot_cancel_failure_cleanup() -> TestResult {
    let backend = FaultBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let policy = Arc::new(PolicyRecorder::new(
        recorder(backend.clone(), 1),
        audit.clone(),
        FailurePolicy::Strict,
    ));
    policy.start(&meta("policy-cancel")).await?;
    backend.mode.store(CANCEL_ACK, Ordering::SeqCst);
    let writer = policy.clone();
    let write = tokio::spawn(async move { writer.write("policy-cancel", b"owned output").await });
    backend.attempted.notified().await;
    write.abort();
    assert!(write.await.is_err());
    tokio::time::timeout(Duration::from_secs(1), policy.failed("policy-cancel")).await?;
    assert!(policy.close("policy-cancel").await.is_err());
    assert_eq!(
        output(backend.clone(), "policy-cancel").await?,
        b"owned output"
    );
    assert_eq!(
        RecordingStore::new(backend)
            .get("policy-cancel")
            .await?
            .state,
        RecordingState::Interrupted
    );
    assert_eq!(
        audit
            .search(Some(pw_audit::events::RECORDING_FAILED.into()), 0)
            .await?
            .len(),
        1
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_partially_accepted_large_write_cannot_be_finalized_as_complete() -> TestResult {
    let backend = FaultBackend::new();
    let rec = recorder(backend.clone(), 1);
    rec.start(&meta("partial")).await?;
    backend.mode.store(LOST_ACK, Ordering::SeqCst);
    assert!(rec.write("partial", &vec![42; 64 * 1024]).await.is_err());
    assert!(rec.close("partial").await.is_err());
    let index = RecordingStore::new(backend.clone()).get("partial").await?;
    assert_eq!(index.state, RecordingState::Interrupted);
    assert_eq!(index.size_bytes, 32 * 1024);
    assert_eq!(output(backend, "partial").await?, vec![42; 32 * 1024]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn forwarding_waits_for_durable_admission_not_a_local_frame_write() -> TestResult {
    let backend = FaultBackend::new();
    backend.mode.store(START_HOLD, Ordering::SeqCst);
    let root = recorder(backend.clone(), 1);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let replay = tokio::spawn(replay_frames(server, root, FailurePolicy::Strict));
    let forward = Arc::new(ForwardingRecorder::new(client).await?);
    let admission = forward.clone();
    let start = tokio::spawn(async move { admission.start(&meta("remote-admission")).await });
    backend.attempted.notified().await;
    assert!(
        !start.is_finished(),
        "local delivery and even an unacknowledged commit do not admit user I/O"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(start.await?.is_err());
    assert!(forward.close("remote-admission").await.is_err());
    drop(forward);
    let _ = replay.await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn forwarding_delivers_idle_failure_and_preserves_best_effort_mode() -> TestResult {
    for mode in [FailurePolicy::Strict, FailurePolicy::BestEffort] {
        let backend = FaultBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let root = Arc::new(PolicyRecorder::new(
            recorder(backend.clone(), 64 * 1024),
            audit,
            mode,
        ));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let replay = tokio::spawn(replay_frames(server, root, mode));
        let forward = ForwardingRecorder::new(client).await?;
        forward.start(&meta("remote-idle")).await?;
        forward.write("remote-idle", b"before failure").await?;
        backend.mode.store(BEFORE, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(2)).await;
        let stopped = tokio::time::timeout(Duration::from_millis(1), forward.failed("remote-idle"))
            .await
            .is_ok();
        assert_eq!(stopped, mode == FailurePolicy::Strict);
        assert_eq!(
            forward
                .write("remote-idle", b"after failure")
                .await
                .is_err(),
            stopped
        );
        assert_eq!(forward.close("remote-idle").await.is_err(), stopped);
        assert_eq!(
            output(backend.clone(), "remote-idle").await?,
            b"before failure"
        );
        assert_eq!(
            RecordingStore::new(backend).get("remote-idle").await?.state,
            RecordingState::Interrupted
        );
        drop(forward);
        replay.await??;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_queued_forwarded_write_drains_it_before_interruption() -> TestResult {
    let backend = FaultBackend::new();
    let root = recorder(backend.clone(), 1);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let replay = tokio::spawn(replay_frames(server, root, FailurePolicy::Strict));
    let forward = Arc::new(ForwardingRecorder::new(client).await?);
    forward.start(&meta("busy")).await?;
    forward.start(&meta("queued")).await?;
    backend.mode.store(CANCEL_ACK, Ordering::SeqCst);
    let first = forward.clone();
    let busy = tokio::spawn(async move { first.write("busy", b"first").await });
    backend.attempted.notified().await;
    let second = forward.clone();
    let queued = tokio::spawn(async move { second.write("queued", b"queued ownership").await });
    tokio::task::yield_now().await;
    queued.abort();
    assert!(queued.await.is_err());
    assert!(busy.await?.is_err());
    assert!(forward.close("queued").await.is_err());
    assert!(forward.close("busy").await.is_err());
    assert_eq!(
        output(backend.clone(), "queued").await?,
        b"queued ownership"
    );
    assert_eq!(
        RecordingStore::new(backend).get("queued").await?.state,
        RecordingState::Interrupted
    );
    drop(forward);
    replay.await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancelled_forwarded_close_keeps_its_deadline_with_an_unpolled_writer() -> TestResult {
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let root = recorder(backend.clone(), 1);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let replay = tokio::spawn(replay_frames(server, root.clone(), FailurePolicy::Strict));
    let forward = ForwardingRecorder::new(client).await?;
    forward.start(&meta("cancel-close")).await?;
    let mut writing = Box::pin(forward.write("cancel-close", b"owned bytes"));
    assert!(poll_fn(|cx| Poll::Ready(writing.as_mut().poll(cx)))
        .await
        .is_pending());
    // Let the authority acknowledge the bytes, but deliberately never poll the writer again.
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(
        output(backend.clone(), "cancel-close").await?,
        b"owned bytes"
    );
    let mut closing = Box::pin(forward.close("cancel-close"));
    assert!(poll_fn(|cx| Poll::Ready(closing.as_mut().poll(cx)))
        .await
        .is_pending());
    drop(closing);
    // No caller remains to enforce the close deadline. The transport owner must close both halves.
    assert!(tokio::time::timeout(Duration::from_secs(6), replay)
        .await??
        .is_err());
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(
        RecordingStore::new(backend)
            .get("cancel-close")
            .await?
            .state,
        RecordingState::Interrupted
    );
    drop(writing);
    assert!(forward.close("cancel-close").await.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn best_effort_forwarding_stays_inert_after_owned_failure_finalizes() -> TestResult {
    let backend = FaultBackend::new();
    let root = recorder(backend.clone(), 1);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let replay = tokio::spawn(replay_frames(server, root, FailurePolicy::BestEffort));
    let forward = ForwardingRecorder::new(client).await?;
    forward.start(&meta("inert")).await?;
    backend.mode.store(BEFORE, Ordering::SeqCst);
    forward.write("inert", b"before failure").await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        RecordingStore::new(backend.clone())
            .get("inert")
            .await?
            .state,
        RecordingState::Interrupted
    );
    forward.write("inert", b"after finalization").await?;
    forward.resize("inert", 120, 40).await?;
    assert_eq!(output(backend, "inert").await?, b"before failure");
    forward.close("inert").await?;
    drop(forward);
    replay.await??;
    Ok(())
}

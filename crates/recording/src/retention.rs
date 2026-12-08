//! Retention sweep (specs/session-recording §3.2; REQ-033, REQ-034, REQ-035, REQ-036).
//!
//! One sweep pass finds finalized recordings whose end time is older than the retention period,
//! CAS-claims each (flipping its index state to [`RecordingState::Deleting`]) so concurrent
//! instances cannot double-delete, removes the chunks and the index record, and emits a
//! `recording.deleted` audit event for the recording it actually deleted. The caller runs this on a
//! timer; when no retention is configured it is never called, so recordings are kept forever.

use crate::index::{chunk_range, index_range, RecordingIndex, RecordingState};
use pw_audit::{events, AuditEvent, Log};
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use std::sync::Arc;
use std::time::Duration;

/// Run a single retention sweep as of `now_ms`, deleting recordings whose `ended_ms` is at least
/// `retention` in the past. Returns the number of recordings this call deleted (recordings claimed
/// by a concurrent sweeper are not counted). Per-recording errors are logged and skipped so one bad
/// record does not abort the sweep.
pub async fn run_retention_sweep(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    retention: Duration,
    now_ms: u64,
) -> Result<usize> {
    let retention_ms = retention.as_millis().min(u64::MAX as u128) as u64;
    let cutoff = now_ms.saturating_sub(retention_ms);
    let (start, end) = index_range();
    let items = backend.get_range(&start, &end, 0).await?;
    let mut deleted = 0;
    for item in items {
        let idx = match RecordingIndex::from_bytes(&item.value) {
            Ok(idx) => idx,
            Err(e) => {
                tracing::warn!("retention: undecodable index at {}: {e}", item.key);
                continue;
            }
        };
        match idx.state {
            RecordingState::Closed | RecordingState::Truncated | RecordingState::Interrupted => {
                let Some(ended) = idx.ended_ms else { continue };
                if ended > cutoff {
                    continue; // not yet past retention
                }
                match claim_and_delete(backend, audit, &item, &idx).await {
                    Ok(true) => deleted += 1,
                    Ok(false) => {} // lost the claim race; another sweeper owns it
                    Err(e) => tracing::warn!("retention: delete {} failed: {e}", idx.session_id),
                }
            }
            // A claimed record is only finalized by the stable operation below.  It is safe for
            // any retry to attempt this path, but retries are not counted as fresh claims.
            RecordingState::Deleting => {
                if let Err(e) = finish_delete(backend, audit, &idx, &item.revision).await {
                    tracing::warn!("retention: purge orphan {} failed: {e}", idx.session_id);
                }
            }
            // Never delete a live/unrecovered recording.
            RecordingState::Active => {}
        }
    }
    Ok(deleted)
}

/// CAS-claim `item` (index state → `Deleting`), then durably finalize the deletion. The audit
/// commit conditionally removes the exact claimed index revision, so a successful deletion event
/// can never describe a different owner's claim. The operation id is derived from the immutable
/// index key and claim revision; retries recover the same durable audit outcome.
async fn claim_and_delete(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    item: &Item,
    idx: &RecordingIndex,
) -> Result<bool> {
    let mut claimed = idx.clone();
    claimed.state = RecordingState::Deleting;
    let replace = Item::new(item.key.clone(), claimed.to_bytes()?);
    let claimed = match backend.compare_and_swap(item.clone(), replace).await {
        Ok(item) => item,
        // A revision mismatch (or the key already gone) means another sweeper claimed it first.
        Err(Error::AlreadyExists(_)) | Err(Error::NotFound(_)) => return Ok(false),
        Err(e) => return Err(e),
    };
    finish_delete(backend, audit, idx, &claimed.revision).await?;
    Ok(true)
}

/// Remove chunks, then atomically publish the durable deletion event with the conditional index
/// delete. `claim_revision` is supplied for a fresh claim; an existing `Deleting` row uses the
/// revision observed by the sweep item. No index row is removed until audit commit succeeds.
async fn finish_delete(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    idx: &RecordingIndex,
    claim_revision: &str,
) -> Result<()> {
    let item = backend.get(&idx.key()).await?;
    let revision = claim_revision;
    if item.revision != revision
        || RecordingIndex::from_bytes(&item.value)?.state != RecordingState::Deleting
    {
        return Err(Error::AlreadyExists(format!(
            "recording '{}' claim changed",
            idx.session_id
        )));
    }
    let (cs, ce) = chunk_range(&idx.session_id);
    backend.delete_range(&cs, &ce).await?;
    let remaining = backend.get_range(&cs, &ce, 1).await?;
    if !remaining.is_empty() {
        return Err(Error::unavailable("recording chunks remain after purge"));
    }
    let operation_id = format!("recording.delete:{}:{revision}", idx.key());
    let event = AuditEvent::new(events::RECORDING_DELETED)
        .with("session_id", &idx.session_id)
        .with("user", &idx.user)
        .with("target", &idx.target)
        .for_operation(operation_id.clone(), "commit");
    let batch = pw_backend::Batch {
        operation_id,
        checks: vec![pw_backend::Condition::Revision {
            key: item.key.clone(),
            revision: revision.to_string(),
        }],
        writes: vec![pw_backend::Mutation::Delete {
            key: item.key,
            expected_revision: Some(revision.to_string()),
        }],
    };
    audit
        .commit(
            pw_audit::AuditIntent::new(event, batch.checks.clone(), None),
            batch,
        )
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::chunk_key;
    use async_trait::async_trait;
    use pw_audit::{AuditIntent, AuditReceipt, BackendLog, ReleaseRef};
    use pw_backend::{
        Backend, BackendWatermark, Batch, BatchReceipt, ChangeCursor, MemoryBackend,
        PositionedWatch,
    };
    use pw_session::{SessionKind, SessionMeta};
    use pw_test_support::TestResult;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailingCommitLog {
        inner: BackendLog,
        failed: AtomicBool,
    }

    #[async_trait]
    impl Log for FailingCommitLog {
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
            if !self.failed.swap(true, Ordering::AcqRel) {
                return Err(Error::unavailable("injected audit failure"));
            }
            self.inner.commit(intent, batch).await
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
    /// Store an index record directly with a controlled end time and state, plus one chunk.
    async fn put_record(
        backend: &Arc<dyn Backend>,
        id: &str,
        started_ms: u64,
        ended_ms: u64,
        state: RecordingState,
    ) -> TestResult {
        let meta = SessionMeta::new(id, SessionKind::SshPty, "alice", "node-1");
        let mut idx = RecordingIndex::active(&meta, started_ms);
        idx.ended_ms = Some(ended_ms);
        idx.state = state;
        idx.chunk_count = 1;
        idx.size_bytes = 4;
        backend.put(Item::new(idx.key(), idx.to_bytes()?)).await?;
        backend
            .create(Item::new(chunk_key(id, 0), b"chunk".to_vec()))
            .await?;
        Ok(())
    }

    struct PartialDeleteBackend {
        inner: Arc<dyn Backend>,
        once: AtomicBool,
    }

    #[async_trait]
    impl Backend for PartialDeleteBackend {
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
            if !self.once.swap(true, Ordering::AcqRel) {
                let items = self.inner.get_range(start, end, 1).await?;
                if let Some(item) = items.first() {
                    self.inner.delete(&item.key).await?;
                }
                return Ok(());
            }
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
        async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
            self.inner.conditional_batch(batch).await
        }
        async fn watermark(&self, checks: &[pw_backend::Condition]) -> Result<BackendWatermark> {
            self.inner.watermark(checks).await
        }
        async fn close(&self) -> Result<()> {
            self.inner.close().await
        }
    }

    async fn index_count(backend: &Arc<dyn Backend>) -> TestResult<usize> {
        let (s, e) = index_range();
        Ok(backend.get_range(&s, &e, 0).await?.len())
    }

    async fn chunk_count(backend: &Arc<dyn Backend>, id: &str) -> TestResult<usize> {
        let (s, e) = chunk_range(id);
        Ok(backend.get_range(&s, &e, 0).await?.len())
    }

    #[tokio::test]
    async fn deletes_only_records_past_retention() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        // now = 1_000_000; retention = 10s (10_000ms) → cutoff = 990_000.
        put_record(&backend, "old", 100, 500_000, RecordingState::Closed).await?; // ended way before cutoff
        put_record(&backend, "fresh", 100, 995_000, RecordingState::Closed).await?; // ended after cutoff
        assert_eq!(index_count(&backend).await?, 2);

        let n = run_retention_sweep(&backend, &audit, Duration::from_secs(10), 1_000_000).await?;
        assert_eq!(n, 1, "only the old record is deleted");
        assert_eq!(index_count(&backend).await?, 1);
        assert_eq!(chunk_count(&backend, "old").await?, 0, "old chunks removed");
        assert_eq!(
            chunk_count(&backend, "fresh").await?,
            1,
            "fresh chunks kept"
        );
        // Exactly one deletion audit event, naming the deleted recording.
        let del = audit
            .search(Some(events::RECORDING_DELETED.into()), 0)
            .await?;
        assert_eq!(del.len(), 1);
        assert_eq!(
            del[0].fields.get("session_id").map(String::as_str),
            Some("old")
        );
        Ok(())
    }

    #[tokio::test]
    async fn active_records_are_never_deleted() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        // Active with an ancient start and no end: still must not be swept.
        put_record(&backend, "live", 1, 1, RecordingState::Active).await?;
        let n = run_retention_sweep(&backend, &audit, Duration::from_secs(1), u64::MAX).await?;
        assert_eq!(n, 0);
        assert_eq!(index_count(&backend).await?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_sweepers_delete_each_record_exactly_once() -> TestResult {
        // REQ-036: two sweepers over the same backend must not double-delete or double-audit.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        for i in 0..20 {
            put_record(
                &backend,
                &format!("r{i}"),
                100,
                1000,
                RecordingState::Closed,
            )
            .await?;
        }
        assert_eq!(index_count(&backend).await?, 20);

        let b1 = backend.clone();
        let a1 = audit.clone();
        let b2 = backend.clone();
        let a2 = audit.clone();
        let (n1, n2) = tokio::join!(
            run_retention_sweep(&b1, &a1, Duration::from_secs(0), 1_000_000),
            run_retention_sweep(&b2, &a2, Duration::from_secs(0), 1_000_000),
        );
        let total = n1? + n2?;
        assert_eq!(
            total, 20,
            "every record deleted exactly once across both sweepers"
        );
        assert_eq!(index_count(&backend).await?, 0);
        // Exactly 20 deletion audit events — no double-audit.
        assert_eq!(
            audit
                .search(Some(events::RECORDING_DELETED.into()), 0)
                .await?
                .len(),
            20
        );
        Ok(())
    }

    #[tokio::test]
    async fn deleting_record_retry_emits_audited_evidence() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        put_record(&backend, "orphan", 100, 1000, RecordingState::Deleting).await?;
        let n = run_retention_sweep(&backend, &audit, Duration::from_secs(0), 1_000_000).await?;
        // Not counted as a fresh deletion, but the claim is finalized with durable evidence.
        assert_eq!(n, 0);
        assert_eq!(index_count(&backend).await?, 0);
        assert_eq!(chunk_count(&backend, "orphan").await?, 0);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_DELETED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn audit_failure_keeps_claim_for_recovery() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let failing: Arc<dyn Log> = Arc::new(FailingCommitLog {
            inner: BackendLog::new(backend.clone()),
            failed: AtomicBool::new(false),
        });
        put_record(&backend, "recover", 100, 1000, RecordingState::Closed).await?;
        let first =
            run_retention_sweep(&backend, &failing, Duration::from_secs(0), 1_000_000).await?;
        assert_eq!(first, 0);
        assert_eq!(
            index_count(&backend).await?,
            1,
            "failed audit retains claim"
        );
        assert_eq!(chunk_count(&backend, "recover").await?, 0);

        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let second =
            run_retention_sweep(&backend, &audit, Duration::from_secs(0), 1_000_000).await?;
        assert_eq!(second, 0, "retry is not a second fresh claim");

        assert_eq!(index_count(&backend).await?, 0);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_DELETED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }
    #[tokio::test]
    async fn partial_chunk_delete_keeps_claim_and_withholds_evidence() -> TestResult {
        let base: Arc<dyn Backend> = MemoryBackend::new();
        let wrapped: Arc<dyn Backend> = Arc::new(PartialDeleteBackend {
            inner: base.clone(),
            once: AtomicBool::new(false),
        });
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(base.clone()));
        put_record(&base, "partial", 100, 1000, RecordingState::Closed).await?;
        base.create(Item::new(chunk_key("partial", 1), b"chunk".to_vec()))
            .await?;

        let first =
            run_retention_sweep(&wrapped, &audit, Duration::from_secs(0), 1_000_000).await?;
        assert_eq!(first, 0);
        assert_eq!(index_count(&base).await?, 1);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_DELETED.into()), 0)
                .await?
                .len(),
            0
        );

        let second =
            run_retention_sweep(&wrapped, &audit, Duration::from_secs(0), 1_000_000).await?;
        assert_eq!(second, 0);
        assert_eq!(index_count(&base).await?, 0);
        assert_eq!(chunk_count(&base, "partial").await?, 0);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_DELETED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }
}

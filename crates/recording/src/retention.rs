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
            // Finish an orphaned deletion (a prior sweep crashed after claiming). No audit — the
            // event was emitted when the record was first claimed.
            RecordingState::Deleting => {
                if let Err(e) = purge(backend, &idx).await {
                    tracing::warn!("retention: purge orphan {} failed: {e}", idx.session_id);
                }
            }
            // Never delete a live/unrecovered recording.
            RecordingState::Active => {}
        }
    }
    Ok(deleted)
}

/// CAS-claim `item` (index state → `Deleting`); on success delete its chunks and index record and
/// audit the deletion. Returns `Ok(true)` if this call performed the deletion, `Ok(false)` if the
/// claim was lost to a concurrent sweeper.
async fn claim_and_delete(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    item: &Item,
    idx: &RecordingIndex,
) -> Result<bool> {
    let mut claimed = idx.clone();
    claimed.state = RecordingState::Deleting;
    let replace = Item::new(item.key.clone(), claimed.to_bytes()?);
    match backend.compare_and_swap(item.clone(), replace).await {
        Ok(_) => {}
        // A revision mismatch (or the key already gone) means another sweeper claimed it first. The
        // backend reports a CAS mismatch as `AlreadyExists` (see `Backend::compare_and_swap`).
        Err(Error::AlreadyExists(_)) | Err(Error::NotFound(_)) => return Ok(false),
        Err(e) => return Err(e),
    }
    purge(backend, idx).await?;
    if let Err(e) = audit
        .emit(
            AuditEvent::new(events::RECORDING_DELETED)
                .with("session_id", &idx.session_id)
                .with("user", &idx.user)
                .with("target", &idx.target),
        )
        .await
    {
        tracing::warn!("recording.deleted audit emit failed: {e}");
    }
    Ok(true)
}

/// Delete a recording's chunks and its index record. Idempotent: a missing index key is not an error.
async fn purge(backend: &Arc<dyn Backend>, idx: &RecordingIndex) -> Result<()> {
    let (cs, ce) = chunk_range(&idx.session_id);
    backend.delete_range(&cs, &ce).await?;
    match backend.delete(&idx.key()).await {
        Ok(()) | Err(Error::NotFound(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::chunk_key;
    use pw_audit::BufferLog;
    use pw_backend::MemoryBackend;
    use pw_session::{SessionKind, SessionMeta};
    use pw_test_support::TestResult;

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
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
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
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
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
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(256));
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
    async fn orphaned_deleting_record_is_finished_without_audit() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
        put_record(&backend, "orphan", 100, 1000, RecordingState::Deleting).await?;
        let n = run_retention_sweep(&backend, &audit, Duration::from_secs(0), 1_000_000).await?;
        // Not counted as a fresh deletion, but the orphan is cleaned up.
        assert_eq!(n, 0);
        assert_eq!(index_count(&backend).await?, 0);
        assert_eq!(chunk_count(&backend, "orphan").await?, 0);
        // No new audit event (it was emitted when first claimed).
        assert_eq!(
            audit
                .search(Some(events::RECORDING_DELETED.into()), 0)
                .await?
                .len(),
            0
        );
        Ok(())
    }
}

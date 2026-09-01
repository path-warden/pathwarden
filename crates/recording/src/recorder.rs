//! The durable [`BackendRecorder`] (specs/session-recording §3.2; REQ-001..REQ-009, REQ-016..REQ-019).
//!
//! Output bytes are stamped with a monotonic millisecond offset, buffered, and flushed to the
//! backend as chunk items when the buffer crosses a size threshold or a flush interval elapses —
//! bounding both per-item size and loss-on-crash. An index record tracks the recording's lifecycle.

use crate::format::{self, StoredEvent};
use crate::index::{chunk_key, chunk_range, index_range, RecordingIndex, RecordingState};
use async_trait::async_trait;
use dashmap::DashMap;
use pw_audit::{events, AuditEvent, Log};
use pw_backend::{Backend, Item};
use pw_errs::Result;
use pw_session::{CloseReason, Recorder, SessionMeta};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Default buffer flush threshold (bytes).
const DEFAULT_FLUSH_BYTES: usize = 64 * 1024;
/// Default flush interval; bounds loss-on-crash for low-volume sessions.
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// A recorder that persists transcripts durably through the cluster [`Backend`].
pub struct BackendRecorder {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    max_bytes: u64,
    flush_bytes: usize,
    flush_interval: Duration,
    sessions: DashMap<String, Arc<Mutex<SessionState>>>,
}

/// Per-session mutable state, guarded by a per-session async mutex so a session's events stay
/// ordered while distinct sessions record concurrently.
struct SessionState {
    /// Monotonic clock anchor for output offsets.
    start: Instant,
    /// The live metadata record (persisted at start, on truncation, and at close).
    index: RecordingIndex,
    /// Pending JSON-lines awaiting a flush.
    buf: Vec<u8>,
    last_flush: Instant,
    truncated: bool,
    finished: bool,
}

impl BackendRecorder {
    /// Build a recorder that stops appending to any single recording past `max_bytes`.
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>, max_bytes: u64) -> Self {
        BackendRecorder {
            backend,
            audit,
            max_bytes,
            flush_bytes: DEFAULT_FLUSH_BYTES,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            sessions: DashMap::new(),
        }
    }

    /// Override the buffer flush threshold (bytes). For tests exercising flush boundaries.
    pub fn with_flush_bytes(mut self, bytes: usize) -> Self {
        self.flush_bytes = bytes.max(1);
        self
    }

    /// Persist the index record (upsert; the key is stable for a session).
    async fn persist_index(&self, idx: &RecordingIndex) -> Result<()> {
        self.backend
            .put(Item::new(idx.key(), idx.to_bytes()?))
            .await?;
        Ok(())
    }

    /// Flush the pending buffer as one chunk item, advancing the sequence/chunk count. No-op when
    /// the buffer is empty.
    async fn flush_locked(&self, session_id: &str, st: &mut SessionState) -> Result<()> {
        if st.buf.is_empty() {
            return Ok(());
        }
        let payload = std::mem::take(&mut st.buf);
        let key = chunk_key(session_id, st.index.chunk_count);
        self.backend.create(Item::new(key, payload)).await?;
        st.index.chunk_count += 1;
        st.last_flush = Instant::now();
        Ok(())
    }

    /// Emit an audit event, logging (never failing the recording) on error.
    async fn emit_audit(&self, event: AuditEvent) {
        if let Err(e) = self.audit.emit(event).await {
            tracing::warn!("recording audit emit failed: {e}");
        }
    }

    fn session_arc(&self, session_id: &str) -> Option<Arc<Mutex<SessionState>>> {
        self.sessions.get(session_id).map(|e| e.value().clone())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[async_trait]
impl Recorder for BackendRecorder {
    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        let started_ms = now_ms();
        let idx = RecordingIndex::active(meta, started_ms);
        // Persist the Active record first; a failure here surfaces so a strict policy can refuse the
        // session before any user I/O flows (REQ-022).
        self.persist_index(&idx).await?;
        let st = SessionState {
            start: Instant::now(),
            index: idx.clone(),
            buf: Vec::new(),
            last_flush: Instant::now(),
            truncated: false,
            finished: false,
        };
        self.sessions
            .insert(meta.session_id.clone(), Arc::new(Mutex::new(st)));
        self.emit_audit(
            AuditEvent::new(events::RECORDING_STARTED)
                .with("session_id", &meta.session_id)
                .with("user", &meta.user)
                .with("target", &meta.target),
        )
        .await;
        Ok(())
    }

    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()> {
        let Some(arc) = self.session_arc(session_id) else {
            // A write without a live start: nothing to record (recording disabled or already closed).
            return Ok(());
        };
        let mut st = arc.lock().await;
        if st.truncated || st.finished {
            return Ok(());
        }
        let offset = st.start.elapsed().as_millis() as u64;
        let new_total = st.index.size_bytes + chunk.len() as u64;
        if new_total > self.max_bytes {
            // Size cap reached: stop appending, flush what we have, mark truncated. The live session
            // is untouched (REQ-004).
            st.truncated = true;
            self.flush_locked(session_id, &mut st).await?;
            st.index.state = RecordingState::Truncated;
            self.persist_index(&st.index).await?;
            let ev = AuditEvent::new(events::RECORDING_TRUNCATED)
                .with("session_id", session_id)
                .with("size_bytes", st.index.size_bytes.to_string());
            drop(st);
            self.emit_audit(ev).await;
            return Ok(());
        }
        let line = StoredEvent::output(offset, chunk).to_json_line()?;
        st.buf.extend_from_slice(line.as_bytes());
        st.buf.push(b'\n');
        st.index.size_bytes = new_total;
        if st.buf.len() >= self.flush_bytes || st.last_flush.elapsed() >= self.flush_interval {
            self.flush_locked(session_id, &mut st).await?;
        }
        Ok(())
    }

    async fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        let Some(arc) = self.session_arc(session_id) else {
            return Ok(());
        };
        let mut st = arc.lock().await;
        if st.truncated || st.finished {
            return Ok(());
        }
        let offset = st.start.elapsed().as_millis() as u64;
        let line = StoredEvent::resize(offset, cols, rows).to_json_line()?;
        st.buf.extend_from_slice(line.as_bytes());
        st.buf.push(b'\n');
        Ok(())
    }

    async fn close_with(&self, session_id: &str, reason: CloseReason) -> Result<()> {
        // Remove first so any racing write becomes a no-op; the per-session lock still serializes an
        // in-flight write that already cloned the Arc.
        let Some((_, arc)) = self.sessions.remove(session_id) else {
            return Ok(());
        };
        let mut st = arc.lock().await;
        if st.finished {
            return Ok(());
        }
        st.finished = true;
        self.flush_locked(session_id, &mut st).await?;
        st.index.ended_ms = Some(now_ms());
        if !st.truncated {
            st.index.state = match reason {
                CloseReason::Interrupted => RecordingState::Interrupted,
                CloseReason::Normal | CloseReason::LockTeardown => RecordingState::Closed,
            };
        }
        st.index.close_reason = Some(reason);
        self.persist_index(&st.index).await?;
        let size = st.index.size_bytes;
        let chunks = st.index.chunk_count;
        drop(st);
        self.emit_audit(
            AuditEvent::new(events::RECORDING_CLOSED)
                .with("session_id", session_id)
                .with("reason", format!("{reason:?}"))
                .with("size_bytes", size.to_string())
                .with("chunk_count", chunks.to_string()),
        )
        .await;
        Ok(())
    }

    async fn close(&self, session_id: &str) -> Result<()> {
        self.close_with(session_id, CloseReason::Normal).await
    }
}

/// Startup recovery: any index record left `Active` (its recorder never closed it — a crash or hard
/// kill) is re-stated as `Interrupted`, with chunk count and size recomputed from the durable chunks
/// (REQ-002). Returns the number of records recovered. Run once at startup, before serving reads.
pub async fn recover_interrupted(backend: &Arc<dyn Backend>) -> Result<usize> {
    let (start, end) = index_range();
    let items = backend.get_range(&start, &end, 0).await?;
    let mut recovered = 0;
    for item in items {
        let mut idx = RecordingIndex::from_bytes(&item.value)?;
        if idx.state != RecordingState::Active {
            continue;
        }
        let (cs, ce) = chunk_range(&idx.session_id);
        let chunks = backend.get_range(&cs, &ce, 0).await?;
        let mut size = 0u64;
        for c in &chunks {
            size += output_bytes_in_chunk(&c.value)?;
        }
        idx.chunk_count = chunks.len() as u64;
        idx.size_bytes = size;
        idx.state = RecordingState::Interrupted;
        idx.close_reason = Some(CloseReason::Interrupted);
        backend.put(Item::new(idx.key(), idx.to_bytes()?)).await?;
        recovered += 1;
    }
    Ok(recovered)
}

/// Sum the raw output-byte lengths of the events in one chunk payload (JSON-lines).
fn output_bytes_in_chunk(payload: &[u8]) -> Result<u64> {
    let text = String::from_utf8_lossy(payload);
    let mut total = 0u64;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let ev = StoredEvent::from_json_line(line)?;
        if ev.code == format::EventCode::Output {
            total += ev.data()?.len() as u64;
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{index_key, ListFilter};
    use pw_audit::BufferLog;
    use pw_backend::MemoryBackend;
    use pw_session::SessionKind;
    use pw_test_support::{required, TestResult};

    fn recorder(backend: Arc<dyn Backend>, max_bytes: u64) -> (BackendRecorder, Arc<BufferLog>) {
        let audit = Arc::new(BufferLog::new(256));
        let rec = BackendRecorder::new(backend, audit.clone(), max_bytes);
        (rec, audit)
    }

    fn pty_meta(id: &str) -> SessionMeta {
        SessionMeta::new(id, SessionKind::SshPty, "alice", "node-7").with_geometry(120, 40)
    }

    /// Read every chunk of a session in order and reassemble the raw output bytes.
    async fn read_output(backend: &Arc<dyn Backend>, session_id: &str) -> TestResult<Vec<u8>> {
        let (cs, ce) = chunk_range(session_id);
        let items = backend.get_range(&cs, &ce, 0).await?;
        let mut events = Vec::new();
        for item in items {
            let text = String::from_utf8_lossy(&item.value);
            for line in text.lines() {
                if !line.trim().is_empty() {
                    events.push(StoredEvent::from_json_line(line)?);
                }
            }
        }
        Ok(format::reassemble_output(&events)?)
    }

    async fn load_index(
        backend: &Arc<dyn Backend>,
        id: &str,
        started_hint: u64,
    ) -> TestResult<RecordingIndex> {
        // The test controls timing loosely; find the single index record for this session id.
        let (s, e) = index_range();
        let items = backend.get_range(&s, &e, 0).await?;
        let mut found = None;
        for item in &items {
            let idx = RecordingIndex::from_bytes(&item.value)?;
            if idx.session_id == id {
                found = Some(idx);
                break;
            }
        }
        let _ = started_hint;
        required(found, "recording index")
    }

    #[tokio::test]
    async fn output_is_byte_exact_across_flush_boundaries() -> TestResult {
        // A tiny flush threshold forces many chunks; reassembly must be exact and in order (REQ-007).
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let rec = rec.with_flush_bytes(8);
        let id = "s-exact";
        rec.start(&pty_meta(id)).await?;
        let expected: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        for piece in expected.chunks(7) {
            rec.write(id, piece).await?;
        }
        rec.close(id).await?;
        assert_eq!(read_output(&backend, id).await?, expected);
        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(idx.state, RecordingState::Closed);
        assert_eq!(idx.size_bytes, 1000);
        assert!(
            idx.chunk_count > 1,
            "small flush threshold should produce many chunks"
        );
        assert_eq!(idx.close_reason, Some(CloseReason::Normal));
        Ok(())
    }

    #[tokio::test]
    async fn offsets_are_monotonic_millis() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let rec = rec.with_flush_bytes(1); // flush each write into its own chunk
        let id = "s-off";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"a").await?;
        tokio::time::sleep(Duration::from_millis(15)).await;
        rec.write(id, b"b").await?;
        rec.close(id).await?;

        let (cs, ce) = chunk_range(id);
        let items = backend.get_range(&cs, &ce, 0).await?;
        let mut offsets = Vec::new();
        for item in items {
            for line in String::from_utf8_lossy(&item.value).lines() {
                if !line.trim().is_empty() {
                    offsets.push(StoredEvent::from_json_line(line)?.offset_ms);
                }
            }
        }
        assert_eq!(offsets.len(), 2);
        assert!(offsets[0] <= offsets[1], "offsets must be monotonic");
        assert!(
            offsets[1] >= 15,
            "second write is at least 15ms in, got {}",
            offsets[1]
        );
        Ok(())
    }

    #[tokio::test]
    async fn resize_and_geometry_are_recorded() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let id = "s-resize";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"x").await?;
        rec.resize(id, 140, 50).await?;
        rec.close(id).await?;

        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(
            (idx.cols, idx.rows),
            (120, 40),
            "initial geometry preserved (REQ-008)"
        );

        let (cs, ce) = chunk_range(id);
        let items = backend.get_range(&cs, &ce, 0).await?;
        let mut saw_resize = false;
        for item in items {
            for line in String::from_utf8_lossy(&item.value).lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let ev = StoredEvent::from_json_line(line)?;
                if ev.code == format::EventCode::Resize {
                    assert_eq!(ev.data()?, b"140x50");
                    saw_resize = true;
                }
            }
        }
        assert!(saw_resize, "a resize event must be recorded");
        Ok(())
    }

    #[tokio::test]
    async fn empty_session_still_has_index_record() -> TestResult {
        // REQ-019: a session that produced no bytes still finalizes an index record.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let id = "s-empty";
        rec.start(&SessionMeta::new(id, SessionKind::SshExec, "bob", "node-1"))
            .await?;
        rec.close(id).await?;
        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(idx.state, RecordingState::Closed);
        assert_eq!(idx.size_bytes, 0);
        assert_eq!(idx.chunk_count, 0);
        Ok(())
    }

    #[tokio::test]
    async fn size_cap_truncates_without_killing_and_audits() -> TestResult {
        // REQ-004: past the cap, appends stop, state is Truncated, an audit event fires, and write
        // keeps returning Ok (the live session is never terminated by the recorder).
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, audit) = recorder(backend.clone(), 10);
        let id = "s-cap";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"12345").await?; // 5 bytes, under cap
        assert!(rec.write(id, b"6789012").await.is_ok()); // would exceed 10 → truncates, still Ok
        assert!(rec.write(id, b"more").await.is_ok()); // further writes are no-ops, still Ok
        rec.close(id).await?;

        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(
            idx.state,
            RecordingState::Truncated,
            "state stays Truncated through close"
        );
        assert_eq!(idx.size_bytes, 5, "only the pre-cap bytes are recorded");
        let events = audit
            .search(Some(events::RECORDING_TRUNCATED.into()), 0)
            .await?;
        assert_eq!(events.len(), 1, "exactly one truncation audit event");
        Ok(())
    }

    #[tokio::test]
    async fn start_emits_audit_and_persists_active_record() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, audit) = recorder(backend.clone(), 1 << 20);
        let id = "s-start";
        rec.start(&pty_meta(id)).await?;
        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(idx.state, RecordingState::Active);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_STARTED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn drop_without_close_is_recoverable_as_interrupted() -> TestResult {
        // REQ-002: simulate a crash — write some bytes, flush a chunk, but never close. A fresh
        // process runs recovery: the partial recording is readable and re-stated as Interrupted.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let id = "s-crash";
        {
            let (rec, _audit) = recorder(backend.clone(), 1 << 20);
            let rec = rec.with_flush_bytes(1); // force the write to flush a durable chunk
            rec.start(&pty_meta(id)).await?;
            rec.write(id, b"partial-output").await?;
            // No close: drop the recorder, mimicking a crash.
        }
        // Before recovery the record is still Active with the chunk present.
        let before = load_index(&backend, id, 0).await?;
        assert_eq!(before.state, RecordingState::Active);
        assert_eq!(read_output(&backend, id).await?, b"partial-output");

        let n = recover_interrupted(&backend).await?;
        assert_eq!(n, 1);
        let after = load_index(&backend, id, 0).await?;
        assert_eq!(after.state, RecordingState::Interrupted);
        assert_eq!(after.close_reason, Some(CloseReason::Interrupted));
        assert_eq!(after.size_bytes, "partial-output".len() as u64);
        assert!(after.chunk_count >= 1);
        // The partial transcript is still byte-exact after recovery.
        assert_eq!(read_output(&backend, id).await?, b"partial-output");
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_sessions_do_not_interleave() -> TestResult {
        // Two sessions recorded through one recorder keep their transcripts separate and exact.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let rec = Arc::new(rec.with_flush_bytes(4));
        rec.start(&pty_meta("a")).await?;
        rec.start(&pty_meta("b")).await?;
        let r1 = rec.clone();
        let r2 = rec.clone();
        let h1: tokio::task::JoinHandle<TestResult> = tokio::spawn(async move {
            for _ in 0..50 {
                r1.write("a", b"AAAA").await?;
            }
            Ok(())
        });
        let h2: tokio::task::JoinHandle<TestResult> = tokio::spawn(async move {
            for _ in 0..50 {
                r2.write("b", b"BBBB").await?;
            }
            Ok(())
        });
        h1.await??;
        h2.await??;
        rec.close("a").await?;
        rec.close("b").await?;
        assert_eq!(read_output(&backend, "a").await?, vec![b'A'; 200]);
        assert_eq!(read_output(&backend, "b").await?, vec![b'B'; 200]);
        Ok(())
    }

    #[tokio::test]
    async fn list_filter_helper_is_reusable() -> TestResult {
        // Sanity that the index_key derived at active() matches what the recorder persisted, so the
        // store (task 6) can locate records by range.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        rec.start(&pty_meta("z")).await?;
        rec.close("z").await?;
        let idx = load_index(&backend, "z", 0).await?;
        assert!(backend.get(&index_key(idx.started_ms, "z")).await.is_ok());
        assert!(ListFilter {
            user: Some("alice".into()),
            ..Default::default()
        }
        .matches(&idx));
        Ok(())
    }
}

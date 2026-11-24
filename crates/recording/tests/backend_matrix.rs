//! Backend durability matrix for recordings (specs/session-recording; REQ-002, REQ-003, task 9).
//!
//! These exercise the recorder/store against real durable backends: SQLite always, Postgres when
//! `PATHWARD_TEST_PG_URL` is set (matching `pw-backend-pg`'s own test gating).
use pw_audit::{BackendLog, Log};
use pw_backend::Backend;
use pw_recording::{recover_interrupted, BackendRecorder, RecordingStore};
use pw_session::{Recorder, SessionKind, SessionMeta};
use pw_test_support::TestResult;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_db_path() -> String {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir();
    dir.join(format!("pw-recording-test-{}-{n}.db", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

fn audit(backend: Arc<dyn Backend>) -> Arc<dyn Log> {
    Arc::new(BackendLog::new(backend))
}

fn non_utf8_payload() -> Vec<u8> {
    // Every byte value, so any UTF-8-lossy path would corrupt it — proving byte-exactness (REQ-003).
    (0u8..=255).cycle().take(4096).collect()
}

async fn sqlite_backend(path: &str) -> TestResult<Arc<dyn Backend>> {
    Ok(pw_backend_sqlite::SqliteBackend::open(path).await?)
}

fn remove_db(path: &str) -> TestResult {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[tokio::test]
async fn sqlite_roundtrip_survives_a_fresh_handle() -> TestResult {
    let path = temp_db_path();
    let expected = non_utf8_payload();
    {
        let backend = sqlite_backend(&path).await?;
        let rec = BackendRecorder::new(backend.clone(), audit(backend.clone()), 1 << 20)
            .with_flush_bytes(64);
        let meta =
            SessionMeta::new("sqlite-s1", SessionKind::SshPty, "alice", "n1").with_geometry(80, 24);
        rec.start(&meta).await?;
        for piece in expected.chunks(37) {
            rec.write("sqlite-s1", piece).await?;
        }
        rec.close("sqlite-s1").await?;
        backend.close().await?;
    }
    // A completely fresh handle over the same file reads the identical byte sequence back.
    let backend = sqlite_backend(&path).await?;
    let store = RecordingStore::new(backend.clone());
    let idx = store.get("sqlite-s1").await?;
    assert_eq!(idx.size_bytes, expected.len() as u64);
    let events = store.stream_events("sqlite-s1", 0).await?;
    let got = pw_recording::format::reassemble_output(&events)?;
    assert_eq!(got, expected, "byte-exact roundtrip through SQLite");
    backend.close().await?;
    remove_db(&path)?;
    Ok(())
}

#[tokio::test]
async fn sqlite_partial_recording_is_recoverable_after_crash() -> TestResult {
    let path = temp_db_path();
    {
        // Start + write + flush, then drop without closing (a crash).
        let backend = sqlite_backend(&path).await?;
        let rec = BackendRecorder::new(backend.clone(), audit(backend.clone()), 1 << 20)
            .with_flush_bytes(1);
        rec.start(&SessionMeta::new(
            "sqlite-crash",
            SessionKind::SshPty,
            "u",
            "n",
        ))
        .await?;
        rec.write("sqlite-crash", b"half-a-session").await?;
        backend.close().await?;
    }
    let backend = sqlite_backend(&path).await?;
    let recovered = recover_interrupted(&backend).await?;
    assert_eq!(recovered, 1);
    let store = RecordingStore::new(backend.clone());
    let idx = store.get("sqlite-crash").await?;
    assert_eq!(
        idx.state,
        pw_recording::index::RecordingState::Interrupted,
        "crashed recording is recovered as interrupted (REQ-002)"
    );
    let events = store.stream_events("sqlite-crash", 0).await?;
    assert_eq!(
        pw_recording::format::reassemble_output(&events)?,
        b"half-a-session"
    );
    backend.close().await?;
    remove_db(&path)?;
    Ok(())
}

/// Postgres roundtrip + a burst of small chunks on the unwatched `recordings/chunks/` prefix. Gated
/// on `PATHWARD_TEST_PG_URL` (design §2 LISTEN/NOTIFY pressure risk — chunk creates target
/// a prefix no watcher subscribes to, so a high create rate must simply complete).
#[tokio::test]
#[ignore = "requires PostgreSQL; owned by Task 14 integration runner"]
async fn pg_roundtrip_and_chunk_burst() -> TestResult {
    let url = std::env::var("PATHWARD_TEST_PG_URL")?;
    let backend: Arc<dyn Backend> = pw_backend_pg::PgBackend::connect(&url).await?;
    let id = format!("pg-s-{}", std::process::id());
    let rec =
        BackendRecorder::new(backend.clone(), audit(backend.clone()), 1 << 20).with_flush_bytes(1);
    let meta = SessionMeta::new(&id, SessionKind::SshPty, "alice", "n1");
    rec.start(&meta).await?;
    // 500 tiny writes → 500 chunk creates on the unwatched prefix.
    let mut expected = Vec::new();
    for i in 0..500u32 {
        let b = [(i % 251) as u8];
        rec.write(&id, &b).await?;
        expected.extend_from_slice(&b);
    }
    rec.close(&id).await?;

    let store = RecordingStore::new(backend.clone());
    let events = store.stream_events(&id, 0).await?;
    assert_eq!(pw_recording::format::reassemble_output(&events)?, expected);
    // Clean up the test recording.
    let (cs, ce) = pw_recording::index::chunk_range(&id);
    backend.delete_range(&cs, &ce).await?;
    let idx = store.get(&id).await?;
    backend.delete(&idx.key()).await?;
    backend.close().await?;
    Ok(())
}

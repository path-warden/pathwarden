//! Backend durability matrix for recordings (specs/session-recording; REQ-002, REQ-003, task 9).
//!
//! These exercise the recorder/store against real durable backends: SQLite always, Postgres when
//! `PG_TEST_URL` is set (matching `pw-backend-pg`'s own test gating).
#![allow(clippy::unwrap_used)]

use pw_audit::{BufferLog, Log};
use pw_backend::Backend;
use pw_recording::{recover_interrupted, BackendRecorder, RecordingStore};
use pw_session::{Recorder, SessionKind, SessionMeta};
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

fn audit() -> Arc<dyn Log> {
    Arc::new(BufferLog::new(256))
}

fn non_utf8_payload() -> Vec<u8> {
    // Every byte value, so any UTF-8-lossy path would corrupt it — proving byte-exactness (REQ-003).
    (0u8..=255).cycle().take(4096).collect()
}

async fn sqlite_backend(path: &str) -> Arc<dyn Backend> {
    pw_backend_sqlite::SqliteBackend::open(path).await.unwrap()
}

#[tokio::test]
async fn sqlite_roundtrip_survives_a_fresh_handle() {
    let path = temp_db_path();
    let expected = non_utf8_payload();
    {
        let backend = sqlite_backend(&path).await;
        let rec = BackendRecorder::new(backend.clone(), audit(), 1 << 20).with_flush_bytes(64);
        let meta = SessionMeta::new("sqlite-s1", SessionKind::SshPty, "alice", "n1").with_geometry(80, 24);
        rec.start(&meta).await.unwrap();
        for piece in expected.chunks(37) {
            rec.write("sqlite-s1", piece).await.unwrap();
        }
        rec.close("sqlite-s1").await.unwrap();
        backend.close().await.unwrap();
    }
    // A completely fresh handle over the same file reads the identical byte sequence back.
    let backend = sqlite_backend(&path).await;
    let store = RecordingStore::new(backend.clone());
    let idx = store.get("sqlite-s1").await.unwrap();
    assert_eq!(idx.size_bytes, expected.len() as u64);
    let events = store.stream_events("sqlite-s1", 0).await.unwrap();
    let got = pw_recording::format::reassemble_output(&events).unwrap();
    assert_eq!(got, expected, "byte-exact roundtrip through SQLite");
    backend.close().await.unwrap();
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn sqlite_partial_recording_is_recoverable_after_crash() {
    let path = temp_db_path();
    {
        // Start + write + flush, then drop without closing (a crash).
        let backend = sqlite_backend(&path).await;
        let rec = BackendRecorder::new(backend.clone(), audit(), 1 << 20).with_flush_bytes(1);
        rec.start(&SessionMeta::new("sqlite-crash", SessionKind::SshPty, "u", "n"))
            .await
            .unwrap();
        rec.write("sqlite-crash", b"half-a-session").await.unwrap();
        backend.close().await.unwrap();
    }
    let backend = sqlite_backend(&path).await;
    let recovered = recover_interrupted(&backend).await.unwrap();
    assert_eq!(recovered, 1);
    let store = RecordingStore::new(backend.clone());
    let idx = store.get("sqlite-crash").await.unwrap();
    assert_eq!(
        idx.state,
        pw_recording::index::RecordingState::Interrupted,
        "crashed recording is recovered as interrupted (REQ-002)"
    );
    let events = store.stream_events("sqlite-crash", 0).await.unwrap();
    assert_eq!(
        pw_recording::format::reassemble_output(&events).unwrap(),
        b"half-a-session"
    );
    backend.close().await.unwrap();
    let _ = std::fs::remove_file(&path);
}

/// Postgres roundtrip + a burst of small chunks on the unwatched `recordings/chunks/` prefix. Gated
/// on `PG_TEST_URL`; a no-op when unset (design §2 LISTEN/NOTIFY pressure risk — chunk creates target
/// a prefix no watcher subscribes to, so a high create rate must simply complete).
#[tokio::test]
async fn pg_roundtrip_and_chunk_burst() {
    let Ok(url) = std::env::var("PG_TEST_URL") else {
        eprintln!("PG_TEST_URL unset; skipping Postgres recording matrix test");
        return;
    };
    let backend: Arc<dyn Backend> = pw_backend_pg::PgBackend::connect(&url).await.unwrap();
    let id = format!("pg-s-{}", std::process::id());
    let rec = BackendRecorder::new(backend.clone(), audit(), 1 << 20).with_flush_bytes(1);
    let meta = SessionMeta::new(&id, SessionKind::SshPty, "alice", "n1");
    rec.start(&meta).await.unwrap();
    // 500 tiny writes → 500 chunk creates on the unwatched prefix.
    let mut expected = Vec::new();
    for i in 0..500u32 {
        let b = [(i % 251) as u8];
        rec.write(&id, &b).await.unwrap();
        expected.extend_from_slice(&b);
    }
    rec.close(&id).await.unwrap();

    let store = RecordingStore::new(backend.clone());
    let events = store.stream_events(&id, 0).await.unwrap();
    assert_eq!(
        pw_recording::format::reassemble_output(&events).unwrap(),
        expected
    );
    // Clean up the test recording.
    let (cs, ce) = pw_recording::index::chunk_range(&id);
    backend.delete_range(&cs, &ce).await.unwrap();
    let idx = store.get(&id).await.unwrap();
    backend.delete(&idx.key()).await.unwrap();
    backend.close().await.unwrap();
}

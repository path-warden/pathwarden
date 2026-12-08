//! The recording read side (specs/session-recording §3.2; REQ-018, REQ-024, REQ-027, REQ-028).
//!
//! [`RecordingStore`] lists and filters index records (newest-first, cursor-paginated), fetches a
//! single record, streams a recording's events in order (optionally resuming from a sequence), and
//! renders a full asciicast `.cast` for export.

use crate::format::{AsciicastHeader, StoredEvent};
use crate::index::{
    chunk_key, chunk_range, index_range, ListFilter, RecordingIndex, RecordingState,
};
use pw_backend::Backend;
use pw_errs::{Error, Result};
use std::sync::Arc;

/// A page request: return records after `cursor` (an index key from a prior page), up to `limit`.
#[derive(Debug, Clone, Default)]
pub struct Page {
    /// The index key of the last record on the previous page; `None` starts from the newest.
    pub cursor: Option<String>,
    /// Maximum records to return; `0` means no limit.
    pub limit: usize,
}

/// Read-side access to durable recordings.
pub struct RecordingStore {
    backend: Arc<dyn Backend>,
}

impl RecordingStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        RecordingStore { backend }
    }

    /// All non-deleting index records, decoded, in ascending time order.
    async fn all_records(&self) -> Result<Vec<RecordingIndex>> {
        let (start, end) = index_range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let idx = RecordingIndex::from_bytes(&item.value)?;
            if idx.state != RecordingState::Deleting {
                out.push(idx);
            }
        }
        Ok(out)
    }

    /// Fetch one recording's metadata by session id. Records claimed by retention (`Deleting`) and
    /// absent records both surface as [`Error::NotFound`].
    pub async fn get(&self, session_id: &str) -> Result<RecordingIndex> {
        self.all_records()
            .await?
            .into_iter()
            .find(|idx| idx.session_id == session_id)
            .ok_or_else(|| Error::not_found(format!("recording {session_id}")))
    }

    /// List recordings newest-first, filtered and paginated (REQ-018). The returned records are in
    /// descending start-time order; `page.cursor` continues after the last record of a prior page.
    pub async fn list(&self, filter: &ListFilter, page: &Page) -> Result<Vec<RecordingIndex>> {
        let mut records = self.all_records().await?;
        // Newest-first (index records come back ascending by time).
        records.reverse();
        records.retain(|idx| filter.matches(idx));

        let start_at = match &page.cursor {
            Some(cursor) => match records.iter().position(|idx| &idx.key() == cursor) {
                Some(pos) => pos + 1,  // strictly after the cursor
                None => records.len(), // unknown cursor → empty tail
            },
            None => 0,
        };
        let tail = &records[start_at.min(records.len())..];
        let taken = if page.limit == 0 {
            tail.to_vec()
        } else {
            tail.iter().take(page.limit).cloned().collect()
        };
        Ok(taken)
    }

    /// Stream a recording's events in order, resuming from `from_seq` (0 for the whole recording)
    /// (REQ-027). Ordering follows the seq-padded chunk keys and the in-chunk line order.
    pub async fn stream_events(&self, session_id: &str, from_seq: u64) -> Result<Vec<StoredEvent>> {
        let (_, end) = chunk_range(session_id);
        let start = chunk_key(session_id, from_seq);
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut events = Vec::new();
        for item in items {
            for line in String::from_utf8_lossy(&item.value).lines() {
                if !line.trim().is_empty() {
                    events.push(StoredEvent::from_json_line(line)?);
                }
            }
        }
        Ok(events)
    }

    /// Render the full recording as an asciicast v2 `.cast` document: a header line built from the
    /// index followed by one event line per stored event (REQ-028).
    pub async fn export_cast(&self, session_id: &str) -> Result<String> {
        let idx = self.get(session_id).await?;
        let title = format!("{:?} {}@{}", idx.kind, idx.user, idx.target);
        let header = AsciicastHeader::new(idx.cols, idx.rows, idx.started_ms / 1000, Some(title));
        let mut out = String::new();
        out.push_str(&header.to_json_line()?);
        out.push('\n');
        for ev in self.stream_events(session_id, 0).await? {
            out.push_str(&ev.to_asciicast_line()?);
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BackendRecorder;
    use pw_audit::BackendLog;
    use pw_backend::{Backend, MemoryBackend};
    use pw_session::{Recorder, SessionKind, SessionMeta};
    use pw_test_support::{required, TestResult};

    async fn record_session(
        rec: &BackendRecorder,
        id: &str,
        kind: SessionKind,
        user: &str,
        target: &str,
        output: &[u8],
    ) -> TestResult {
        let meta = SessionMeta::new(id, kind, user, target);
        rec.start(&meta).await?;
        rec.write(id, output).await?;
        rec.close(id).await?;
        Ok(())
    }

    fn recorder(backend: Arc<dyn Backend>) -> BackendRecorder {
        BackendRecorder::new(backend.clone(), Arc::new(BackendLog::new(backend)), 1 << 20)
            .with_flush_bytes(4)
    }

    #[tokio::test]
    async fn get_returns_record_or_not_found() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let rec = recorder(backend.clone());
        record_session(&rec, "s1", SessionKind::SshPty, "alice", "n1", b"hi").await?;
        let store = RecordingStore::new(backend.clone());
        assert_eq!(store.get("s1").await?.user, "alice");
        assert!(matches!(store.get("ghost").await, Err(Error::NotFound(_))));
        Ok(())
    }

    #[tokio::test]
    async fn list_filters_by_user_target_and_kind() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let rec = recorder(backend.clone());
        record_session(&rec, "a", SessionKind::SshPty, "alice", "n1", b"x").await?;
        record_session(&rec, "b", SessionKind::SshExec, "bob", "n2", b"y").await?;
        record_session(&rec, "c", SessionKind::Pathway, "alice", "pw-1", b"z").await?;
        let store = RecordingStore::new(backend.clone());

        let by_user = store
            .list(
                &ListFilter {
                    user: Some("alice".into()),
                    ..Default::default()
                },
                &Page::default(),
            )
            .await?;
        assert_eq!(by_user.len(), 2);
        assert!(by_user.iter().all(|i| i.user == "alice"));

        let by_kind = store
            .list(
                &ListFilter {
                    kind: Some(SessionKind::Pathway),
                    ..Default::default()
                },
                &Page::default(),
            )
            .await?;
        assert_eq!(by_kind.len(), 1);
        assert_eq!(by_kind[0].session_id, "c");

        let by_target = store
            .list(
                &ListFilter {
                    target: Some("n2".into()),
                    ..Default::default()
                },
                &Page::default(),
            )
            .await?;
        assert_eq!(by_target.len(), 1);
        assert_eq!(by_target[0].session_id, "b");
        Ok(())
    }

    #[tokio::test]
    async fn list_is_newest_first_and_paginates_without_overlap() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let rec = recorder(backend.clone());
        // Distinct start times so the ordering is deterministic.
        for id in ["r1", "r2", "r3", "r4"] {
            record_session(&rec, id, SessionKind::SshPty, "u", "n", b"o").await?;
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let store = RecordingStore::new(backend.clone());
        let all = store.list(&ListFilter::default(), &Page::default()).await?;
        assert_eq!(
            all.iter().map(|i| i.session_id.clone()).collect::<Vec<_>>(),
            vec!["r4", "r3", "r2", "r1"],
            "newest-first"
        );

        let page1 = store
            .list(
                &ListFilter::default(),
                &Page {
                    cursor: None,
                    limit: 2,
                },
            )
            .await?;
        assert_eq!(
            page1
                .iter()
                .map(|i| i.session_id.clone())
                .collect::<Vec<_>>(),
            vec!["r4", "r3"]
        );
        let cursor = page1[1].key();
        let page2 = store
            .list(
                &ListFilter::default(),
                &Page {
                    cursor: Some(cursor),
                    limit: 2,
                },
            )
            .await?;
        assert_eq!(
            page2
                .iter()
                .map(|i| i.session_id.clone())
                .collect::<Vec<_>>(),
            vec!["r2", "r1"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn stream_events_is_ordered_and_resumable() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let rec = recorder(backend.clone()); // flush every 4 bytes → several chunks
        let meta = SessionMeta::new("s", SessionKind::SshPty, "u", "n");
        rec.start(&meta).await?;
        for piece in ["0000", "1111", "2222", "3333"] {
            rec.write("s", piece.as_bytes()).await?;
        }
        rec.close("s").await?;
        let store = RecordingStore::new(backend.clone());

        let all = store.stream_events("s", 0).await?;
        let joined: Vec<u8> = crate::format::reassemble_output(&all)?;
        assert_eq!(joined, b"0000111122223333");

        // Resuming from a later sequence yields a strict suffix of the chunks.
        let from2 = store.stream_events("s", 2).await?;
        assert!(from2.len() < all.len(), "resuming skips earlier chunks");
        let suffix: Vec<u8> = crate::format::reassemble_output(&from2)?;
        assert!(b"0000111122223333".ends_with(&suffix[..]));
        Ok(())
    }

    #[tokio::test]
    async fn export_cast_starts_with_header_then_events() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let rec = recorder(backend.clone());
        let meta =
            SessionMeta::new("s", SessionKind::SshPty, "alice", "node-7").with_geometry(100, 30);
        rec.start(&meta).await?;
        rec.write("s", b"hello\r\n").await?;
        rec.close("s").await?;
        let store = RecordingStore::new(backend.clone());

        let cast = store.export_cast("s").await?;
        let mut lines = cast.lines();
        let header: serde_json::Value =
            serde_json::from_str(required(lines.next(), "cast header")?)?;
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 100);
        assert_eq!(header["height"], 30);
        // Every remaining line is a valid asciicast event array.
        let mut saw_output = false;
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let ev: serde_json::Value = serde_json::from_str(line)?;
            assert!(ev.is_array());
            if ev[1] == "o" {
                saw_output = true;
                assert_eq!(ev[2], "hello\r\n");
            }
        }
        assert!(saw_output);
        Ok(())
    }
}

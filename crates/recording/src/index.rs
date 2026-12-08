//! Recording metadata index (specs/session-recording §4; REQ-016..REQ-019).
//!
//! Each recording has one index record under a time-ordered key, plus its chunk stream under a
//! per-session prefix. The index is the system of record for listing, filtering, and a recording's
//! lifecycle state; chunks hold the transcript.

use pw_errs::{Error, Result};
use pw_session::{CloseReason, SessionKind, SessionMeta};
use serde::{Deserialize, Serialize};

/// Prefix for index records.
pub const INDEX_PREFIX: &str = "recordings/index/";
/// Prefix for a recording's chunk stream (session id is appended, then the zero-padded sequence).
pub const CHUNKS_PREFIX: &str = "recordings/chunks/";

/// The lifecycle state of a recording (REQ-016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingState {
    /// Being written (no orderly close yet). A record left `Active` after the process exited is a
    /// crashed/interrupted recording (REQ-002).
    Active,
    /// Finalized normally.
    Closed,
    /// Hit the configured size cap; appends stopped (REQ-004).
    Truncated,
    /// A write failed under best-effort policy; the transcript is partial (REQ-020).
    Interrupted,
    /// Claimed by the retention sweep for deletion (REQ-036).
    Deleting,
}

/// The metadata record for one recording (REQ-016, REQ-017).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingIndex {
    pub session_id: String,
    pub kind: SessionKind,
    pub user: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub started_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<u64>,
    pub state: RecordingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReason>,
    pub size_bytes: u64,
    pub chunk_count: u64,
    /// Initial terminal geometry, for the asciicast header.
    pub cols: u16,
    pub rows: u16,
}

impl RecordingIndex {
    /// A fresh `Active` record from session metadata and its start time.
    pub fn active(meta: &SessionMeta, started_ms: u64) -> Self {
        RecordingIndex {
            session_id: meta.session_id.clone(),
            kind: meta.kind,
            user: meta.user.clone(),
            target: meta.target.clone(),
            command: meta.command.clone(),
            started_ms,
            ended_ms: None,
            state: RecordingState::Active,
            close_reason: None,
            size_bytes: 0,
            chunk_count: 0,
            cols: meta.cols,
            rows: meta.rows,
        }
    }

    /// This record's backend key.
    pub fn key(&self) -> String {
        index_key(self.started_ms, &self.session_id)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| Error::internal(format!("index encode: {e}")))
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        serde_json::from_slice(b).map_err(|e| Error::internal(format!("index decode: {e}")))
    }
}

/// The time-ordered index key: `recordings/index/{started_ms:013}-{session_id}`. Thirteen digits
/// keep millisecond timestamps sorted lexicographically well past the year 2286.
pub fn index_key(started_ms: u64, session_id: &str) -> String {
    format!("{INDEX_PREFIX}{started_ms:013}-{session_id}")
}

/// A recording's chunk key: `recordings/chunks/{session_id}/{seq:010}` (seq-ordered).
pub fn chunk_key(session_id: &str, seq: u64) -> String {
    format!("{CHUNKS_PREFIX}{session_id}/{seq:010}")
}

/// The half-open `[start, end)` range covering every index record.
pub fn index_range() -> (String, String) {
    (INDEX_PREFIX.to_string(), prefix_end(INDEX_PREFIX))
}

/// The half-open `[start, end)` range covering every chunk of `session_id`.
pub fn chunk_range(session_id: &str) -> (String, String) {
    let prefix = format!("{CHUNKS_PREFIX}{session_id}/");
    let end = prefix_end(&prefix);
    (prefix, end)
}

/// The smallest key strictly greater than every key with `prefix`, by incrementing its last byte
/// (matching the codebase's range convention, e.g. `pw_rbac`'s role range).
fn prefix_end(prefix: &str) -> String {
    let mut bytes = prefix.as_bytes().to_vec();
    if let Some(last) = bytes.last_mut() {
        *last = last.saturating_add(1);
    }
    String::from_utf8(bytes).unwrap_or_else(|_| format!("{prefix}\u{7f}"))
}

/// A filter over the recording index (REQ-018).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilter {
    pub user: Option<String>,
    pub target: Option<String>,
    pub kind: Option<SessionKind>,
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
}

impl ListFilter {
    /// Whether `idx` satisfies every set predicate.
    pub fn matches(&self, idx: &RecordingIndex) -> bool {
        if let Some(u) = &self.user {
            if &idx.user != u {
                return false;
            }
        }
        if let Some(t) = &self.target {
            if &idx.target != t {
                return false;
            }
        }
        if let Some(k) = &self.kind {
            if idx.kind != *k {
                return false;
            }
        }
        if let Some(from) = self.from_ms {
            if idx.started_ms < from {
                return false;
            }
        }
        if let Some(to) = self.to_ms {
            if idx.started_ms > to {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn meta() -> SessionMeta {
        SessionMeta::new("sess-1", SessionKind::SshPty, "alice", "node-7").with_geometry(120, 40)
    }

    #[test]
    fn index_keys_sort_by_time_then_id() {
        let a = index_key(1_000, "z");
        let b = index_key(2_000, "a");
        assert!(a < b, "earlier start sorts first regardless of id");
        // 13-digit zero padding keeps numeric and lexicographic order aligned.
        assert!(index_key(9, "x") < index_key(10, "x"));
    }

    #[test]
    fn chunk_keys_sort_by_seq() {
        assert!(chunk_key("s", 9) < chunk_key("s", 10));
        assert!(chunk_key("s", 0) < chunk_key("s", 1_000_000));
    }

    #[test]
    fn chunk_range_covers_only_that_session() {
        let (start, end) = chunk_range("s1");
        assert_eq!(start, "recordings/chunks/s1/");
        // Every chunk key of s1 is within [start, end); a sibling session's keys are not.
        let k = chunk_key("s1", 5);
        assert!(k.as_str() >= start.as_str() && k.as_str() < end.as_str());
        let other = chunk_key("s2", 0);
        assert!(!(other.as_str() >= start.as_str() && other.as_str() < end.as_str()));
    }

    #[test]
    fn index_range_covers_index_keys() {
        let (start, end) = index_range();
        let k = index_key(1234, "s");
        assert!(k.as_str() >= start.as_str() && k.as_str() < end.as_str());
    }

    #[test]
    fn active_record_roundtrips() -> TestResult {
        let idx = RecordingIndex::active(&meta(), 1751856000000);
        assert_eq!(idx.state, RecordingState::Active);
        assert_eq!(idx.cols, 120);
        assert_eq!(idx.key(), index_key(1751856000000, "sess-1"));
        let bytes = idx.to_bytes()?;
        assert_eq!(RecordingIndex::from_bytes(&bytes)?, idx);
        Ok(())
    }

    #[test]
    fn filter_matches_on_each_field() {
        let idx = RecordingIndex::active(&meta(), 1_000);
        assert!(ListFilter::default().matches(&idx));
        assert!(ListFilter {
            user: Some("alice".into()),
            ..Default::default()
        }
        .matches(&idx));
        assert!(!ListFilter {
            user: Some("bob".into()),
            ..Default::default()
        }
        .matches(&idx));
        assert!(ListFilter {
            kind: Some(SessionKind::SshPty),
            ..Default::default()
        }
        .matches(&idx));
        assert!(!ListFilter {
            kind: Some(SessionKind::Pathway),
            ..Default::default()
        }
        .matches(&idx));
        // Time window bounds are inclusive.
        assert!(ListFilter {
            from_ms: Some(1_000),
            to_ms: Some(1_000),
            ..Default::default()
        }
        .matches(&idx));
        assert!(!ListFilter {
            from_ms: Some(1_001),
            ..Default::default()
        }
        .matches(&idx));
    }
}

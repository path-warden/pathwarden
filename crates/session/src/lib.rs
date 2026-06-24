//! Session recording interface (design.md §3.8; Requirement 11.4, 13.4).
//!
//! Recording is optional: the SSH/app services accept any [`Recorder`]. [`NoopRecorder`] disables
//! recording; [`BufferRecorder`] keeps session bytes in memory for tests.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_errs::Result;
use std::collections::HashMap;

/// The session-recording contract.
#[async_trait]
pub trait Recorder: Send + Sync {
    /// Append `chunk` to the recording for `session_id`.
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()>;
    /// Finalize the recording for `session_id`.
    async fn close(&self, session_id: &str) -> Result<()>;
}

/// A recorder that discards everything.
pub struct NoopRecorder;

#[async_trait]
impl Recorder for NoopRecorder {
    async fn write(&self, _session_id: &str, _chunk: &[u8]) -> Result<()> {
        Ok(())
    }
    async fn close(&self, _session_id: &str) -> Result<()> {
        Ok(())
    }
}

/// A recorder that accumulates session bytes in memory.
#[derive(Default)]
pub struct BufferRecorder {
    sessions: Mutex<HashMap<String, Vec<u8>>>,
    closed: Mutex<Vec<String>>,
}

impl BufferRecorder {
    pub fn new() -> Self {
        Self::default()
    }
    /// Recorded bytes for `session_id`.
    pub fn recorded(&self, session_id: &str) -> Vec<u8> {
        self.sessions
            .lock()
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }
    /// Whether `session_id` was closed.
    pub fn was_closed(&self, session_id: &str) -> bool {
        self.closed.lock().iter().any(|s| s == session_id)
    }
}

#[async_trait]
impl Recorder for BufferRecorder {
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()> {
        self.sessions
            .lock()
            .entry(session_id.to_string())
            .or_default()
            .extend_from_slice(chunk);
        Ok(())
    }
    async fn close(&self, session_id: &str) -> Result<()> {
        self.closed.lock().push(session_id.to_string());
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn buffer_recorder_accumulates_and_closes() {
        let r = BufferRecorder::new();
        r.write("s1", b"hello ").await.unwrap();
        r.write("s1", b"world").await.unwrap();
        assert_eq!(r.recorded("s1"), b"hello world");
        assert!(!r.was_closed("s1"));
        r.close("s1").await.unwrap();
        assert!(r.was_closed("s1"));
    }

    #[tokio::test]
    async fn noop_recorder_is_inert() {
        let r = NoopRecorder;
        assert!(r.write("s", b"x").await.is_ok());
        assert!(r.close("s").await.is_ok());
    }
}

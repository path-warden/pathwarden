//! Session recording interface (design.md §3.8; Requirement 11.4, 13.4; specs/session-recording §3.1).
//!
//! Recording is optional: the SSH/app services accept any [`Recorder`]. [`NoopRecorder`] disables
//! recording; [`BufferRecorder`] keeps session bytes (and lifecycle events) in memory for tests.
//!
//! The contract carries just enough structure for a durable recorder to build a replayable
//! transcript: [`Recorder::start`] opens a recording with its [`SessionMeta`], [`Recorder::write`]
//! appends output bytes, [`Recorder::resize`] records terminal-geometry changes, and
//! [`Recorder::close_with`] finalizes with a [`CloseReason`]. All of the lifecycle methods have
//! default no-op/delegating implementations so a byte-only recorder (or an existing call site) keeps
//! compiling and behaving unchanged.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod execution;
pub use execution::ExecutionAudit;

pub mod app;
pub mod forwarded;
pub mod guard;

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_errs::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// What kind of interactive session a recording captures (specs/session-recording; REQ-016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionKind {
    /// An interactive SSH session with a PTY.
    SshPty,
    /// A non-interactive SSH `exec` command.
    SshExec,
    /// An SSH shell request without a PTY.
    SshShell,
    /// A Pathway (ephemeral-compute) agent session.
    Pathway,
}

/// Why a recording was finalized (specs/session-recording; REQ-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloseReason {
    /// The session ended normally.
    Normal,
    /// The session was torn down by a lock.
    LockTeardown,
    /// The recording ended without an orderly close (crash/interruption).
    Interrupted,
}

/// Metadata describing a recording, supplied once at [`Recorder::start`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMeta {
    pub session_id: String,
    pub kind: SessionKind,
    /// The authenticated identity that opened the session.
    pub user: String,
    /// The target resource (node/pathway identifier).
    pub target: String,
    /// The command line, for `exec` sessions.
    pub command: Option<String>,
    /// Initial terminal geometry (columns, rows); `(0, 0)` when not a PTY.
    pub cols: u16,
    pub rows: u16,
}

impl SessionMeta {
    /// A metadata record with no command and no geometry (suitable for `exec`/non-PTY sessions).
    pub fn new(
        session_id: impl Into<String>,
        kind: SessionKind,
        user: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        SessionMeta {
            session_id: session_id.into(),
            kind,
            user: user.into(),
            target: target.into(),
            command: None,
            cols: 0,
            rows: 0,
        }
    }

    /// Builder: set the exec command line.
    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// Builder: set the initial terminal geometry.
    pub fn with_geometry(mut self, cols: u16, rows: u16) -> Self {
        self.cols = cols;
        self.rows = rows;
        self
    }
}

/// The session-recording contract.
///
/// Durable sinks own admitted bytes independently of caller futures. Volatile/disabled sinks
/// cannot satisfy strict admission; asynchronous failure and interruption are explicit capabilities.
#[async_trait]
pub trait Recorder: Send + Sync {
    /// Whether this sink can acknowledge durable transcript storage. Volatile and disabled sinks
    /// cannot satisfy strict enabled recording.
    fn is_durable(&self) -> bool {
        false
    }
    /// Wait for the first asynchronous recording failure, including an idle flush or worker exit.
    /// Cancelling this wait must not cancel persistence or discard unacknowledged bytes.
    async fn failed(&self, _session_id: &str) -> pw_errs::Error {
        std::future::pending().await
    }
    /// Signal an unrecoverable producer/transport interruption without relying on a caller future.
    /// Durable implementations own the resulting bounded flush and interrupted finalization.
    fn interrupt(&self, _session_id: &str) -> Result<()> {
        Err(pw_errs::Error::unavailable(
            "recorder cannot own interruption",
        ))
    }
    /// Stop owned recording workers after bounded interrupted finalization.
    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
    /// Begin a recording. Called once before any [`write`](Recorder::write). Default: no-op.
    async fn start(&self, _meta: &SessionMeta) -> Result<()> {
        Ok(())
    }
    /// Append output `chunk` to the recording for `session_id`.
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()>;
    /// Record a terminal resize for `session_id`. Default: no-op.
    async fn resize(&self, _session_id: &str, _cols: u16, _rows: u16) -> Result<()> {
        Ok(())
    }
    /// Finalize the recording for `session_id` with an explicit reason. Default: delegate to
    /// [`close`](Recorder::close), discarding the reason.
    async fn close_with(&self, session_id: &str, _reason: CloseReason) -> Result<()> {
        self.close(session_id).await
    }
    /// Finalize the recording for `session_id`. Equivalent to `close_with(_, CloseReason::Normal)`
    /// for recorders that do not override [`close_with`](Recorder::close_with).
    async fn close(&self, session_id: &str) -> Result<()>;
}

/// A recorder that discards everything.
pub struct NoopRecorder;

#[async_trait]
impl Recorder for NoopRecorder {
    fn interrupt(&self, _session_id: &str) -> Result<()> {
        Ok(())
    }
    async fn write(&self, _session_id: &str, _chunk: &[u8]) -> Result<()> {
        Ok(())
    }
    async fn close(&self, _session_id: &str) -> Result<()> {
        Ok(())
    }
}

/// A lifecycle event captured by [`BufferRecorder`], for test assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BufferEvent {
    Started(SessionMeta),
    Resized { cols: u16, rows: u16 },
    Closed(CloseReason),
}

/// A recorder that accumulates session bytes and lifecycle events in memory.
#[derive(Default)]
pub struct BufferRecorder {
    sessions: Mutex<HashMap<String, Vec<u8>>>,
    closed: Mutex<Vec<String>>,
    events: Mutex<HashMap<String, Vec<BufferEvent>>>,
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
    /// Lifecycle events recorded for `session_id`, in order.
    pub fn events(&self, session_id: &str) -> Vec<BufferEvent> {
        self.events
            .lock()
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }

    fn push_event(&self, session_id: &str, event: BufferEvent) {
        self.events
            .lock()
            .entry(session_id.to_string())
            .or_default()
            .push(event);
    }
}

#[async_trait]
impl Recorder for BufferRecorder {
    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        self.push_event(&meta.session_id, BufferEvent::Started(meta.clone()));
        Ok(())
    }
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()> {
        self.sessions
            .lock()
            .entry(session_id.to_string())
            .or_default()
            .extend_from_slice(chunk);
        Ok(())
    }
    async fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        self.push_event(session_id, BufferEvent::Resized { cols, rows });
        Ok(())
    }
    async fn close_with(&self, session_id: &str, reason: CloseReason) -> Result<()> {
        self.closed.lock().push(session_id.to_string());
        self.push_event(session_id, BufferEvent::Closed(reason));
        Ok(())
    }
    async fn close(&self, session_id: &str) -> Result<()> {
        self.close_with(session_id, CloseReason::Normal).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn buffer_recorder_accumulates_and_closes() -> TestResult {
        let r = BufferRecorder::new();
        r.write("s1", b"hello ").await?;
        r.write("s1", b"world").await?;
        assert_eq!(r.recorded("s1"), b"hello world");
        assert!(!r.was_closed("s1"));
        r.close("s1").await?;
        assert!(r.was_closed("s1"));
        Ok(())
    }

    #[tokio::test]
    async fn noop_recorder_is_inert() {
        let r = NoopRecorder;
        assert!(r.write("s", b"x").await.is_ok());
        assert!(r.close("s").await.is_ok());
        // The default lifecycle methods are also inert and infallible.
        let meta = SessionMeta::new("s", SessionKind::SshExec, "alice", "node-1");
        assert!(r.start(&meta).await.is_ok());
        assert!(r.resize("s", 80, 24).await.is_ok());
        assert!(r.close_with("s", CloseReason::LockTeardown).await.is_ok());
    }

    #[tokio::test]
    async fn buffer_recorder_captures_lifecycle_events() -> TestResult {
        let r = BufferRecorder::new();
        let meta =
            SessionMeta::new("s1", SessionKind::SshPty, "alice", "node-7").with_geometry(120, 40);
        r.start(&meta).await?;
        r.write("s1", b"$ ").await?;
        r.resize("s1", 140, 50).await?;
        r.close_with("s1", CloseReason::LockTeardown).await?;

        let events = r.events("s1");
        assert_eq!(
            events,
            vec![
                BufferEvent::Started(meta),
                BufferEvent::Resized {
                    cols: 140,
                    rows: 50
                },
                BufferEvent::Closed(CloseReason::LockTeardown),
            ]
        );
        assert!(r.was_closed("s1"));
        assert_eq!(r.recorded("s1"), b"$ ");
        Ok(())
    }

    #[tokio::test]
    async fn default_close_with_delegates_to_close() -> TestResult {
        // A recorder that only implements the required methods still finalizes via close_with,
        // because the default close_with delegates to close().
        struct MinimalRecorder {
            closed: Mutex<Vec<String>>,
        }
        #[async_trait]
        impl Recorder for MinimalRecorder {
            async fn write(&self, _id: &str, _chunk: &[u8]) -> Result<()> {
                Ok(())
            }
            async fn close(&self, id: &str) -> Result<()> {
                self.closed.lock().push(id.to_string());
                Ok(())
            }
        }
        let r = MinimalRecorder {
            closed: Mutex::new(Vec::new()),
        };
        r.close_with("s", CloseReason::Interrupted).await?;
        assert_eq!(*r.closed.lock(), vec!["s".to_string()]);
        Ok(())
    }

    #[test]
    fn session_kind_serializes_kebab_case() -> TestResult {
        assert_eq!(serde_json::to_string(&SessionKind::SshPty)?, "\"ssh-pty\"");
        assert_eq!(
            serde_json::to_string(&SessionKind::SshExec)?,
            "\"ssh-exec\""
        );
        assert_eq!(
            serde_json::to_string(&SessionKind::SshShell)?,
            "\"ssh-shell\""
        );
        assert_eq!(serde_json::to_string(&SessionKind::Pathway)?, "\"pathway\"");
        Ok(())
    }

    #[test]
    fn close_reason_serializes_kebab_case() -> TestResult {
        assert_eq!(
            serde_json::to_string(&CloseReason::LockTeardown)?,
            "\"lock-teardown\""
        );
        Ok(())
    }
}

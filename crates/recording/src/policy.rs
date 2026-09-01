//! Failure-policy wrapper around a [`Recorder`] (specs/session-recording §3.2; REQ-005, REQ-020,
//! REQ-021, REQ-022).
//!
//! [`PolicyRecorder`] decides what happens when the wrapped recorder errors:
//!
//! - [`FailurePolicy::BestEffort`] — the session continues; the recording is finalized as
//!   `Interrupted`, one `recording.failed` audit event is emitted, and the recorder goes inert for
//!   that session (no repeated failures).
//! - [`FailurePolicy::Strict`] — a registered teardown hook is invoked to terminate the session, an
//!   audit event is emitted, and the error is surfaced. A `start` failure under strict is surfaced
//!   directly so the service refuses the session before any user I/O flows.

use async_trait::async_trait;
use dashmap::DashSet;
use pw_audit::{events, AuditEvent, Log};
use pw_errs::Result;
use pw_session::{CloseReason, Recorder, SessionMeta};
use std::sync::Arc;

/// How a recording write failure is handled mid-session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Keep the session alive; mark the recording interrupted.
    BestEffort,
    /// Terminate the session when recording cannot continue.
    Strict,
}

/// A hook invoked (under [`FailurePolicy::Strict`]) to terminate a session by id when recording
/// fails. The owning service registers one that closes the session's channels.
pub type TeardownHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Wraps a recorder with a [`FailurePolicy`].
pub struct PolicyRecorder {
    inner: Arc<dyn Recorder>,
    audit: Arc<dyn Log>,
    policy: FailurePolicy,
    teardown: Option<TeardownHook>,
    /// Sessions that have failed once and gone inert, so we stop calling `inner` for them.
    inert: DashSet<String>,
}

impl PolicyRecorder {
    pub fn new(inner: Arc<dyn Recorder>, audit: Arc<dyn Log>, policy: FailurePolicy) -> Self {
        PolicyRecorder {
            inner,
            audit,
            policy,
            teardown: None,
            inert: DashSet::new(),
        }
    }

    /// Register the strict-mode session teardown hook.
    pub fn with_teardown(mut self, hook: TeardownHook) -> Self {
        self.teardown = Some(hook);
        self
    }

    async fn emit_failed(&self, session_id: &str, detail: &str) {
        let ev = AuditEvent::new(events::RECORDING_FAILED)
            .with("session_id", session_id)
            .with("policy", format!("{:?}", self.policy))
            .with("detail", detail);
        if let Err(e) = self.audit.emit(ev).await {
            tracing::warn!("recording.failed audit emit failed: {e}");
        }
    }

    /// Handle a mid-session failure from `inner` for `session_id`. Returns `Ok(())` to let the
    /// session continue (best-effort) or the original error (strict, after invoking teardown).
    async fn handle_failure(&self, session_id: &str, err: pw_errs::Error) -> Result<()> {
        // Only the first failure per session acts; later ones are already inert.
        if !self.inert.insert(session_id.to_string()) {
            return match self.policy {
                FailurePolicy::BestEffort => Ok(()),
                FailurePolicy::Strict => Err(err),
            };
        }
        self.emit_failed(session_id, &err.to_string()).await;
        // Finalize the partial recording as interrupted (best-effort; ignore a secondary error).
        if let Err(close_error) = self
            .inner
            .close_with(session_id, CloseReason::Interrupted)
            .await
        {
            tracing::warn!("failed to finalize interrupted recording {session_id}: {close_error}");
        }
        match self.policy {
            FailurePolicy::BestEffort => Ok(()),
            FailurePolicy::Strict => {
                if let Some(hook) = &self.teardown {
                    hook(session_id);
                }
                Err(err)
            }
        }
    }
}

#[async_trait]
impl Recorder for PolicyRecorder {
    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        match self.inner.start(meta).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // No session I/O has flowed yet. Strict surfaces the error so the service refuses the
                // session (REQ-022); best-effort proceeds unrecorded with the session inert.
                self.emit_failed(&meta.session_id, &e.to_string()).await;
                match self.policy {
                    FailurePolicy::BestEffort => {
                        self.inert.insert(meta.session_id.clone());
                        Ok(())
                    }
                    FailurePolicy::Strict => Err(e),
                }
            }
        }
    }

    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()> {
        if self.inert.contains(session_id) {
            return Ok(());
        }
        match self.inner.write(session_id, chunk).await {
            Ok(()) => Ok(()),
            Err(e) => self.handle_failure(session_id, e).await,
        }
    }

    async fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        if self.inert.contains(session_id) {
            return Ok(());
        }
        match self.inner.resize(session_id, cols, rows).await {
            Ok(()) => Ok(()),
            Err(e) => self.handle_failure(session_id, e).await,
        }
    }

    async fn close_with(&self, session_id: &str, reason: CloseReason) -> Result<()> {
        // If the session already failed, the recording was finalized as interrupted; just clear the
        // marker so it does not leak.
        if self.inert.remove(session_id).is_some() {
            return Ok(());
        }
        match self.inner.close_with(session_id, reason).await {
            Ok(()) => Ok(()),
            Err(e) => {
                self.emit_failed(session_id, &e.to_string()).await;
                match self.policy {
                    FailurePolicy::BestEffort => Ok(()),
                    FailurePolicy::Strict => Err(e),
                }
            }
        }
    }

    async fn close(&self, session_id: &str) -> Result<()> {
        self.close_with(session_id, CloseReason::Normal).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use pw_audit::BufferLog;
    use pw_errs::Error;
    use pw_session::SessionKind;
    use pw_test_support::TestResult;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A recorder whose `write` fails when armed, recording every `close_with` reason it sees.
    #[derive(Default)]
    struct FlakyRecorder {
        fail_write: AtomicBool,
        fail_start: AtomicBool,
        closes: Mutex<Vec<CloseReason>>,
        writes: Mutex<usize>,
    }
    #[async_trait]
    impl Recorder for FlakyRecorder {
        async fn start(&self, _meta: &SessionMeta) -> Result<()> {
            if self.fail_start.load(Ordering::SeqCst) {
                Err(Error::unavailable("start boom"))
            } else {
                Ok(())
            }
        }
        async fn write(&self, _id: &str, _chunk: &[u8]) -> Result<()> {
            *self.writes.lock() += 1;
            if self.fail_write.load(Ordering::SeqCst) {
                Err(Error::unavailable("write boom"))
            } else {
                Ok(())
            }
        }
        async fn close_with(&self, _id: &str, reason: CloseReason) -> Result<()> {
            self.closes.lock().push(reason);
            Ok(())
        }
        async fn close(&self, id: &str) -> Result<()> {
            self.close_with(id, CloseReason::Normal).await
        }
    }

    fn meta(id: &str) -> SessionMeta {
        SessionMeta::new(id, SessionKind::SshPty, "u", "n")
    }

    #[tokio::test]
    async fn best_effort_degrades_inert_and_marks_interrupted() -> TestResult {
        let inner = Arc::new(FlakyRecorder::default());
        inner.fail_write.store(true, Ordering::SeqCst);
        let audit = Arc::new(BufferLog::new(32));
        let pol = PolicyRecorder::new(inner.clone(), audit.clone(), FailurePolicy::BestEffort);

        pol.start(&meta("s")).await?;
        // The failing write does not error the session.
        assert!(pol.write("s", b"x").await.is_ok());
        // Subsequent writes are skipped (inner not called again).
        assert!(pol.write("s", b"y").await.is_ok());
        assert_eq!(
            *inner.writes.lock(),
            1,
            "inner.write called only once, then inert"
        );
        // Exactly one failure audit event.
        assert_eq!(
            audit
                .search(Some(events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            1
        );
        // The recording was finalized as interrupted.
        assert_eq!(*inner.closes.lock(), vec![CloseReason::Interrupted]);
        // A later explicit close is a no-op (already finalized).
        pol.close("s").await?;
        assert_eq!(inner.closes.lock().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn strict_invokes_teardown_and_surfaces_error() -> TestResult {
        let inner = Arc::new(FlakyRecorder::default());
        inner.fail_write.store(true, Ordering::SeqCst);
        let audit = Arc::new(BufferLog::new(32));
        let torn = Arc::new(Mutex::new(Vec::<String>::new()));
        let torn2 = torn.clone();
        let hook: TeardownHook = Arc::new(move |id: &str| torn2.lock().push(id.to_string()));
        let pol = PolicyRecorder::new(inner.clone(), audit.clone(), FailurePolicy::Strict)
            .with_teardown(hook);

        pol.start(&meta("s")).await?;
        let result = pol.write("s", b"x").await;
        assert!(matches!(result, Err(Error::Unavailable(_))));
        assert_eq!(
            *torn.lock(),
            vec!["s".to_string()],
            "teardown hook invoked with the session id"
        );
        assert_eq!(
            audit
                .search(Some(events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            1
        );
        assert_eq!(*inner.closes.lock(), vec![CloseReason::Interrupted]);
        Ok(())
    }

    #[tokio::test]
    async fn strict_start_failure_refuses_session() -> TestResult {
        // REQ-022: if the recording can't even start under strict, start() errors so the service
        // refuses the session before any I/O. Teardown is not invoked (no session exists yet).
        let inner = Arc::new(FlakyRecorder::default());
        inner.fail_start.store(true, Ordering::SeqCst);
        let audit = Arc::new(BufferLog::new(32));
        let torn = Arc::new(Mutex::new(Vec::<String>::new()));
        let torn2 = torn.clone();
        let hook: TeardownHook = Arc::new(move |id: &str| torn2.lock().push(id.to_string()));
        let pol =
            PolicyRecorder::new(inner, audit.clone(), FailurePolicy::Strict).with_teardown(hook);

        assert!(pol.start(&meta("s")).await.is_err());
        assert!(torn.lock().is_empty(), "no teardown on start failure");
        assert_eq!(
            audit
                .search(Some(events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn best_effort_start_failure_proceeds_unrecorded() -> TestResult {
        let inner = Arc::new(FlakyRecorder::default());
        inner.fail_start.store(true, Ordering::SeqCst);
        let audit = Arc::new(BufferLog::new(32));
        let pol = PolicyRecorder::new(inner.clone(), audit.clone(), FailurePolicy::BestEffort);

        // Start failure is swallowed; the session proceeds with recording inert.
        assert!(pol.start(&meta("s")).await.is_ok());
        assert!(pol.write("s", b"x").await.is_ok());
        assert_eq!(
            *inner.writes.lock(),
            0,
            "inert after start failure — inner.write never called"
        );
        assert_eq!(
            audit
                .search(Some(events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn happy_path_delegates_cleanly() -> TestResult {
        let inner = Arc::new(FlakyRecorder::default()); // not armed
        let audit = Arc::new(BufferLog::new(32));
        let pol = PolicyRecorder::new(inner.clone(), audit.clone(), FailurePolicy::Strict);
        pol.start(&meta("s")).await?;
        pol.write("s", b"hello").await?;
        pol.close_with("s", CloseReason::LockTeardown).await?;
        assert_eq!(*inner.writes.lock(), 1);
        assert_eq!(*inner.closes.lock(), vec![CloseReason::LockTeardown]);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_FAILED.into()), 0)
                .await?
                .len(),
            0,
            "no failure audit on the happy path"
        );
        Ok(())
    }
}

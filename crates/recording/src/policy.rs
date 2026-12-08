//! Recording failure policy. Admission, idle monitoring, and failure cleanup are owned tasks;
//! cancelling a caller never strands the transition from failed recording to interrupted finalization.

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_audit::{events, AuditEvent, Log};
use pw_errs::{Error, Result};
use pw_session::{CloseReason, Recorder, SessionMeta};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

const CLOSE_BUDGET: Duration = Duration::from_secs(5);
const AUDIT_BUDGET: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    BestEffort,
    Strict,
}

pub type TeardownHook = Arc<dyn Fn(&str) + Send + Sync>;

pub struct PolicyRecorder {
    inner: Arc<dyn Recorder>,
    audit: Arc<dyn Log>,
    policy: FailurePolicy,
    teardown: Option<TeardownHook>,
    sessions: Mutex<PolicySessions>,
}

#[derive(Default)]
struct PolicySessions {
    stopped: bool,
    entries: HashMap<String, Arc<PolicySession>>,
}

#[derive(Clone, Copy, Default)]
struct Control {
    failed: bool,
    closing: Option<(CloseReason, Instant)>,
}

struct PolicySession {
    id: String,
    hook: Option<TeardownHook>,
    control: watch::Sender<Control>,
    admitted: watch::Sender<Option<bool>>,
    finalized: watch::Sender<Option<bool>>,
    worker: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl PolicySession {
    fn fail(&self) {
        let first = self.control.send_if_modified(|control| {
            if control.failed {
                return false;
            }
            control.failed = true;
            control
                .closing
                .get_or_insert((CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET));
            true
        });
        if first {
            if let Some(hook) = &self.hook {
                hook(&self.id);
            }
        }
    }

    fn close(&self, reason: CloseReason, deadline: Instant) {
        self.control.send_if_modified(|control| {
            if control.closing.is_some() {
                return false;
            }
            control.closing = Some((reason, deadline));
            true
        });
    }

    async fn completion(&self, deadline: Instant) -> Result<()> {
        let mut done = self.finalized.subscribe();
        let result = tokio::time::timeout_at(deadline, async {
            loop {
                let finalized = *done.borrow_and_update();
                if let Some(finalized) = finalized {
                    return if finalized {
                        Ok(())
                    } else {
                        Err(Error::unavailable("recording close was not acknowledged"))
                    };
                }
                done.changed()
                    .await
                    .map_err(|_| Error::unavailable("recording policy owner stopped"))?;
            }
        })
        .await
        .map_err(|_| Error::unavailable("recording close deadline exceeded"))?;
        let worker = self.worker.lock().take();
        if let Some(mut worker) = worker {
            match tokio::time::timeout_at(deadline, &mut worker).await {
                Ok(Ok(())) => {}
                _ => {
                    worker.abort();
                    let _ = worker.await;
                    return Err(Error::unavailable("recording policy owner did not finish"));
                }
            }
        }
        result
    }
}

struct FailureOnCancel<'a> {
    session: &'a PolicySession,
    completed: bool,
}
impl Drop for FailureOnCancel<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.session.fail();
        }
    }
}

struct MonitorGuard(Arc<PolicySession>);
impl Drop for MonitorGuard {
    fn drop(&mut self) {
        if self.0.finalized.borrow().is_none() {
            self.0.fail();
            self.0.admitted.send_if_modified(|admitted| {
                if admitted.is_none() {
                    *admitted = Some(false);
                    true
                } else {
                    false
                }
            });
            self.0.finalized.send_replace(Some(false));
        }
    }
}

impl PolicyRecorder {
    pub fn new(inner: Arc<dyn Recorder>, audit: Arc<dyn Log>, policy: FailurePolicy) -> Self {
        Self {
            inner,
            audit,
            policy,
            teardown: None,
            sessions: Mutex::new(PolicySessions::default()),
        }
    }

    pub fn with_teardown(mut self, hook: TeardownHook) -> Self {
        self.teardown = Some(hook);
        self
    }

    fn session(&self, id: &str) -> Result<Arc<PolicySession>> {
        self.sessions
            .lock()
            .entries
            .get(id)
            .cloned()
            .ok_or_else(|| Error::unavailable("recording session was not admitted"))
    }

    async fn action(
        &self,
        id: &str,
        action: impl std::future::Future<Output = Result<()>> + Send,
    ) -> Result<()> {
        let session = self.session(id)?;
        let control = *session.control.borrow();
        if control.failed {
            return if self.policy == FailurePolicy::BestEffort {
                Ok(())
            } else {
                Err(Error::unavailable("recording persistence failed"))
            };
        }
        if control.closing.is_some() {
            return Err(Error::unavailable("recording is closing"));
        }
        let mut guard = FailureOnCancel {
            session: &session,
            completed: false,
        };
        let result = action.await;
        guard.completed = true;
        if result.is_err() {
            session.fail();
            if self.policy == FailurePolicy::BestEffort {
                return Ok(());
            }
        }
        result
    }

    async fn monitor(
        session: Arc<PolicySession>,
        meta: SessionMeta,
        inner: Arc<dyn Recorder>,
        audit: Arc<dyn Log>,
        policy: FailurePolicy,
    ) {
        let _guard = MonitorGuard(session.clone());
        let admitted = inner.is_durable()
            && matches!(
                tokio::time::timeout(CLOSE_BUDGET, inner.start(&meta)).await,
                Ok(Ok(()))
            );
        if !admitted {
            session.fail();
        }
        session.admitted.send_replace(Some(admitted));
        drop(meta);
        let mut controls = session.control.subscribe();
        let control = loop {
            let control = *controls.borrow_and_update();
            if control.failed || control.closing.is_some() {
                break control;
            }
            tokio::select! {
                _ = inner.failed(&session.id) => session.fail(),
                changed = controls.changed() => if changed.is_err() { session.fail(); },
            }
        };
        if !control.failed {
            if let Some((reason, deadline)) = control.closing {
                let closed = tokio::select! {
                    result = tokio::time::timeout_at(deadline, inner.close_with(&session.id, reason)) => matches!(result, Ok(Ok(()))),
                    _ = inner.failed(&session.id) => false,
                    _ = controls.changed() => false,
                };
                if closed && !session.control.borrow().failed {
                    session.finalized.send_replace(Some(true));
                    return;
                }
            }
            session.fail();
        }
        let deadline = session
            .control
            .borrow()
            .closing
            .map(|(_, deadline)| deadline)
            .unwrap_or_else(Instant::now);
        let event = AuditEvent::new(events::RECORDING_FAILED)
            .with("session_id", &session.id)
            .with("policy", format!("{policy:?}"))
            .with("detail", "persistence failure");
        // Failure is already visible and strict teardown already happened. Both cleanup branches
        // belong to this monitor; neither an audit outage nor caller cancellation can delay refusal.
        let (closed, emitted) = tokio::join!(
            tokio::time::timeout_at(
                deadline,
                inner.close_with(&session.id, CloseReason::Interrupted)
            ),
            tokio::time::timeout_at(
                deadline.min(Instant::now() + AUDIT_BUDGET),
                audit.emit(event)
            ),
        );
        if !matches!(emitted, Ok(Ok(_))) {
            tracing::warn!("recording failure audit unavailable");
        }
        session
            .finalized
            .send_replace(Some(admitted && matches!(closed, Ok(Ok(())))));
    }
}

impl Drop for PolicyRecorder {
    fn drop(&mut self) {
        for session in self.sessions.get_mut().entries.values() {
            if let Some(worker) = session.worker.lock().as_ref() {
                worker.abort();
            }
        }
    }
}

#[async_trait]
impl Recorder for PolicyRecorder {
    fn is_durable(&self) -> bool {
        self.policy == FailurePolicy::Strict && self.inner.is_durable()
    }

    fn interrupt(&self, id: &str) -> Result<()> {
        match self.session(id) {
            Ok(session) => {
                session.fail();
                Ok(())
            }
            Err(_) => self.inner.interrupt(id),
        }
    }

    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        if self.policy == FailurePolicy::Strict && !self.inner.is_durable() {
            return Err(Error::bad_parameter(
                "strict recording requires a durable sink",
            ));
        }
        let session = {
            let mut sessions = self.sessions.lock();
            if sessions.stopped {
                return Err(Error::unavailable("recorder is shutting down"));
            }
            if sessions.entries.contains_key(&meta.session_id) {
                return Err(Error::already_exists("recording session already admitted"));
            }
            let (control, _) = watch::channel(Control::default());
            let (admitted, _) = watch::channel(None);
            let (finalized, _) = watch::channel(None);
            let session = Arc::new(PolicySession {
                id: meta.session_id.clone(),
                hook: if self.policy == FailurePolicy::Strict {
                    self.teardown.clone()
                } else {
                    None
                },
                control,
                admitted,
                finalized,
                worker: Mutex::new(None),
            });
            sessions
                .entries
                .insert(meta.session_id.clone(), session.clone());
            *session.worker.lock() = Some(AbortOnDropHandle::new(tokio::spawn(Self::monitor(
                session.clone(),
                meta.clone(),
                self.inner.clone(),
                self.audit.clone(),
                self.policy,
            ))));
            session
        };
        let mut guard = FailureOnCancel {
            session: &session,
            completed: false,
        };
        let mut admitted = session.admitted.subscribe();
        loop {
            let result = *admitted.borrow_and_update();
            if let Some(result) = result {
                guard.completed = true;
                return if (result && !session.control.borrow().failed)
                    || self.policy == FailurePolicy::BestEffort
                {
                    Ok(())
                } else {
                    Err(Error::unavailable("recording durable admission failed"))
                };
            }
            admitted
                .changed()
                .await
                .map_err(|_| Error::unavailable("recording admission owner stopped"))?;
        }
    }

    async fn write(&self, id: &str, chunk: &[u8]) -> Result<()> {
        self.action(id, self.inner.write(id, chunk)).await
    }
    async fn resize(&self, id: &str, cols: u16, rows: u16) -> Result<()> {
        self.action(id, self.inner.resize(id, cols, rows)).await
    }

    async fn failed(&self, id: &str) -> Error {
        if self.policy == FailurePolicy::BestEffort {
            return std::future::pending().await;
        }
        let session = match self.session(id) {
            Ok(session) => session,
            Err(_) => return self.inner.failed(id).await,
        };
        let mut controls = session.control.subscribe();
        loop {
            if controls.borrow_and_update().failed {
                return Error::unavailable("recording persistence failed");
            }
            if controls.changed().await.is_err() {
                return Error::unavailable("recording policy owner stopped");
            }
        }
    }

    async fn close_with(&self, id: &str, reason: CloseReason) -> Result<()> {
        if !self.inner.is_durable() {
            return Err(Error::unavailable(
                "recording has no durable finalization capability",
            ));
        }
        let session = match self.session(id) {
            Ok(session) => session,
            Err(_) => return self.inner.close_with(id, reason).await,
        };
        let deadline = Instant::now() + CLOSE_BUDGET;
        session.close(reason, deadline);
        let result = session.completion(deadline).await;
        if session.control.borrow().failed {
            // Retain only failure state, not completed task handles or transcript metadata, for
            // terminal writes and repeatable close results. Healthy sessions are reclaimed below.
            return if self.policy == FailurePolicy::Strict {
                Err(Error::unavailable("recording persistence failed"))
            } else {
                result
            };
        }
        if result.is_ok() {
            self.sessions.lock().entries.remove(id);
        }
        result
    }

    async fn close(&self, id: &str) -> Result<()> {
        self.close_with(id, CloseReason::Normal).await
    }

    async fn shutdown(&self) -> Result<()> {
        let deadline = Instant::now() + CLOSE_BUDGET;
        let sessions: Vec<_> = {
            let mut sessions = self.sessions.lock();
            sessions.stopped = true;
            sessions.entries.values().cloned().collect()
        };
        let mut joins = tokio::task::JoinSet::new();
        for session in sessions {
            session.close(CloseReason::Interrupted, deadline);
            joins.spawn(async move { session.completion(deadline).await });
        }
        let inner = tokio::time::timeout_at(deadline, self.inner.shutdown());
        let owners = async {
            let mut failed = false;
            while let Some(result) = joins.join_next().await {
                failed |= !matches!(result, Ok(Ok(())));
            }
            failed
        };
        let (inner, failed) = tokio::join!(inner, owners);
        if failed || !matches!(inner, Ok(Ok(()))) {
            Err(Error::unavailable(
                "recording shutdown left unresolved finalization",
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_session::SessionKind;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn strict_rejects_nondurable_sink() -> TestResult {
        let audit = Arc::new(BackendLog::new(MemoryBackend::new()));
        let recorder = PolicyRecorder::new(
            Arc::new(pw_session::NoopRecorder),
            audit,
            FailurePolicy::Strict,
        );
        assert!(recorder
            .start(&SessionMeta::new("s", SessionKind::SshPty, "u", "n"))
            .await
            .is_err());
        Ok(())
    }
}

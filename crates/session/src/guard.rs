//! Live stream ownership, authority continuity, and durable stopped acknowledgements.
//! A stopped record is published only after owned work and protocol cleanup have been joined.

use crate::execution::{ExecutionAudit, PendingLaunch, SshChannelAuthorizer};
use pw_backend::authority::{
    AdmissionChecks, AuthorityStatus, AuthorityWatch, CONTINUITY_DEADLINE, HEARTBEAT_INTERVAL,
};
use pw_backend::{Backend, Condition, Event};
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use pw_locks::revocation::{enroll_guard, subject_conditions, GuardEnrollment};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

type Cleanup = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// Typed cause retained independently of protocol-specific error/close messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Revoked,
    Expired,
    ContinuityLost,
    MonitorExited,
    Shutdown,
}

impl StopReason {
    fn error(self) -> Error {
        match self {
            Self::Revoked => Error::access_denied("live session authority was revoked"),
            Self::Expired => Error::unauthenticated("live session source authority expired"),
            Self::ContinuityLost => {
                Error::unavailable("live session authority continuity was lost")
            }
            Self::MonitorExited => Error::unavailable("live session monitor exited"),
            Self::Shutdown => Error::unavailable("live session serving owner stopped"),
        }
    }
}

/// Serving owner for monitors, stream tasks, bounded cleanup, and stopped-ACK recovery.
/// The server must await `shutdown`; dropping this owner also cancels every dependent guard.
pub struct SessionRuntime {
    tasks: RuntimeTasks,
}

#[derive(Clone)]
struct RuntimeTasks {
    backend: Option<Arc<dyn Backend>>,
    tracker: TaskTracker,
    shutdown: CancellationToken,
}

impl SessionRuntime {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self {
            tasks: RuntimeTasks {
                backend: Some(backend),
                tracker: TaskTracker::new(),
                shutdown: CancellationToken::new(),
            },
        }
    }

    /// A remote serving owner. Admission is possible only through an authenticated forwarded channel.
    pub fn forwarded() -> Self {
        Self {
            tasks: RuntimeTasks {
                backend: None,
                tracker: TaskTracker::new(),
                shutdown: CancellationToken::new(),
            },
        }
    }

    /// Track a protocol driver or cleanup task owned by this serving instance. Stop and join
    /// connection producers before `shutdown`; they must not spawn work after shutdown completes.
    pub fn spawn<T: Send + 'static>(
        &self,
        future: impl Future<Output = T> + Send + 'static,
    ) -> JoinHandle<T> {
        self.tasks.tracker.spawn(future)
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.tasks.shutdown.cancel();
        self.tasks.tracker.close();
        tokio::time::timeout(CONTINUITY_DEADLINE * 3, self.tasks.tracker.wait())
            .await
            .map_err(|_| {
                Error::unavailable("live session cleanup did not stop; fencing is unproven")
            })
    }
}

impl Drop for SessionRuntime {
    fn drop(&mut self) {
        self.tasks.shutdown.cancel();
        self.tasks.tracker.close();
    }
}

/// One immutable authentication context and the complete ownership of its live use.
/// `run_until_cancelled` accepts owned work, not borrowed sockets which could escape cancellation.
/// Protocols with children or subordinate tasks additionally install their joined cleanup future.
pub struct SessionGuard {
    context: AuthContext,
    expires_at: SystemTime,
    id: String,
    authority_status: AuthorityStatus,
    tasks: RuntimeTasks,
    cancel: CancellationToken,
    reason: watch::Receiver<Option<StopReason>>,
    enrollment: Option<GuardEnrollment>,
    monitor: Option<JoinHandle<()>>,
    work: Option<JoinHandle<Result<()>>>,
    cleanup: Vec<Cleanup>,
    dependent_stops: Vec<Cleanup>,
    cleanup_prerequisites: Vec<tokio::sync::oneshot::Receiver<()>>,
    remote_ack: Option<Cleanup>,
    execution_audit: Option<ExecutionAudit>,
}

impl SessionGuard {
    pub async fn admit(
        runtime: &SessionRuntime,
        context: AuthContext,
        mut authority: AdmissionChecks,
        effective_expiry: SystemTime,
    ) -> Result<Self> {
        let expires_at = effective_expiry
            .min(context.expires_at())
            .min(context.source_expires_at());
        let remaining = expires_at
            .duration_since(SystemTime::now())
            .map_err(|_| StopReason::Expired.error())?;
        if remaining.is_zero() {
            return Err(StopReason::Expired.error());
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(remaining)
            .ok_or_else(|| Error::access_denied("session expiry exceeds monotonic clock range"))?;
        if runtime.tasks.shutdown.is_cancelled() {
            return Err(StopReason::Shutdown.error());
        }
        let tasks = runtime.tasks.clone();
        let backend = tasks.backend.as_ref().ok_or_else(|| {
            Error::unavailable("forwarded runtime has no local admission authority")
        })?;
        let opening_deadline = tokio::time::Instant::now() + CONTINUITY_DEADLINE.min(remaining);
        let start = tokio::time::timeout_at(opening_deadline, backend.watermark(&[]))
            .await
            .map_err(|_| StopReason::ContinuityLost.error())??;
        // Replay-only positioning avoids copying the entire authority database for every stream.
        // Subscribe BEFORE the fresh conditional enrollment, then drain through a fresh watermark.
        let positioned = tokio::time::timeout_at(
            opening_deadline,
            backend.subscribe_after("/", Some(start.cursor)),
        )
        .await
        .map_err(|_| StopReason::ContinuityLost.error())??;
        authority.add_conditions(
            context
                .certificate()
                .map(|certificate| certificate.account_authority())
                .transpose()?
                .unwrap_or_default()
                .to_vec(),
        );
        authority.add_conditions(subject_conditions(backend, &context.identity().username).await?);
        if context.source_identity().username != context.identity().username {
            authority.add_conditions(
                subject_conditions(backend, &context.source_identity().username).await?,
            );
        }
        let mut conditions = authority.conditions().to_vec();
        let enrollment = tokio::time::timeout_at(
            opening_deadline,
            authority.commit(|checks| enroll_guard(backend, &context.identity().username, checks)),
        )
        .await
        .map_err(|_| StopReason::ContinuityLost.error())??;
        conditions.extend(enrollment.conditions());
        let conditions: Arc<[Condition]> = conditions.into();
        let status = AuthorityStatus::default();
        let mut monitor = match AuthorityWatch::resume(
            backend.clone(),
            positioned,
            start.cursor,
            status.clone(),
            conditions.to_vec(),
        )
        .and_then(|mut monitor| {
            monitor.applied()?;
            Ok(monitor)
        }) {
            Ok(monitor) => monitor,
            Err(error) => {
                // Retain cleanup ownership even if this admission future is cancelled.
                let stopping = tasks
                    .tracker
                    .spawn(acknowledge_stopped(tasks.clone(), enrollment));
                if !matches!(stopping.await, Ok(Ok(()))) {
                    tracing::warn!("failed to release rejected session enrollment");
                }
                return Err(error);
            }
        };
        let cancel = CancellationToken::new();
        let (reason_tx, reason) = watch::channel(None);
        let execution_audit = ExecutionAudit::local(
            backend.clone(),
            enrollment.id().to_owned(),
            context.source_identity().username.clone(),
            conditions.clone(),
            expires_at,
            cancel.clone(),
        );
        let owner_exit = cancel.clone().drop_guard();
        let stopped = cancel.clone();
        let shutdown = tasks.shutdown.clone();
        let monitor = tasks.tracker.spawn(async move {
            let _owner_exit = owner_exit;
            let mut wall_clock = tokio::time::interval(HEARTBEAT_INTERVAL);
            let cause = loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break StopReason::Shutdown,
                    _ = stopped.cancelled() => return,
                    _ = tokio::time::sleep_until(deadline) => break StopReason::Expired,
                    _ = wall_clock.tick() => {
                        if SystemTime::now() >= expires_at { break StopReason::Expired; }
                    }
                    event = monitor.next() => {
                        let change = match event {
                            Ok(change) => change,
                            Err(_) => break StopReason::ContinuityLost,
                        };
                        if SystemTime::now() >= expires_at { break StopReason::Expired; }
                        if conditions.iter().any(|condition| invalidates(condition, &change.event)) {
                            break StopReason::Revoked;
                        }
                        if monitor.applied().is_err() { break StopReason::ContinuityLost; }
                    }
                }
            };
            reason_tx.send_replace(Some(cause));
            stopped.cancel();
        });
        let mut guard = Self {
            context,
            expires_at,
            id: enrollment.id().to_owned(),
            authority_status: status.clone(),
            tasks,
            cancel,
            reason,
            remote_ack: None,
            enrollment: Some(enrollment),
            monitor: Some(monitor),
            work: None,
            cleanup: Vec::new(),
            dependent_stops: Vec::new(),
            cleanup_prerequisites: Vec::new(),
            execution_audit: Some(execution_audit),
        };
        if let Err(error) = status.wait_ready().await {
            let cleanup = guard.begin_stop();
            if let Err(failure) = cleanup.await {
                tracing::warn!(%failure, "failed to join rejected session cleanup");
            }
            return Err(error);
        }
        guard.check()?;
        Ok(guard)
    }

    pub fn context(&self) -> &AuthContext {
        &self.context
    }
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
    pub fn stop_reason(&self) -> Option<StopReason> {
        *self.reason.borrow()
    }
    /// Clone the mandatory launch auditor without transferring ownership of this guard.
    pub fn execution_audit(&self) -> Result<ExecutionAudit> {
        self.check()?;
        self.execution_audit
            .clone()
            .ok_or_else(|| Error::unavailable("session has no mandatory execution auditor"))
    }

    /// Attach source-owned SSH channel policy.
    pub fn with_ssh_channel_authorizer(
        &mut self,
        authorizer: Arc<dyn SshChannelAuthorizer>,
    ) -> Result<()> {
        self.check()?;
        self.execution_audit
            .as_ref()
            .ok_or_else(|| Error::unavailable("session has no execution auditor"))?
            .with_authorizer(authorizer)
    }

    pub(crate) fn install_execution_audit(
        &mut self,
        sender: tokio::sync::mpsc::Sender<PendingLaunch>,
    ) {
        self.execution_audit = Some(ExecutionAudit::forwarded(
            sender,
            self.expires_at,
            self.cancel.clone(),
        ));
    }

    pub(crate) fn authority_status(&self) -> AuthorityStatus {
        self.authority_status.clone()
    }

    pub(crate) fn spawn<T: Send + 'static>(
        &self,
        future: impl Future<Output = T> + Send + 'static,
    ) -> JoinHandle<T> {
        self.tasks.tracker.spawn(future)
    }

    pub(crate) fn follow(
        runtime: &SessionRuntime,
        context: AuthContext,
        id: String,
        effective_expiry: SystemTime,
        mut lease: watch::Receiver<Option<tokio::time::Instant>>,
        acknowledge: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<Self> {
        let expires_at = effective_expiry
            .min(context.expires_at())
            .min(context.source_expires_at());
        let remaining = expires_at
            .duration_since(SystemTime::now())
            .map_err(|_| StopReason::Expired.error())?;
        if remaining.is_zero() {
            return Err(StopReason::Expired.error());
        }
        if runtime.tasks.shutdown.is_cancelled() {
            return Err(StopReason::Shutdown.error());
        }
        let initial = (*lease.borrow()).ok_or_else(|| StopReason::ContinuityLost.error())?;
        if tokio::time::Instant::now() >= initial {
            return Err(StopReason::ContinuityLost.error());
        }
        let tasks = runtime.tasks.clone();
        let cancel = CancellationToken::new();
        let owner_exit = cancel.clone().drop_guard();
        let stopped = cancel.clone();
        let shutdown = tasks.shutdown.clone();
        let deadline = tokio::time::Instant::now()
            .checked_add(remaining)
            .ok_or_else(|| Error::access_denied("session expiry exceeds monotonic clock range"))?;
        let (reason_tx, reason) = watch::channel(None);
        let monitor = tasks.tracker.spawn(async move {
            let _owner_exit = owner_exit;
            let mut wall_clock = tokio::time::interval(HEARTBEAT_INTERVAL);
            let cause = loop {
                let continuity = match *lease.borrow_and_update() {
                    Some(deadline) => deadline,
                    None => break StopReason::ContinuityLost,
                };
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break StopReason::Shutdown,
                    _ = stopped.cancelled() => return,
                    _ = tokio::time::sleep_until(deadline) => break StopReason::Expired,
                    _ = tokio::time::sleep_until(continuity) => break StopReason::ContinuityLost,
                    changed = lease.changed() => {
                        if changed.is_err() { break StopReason::MonitorExited; }
                    }
                    _ = wall_clock.tick() => {
                        if SystemTime::now() >= expires_at { break StopReason::Expired; }
                    }
                }
            };
            reason_tx.send_replace(Some(cause));
            stopped.cancel();
        });
        Ok(Self {
            context,
            expires_at,
            id,
            authority_status: AuthorityStatus::default(),
            tasks,
            cancel,
            reason,
            enrollment: None,
            monitor: Some(monitor),
            work: None,
            remote_ack: Some(Box::pin(acknowledge)),
            cleanup: Vec::new(),
            dependent_stops: Vec::new(),
            cleanup_prerequisites: Vec::new(),
            execution_audit: None,
        })
    }

    pub fn with_cleanup(
        mut self,
        cleanup: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Self {
        self.cleanup.push(Box::pin(cleanup));
        self
    }

    /// Add independently monitored local authority to a forwarded guard. Both authorities must
    /// describe the same authenticated source. Neither may acknowledge stop before owned work joins.
    pub fn require_authority(mut self, mut authority: Self) -> Result<Self> {
        self.check()?;
        authority.check()?;
        if self.context.source_binding() != authority.context.source_binding()
            || self.context.source_identity().username
                != authority.context.source_identity().username
        {
            return Err(Error::access_denied(
                "dependent authority belongs to another authenticated source",
            ));
        }
        self.expires_at = self.expires_at.min(authority.expires_at);
        if let Some(audit) = &self.execution_audit {
            audit.restrict_to(self.expires_at)?;
        }
        let cancelled = authority.cancel.clone();
        let dependent = self.cancel.clone();
        let monitor = tokio_util::task::AbortOnDropHandle::new(self.spawn(async move {
            cancelled.cancelled().await;
            dependent.cancel();
        }));
        self.cleanup.push(Box::pin(async move {
            monitor.abort();
            let _ = monitor.await;
            Ok(())
        }));
        // The dependent's Drop path must also retain this prerequisite. Losing the sender means
        // physical cleanup was not proven; cancellation alone must never unlock its durable ACK.
        let (cleaned, prerequisite) = tokio::sync::oneshot::channel();
        authority.cleanup_prerequisites.push(prerequisite);
        self.dependent_stops.push(Box::pin(async move {
            cleaned
                .send(())
                .map_err(|_| Error::unavailable("dependent cleanup proof receiver lost"))?;
            authority.begin_stop().await.map_err(Error::unavailable)?
        }));
        Ok(self)
    }

    /// Bind an additional authenticated transport without extending the source grant's lifetime.
    pub fn restrict_to(mut self, context: AuthContext) -> Result<Self> {
        self.check()?;
        if self.context.source_binding() != context.source_binding()
            || self.context.identity().username != context.identity().username
        {
            return Err(Error::access_denied(
                "additional transport belongs to another source",
            ));
        }
        self.expires_at = self
            .expires_at
            .min(context.expires_at())
            .min(context.source_expires_at());
        if let Some(audit) = &self.execution_audit {
            audit.restrict_to(self.expires_at)?;
        }
        self.context = context;
        self.check()?;
        Ok(self)
    }

    fn check(&self) -> Result<()> {
        if SystemTime::now() >= self.expires_at {
            return Err(StopReason::Expired.error());
        }
        if self.cancel.is_cancelled() {
            return Err(self
                .stop_reason()
                .unwrap_or(StopReason::MonitorExited)
                .error());
        }
        Ok(())
    }

    /// Join owned work and cleanup before acknowledging stop, including an admitted guard
    /// whose work has not started. Dropping a guard only schedules this operation.
    pub async fn stop(mut self) -> Result<()> {
        self.begin_stop()
            .await
            .map_err(|error| Error::unavailable(format!("live session cleanup exited: {error}")))?
    }

    pub async fn run_until_cancelled(
        self,
        work: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<()> {
        self.run_with_stop_proof(work).await?
    }

    /// The outer result proves joined cleanup and STOPPED acknowledgement. The inner
    /// result reports work failure or revocation, which does not invalidate that proof.
    pub async fn run_with_stop_proof(
        mut self,
        work: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<Result<()>> {
        let expires_at = self.expires_at;
        let deadline = (|| {
            self.check()?;
            let remaining = expires_at
                .duration_since(SystemTime::now())
                .map_err(|_| StopReason::Expired.error())?;
            tokio::time::Instant::now()
                .checked_add(remaining)
                .ok_or_else(|| Error::access_denied("session expiry exceeds monotonic clock range"))
        })();
        let deadline = match deadline {
            Ok(deadline) => deadline,
            Err(error) => {
                // Even an unpolled future may own sockets. Release it before STOPPED.
                drop(work);
                self.stop().await?;
                return Ok(Err(error));
            }
        };
        let expiry = async move {
            let mut clock = tokio::time::interval(HEARTBEAT_INTERVAL);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => return,
                    _ = clock.tick() => if SystemTime::now() >= expires_at { return; },
                }
            }
        };
        self.work = Some(self.tasks.tracker.spawn(work));
        let running = self
            .work
            .as_mut()
            .ok_or_else(|| Error::internal("missing owned session work"))?;
        let result = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(self.stop_reason().unwrap_or(StopReason::MonitorExited).error()),
            _ = expiry => Err(StopReason::Expired.error()),
            result = running => {
                self.work.take();
                result.unwrap_or_else(|error| Err(Error::unavailable(format!("live session worker exited: {error}"))))
            }
        };
        self.stop().await?;
        Ok(result)
    }

    fn begin_stop(&mut self) -> JoinHandle<Result<()>> {
        self.cancel.cancel();
        let work = self.work.take();
        let monitor = self.monitor.take();
        let cleanup = std::mem::take(&mut self.cleanup);
        let dependent_stops = std::mem::take(&mut self.dependent_stops);
        let prerequisites = std::mem::take(&mut self.cleanup_prerequisites);
        let enrollment = self.enrollment.take();
        let remote_ack = self.remote_ack.take();
        let execution_audit = self.execution_audit.take();
        let tasks = self.tasks.clone();
        self.tasks.tracker.spawn(async move {
            // Drop-only denials still need their protocol auditor alive through STOPPED.
            let _execution_audit = execution_audit;
            let stopped = tokio::time::timeout(CONTINUITY_DEADLINE, async {
                if let Some(work) = work {
                    work.abort();
                    if let Err(error) = work.await {
                        if !error.is_cancelled() {
                            tracing::warn!(%error, "session worker terminated abnormally");
                        }
                    }
                }
                if let Some(monitor) = monitor {
                    monitor.abort();
                    if let Err(error) = monitor.await {
                        if !error.is_cancelled() {
                            tracing::warn!(%error, "session monitor terminated abnormally");
                        }
                    }
                }
                for result in futures::future::join_all(cleanup).await {
                    result?;
                }
                Ok(())
            })
            .await
            .map_err(|_| {
                Error::unavailable(
                    "session cleanup deadline exceeded; cancellation is unacknowledged",
                )
            })?;
            stopped?;
            tokio::time::timeout(CONTINUITY_DEADLINE, async {
                for prerequisite in prerequisites {
                    prerequisite.await.map_err(|_| {
                        Error::unavailable("parent transport cleanup was not proven")
                    })?;
                }
                for result in futures::future::join_all(dependent_stops).await {
                    result?;
                }
                Ok::<(), Error>(())
            })
            .await
            .map_err(|_| Error::unavailable("dependent authority stop remains unproven"))??;
            if let Some(enrollment) = enrollment {
                acknowledge_stopped(tasks.clone(), enrollment).await?;
            }
            if let Some(acknowledge) = remote_ack {
                tokio::time::timeout(CONTINUITY_DEADLINE, acknowledge)
                    .await
                    .map_err(|_| {
                        Error::unavailable("remote stopped acknowledgement did not complete")
                    })??;
            }
            Ok(())
        })
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if self.enrollment.is_some()
            || self.monitor.is_some()
            || self.work.is_some()
            || !self.cleanup.is_empty()
            || !self.dependent_stops.is_empty()
            || !self.cleanup_prerequisites.is_empty()
            || self.remote_ack.is_some()
        {
            // The serving runtime tracks this reaper and joins it at shutdown. Never ACK merely
            // because a caller dropped its guard or because the monitor requested cancellation.
            let _reaper = self.begin_stop();
        }
    }
}

fn invalidates(condition: &Condition, event: &Event) -> bool {
    match condition {
        Condition::Revision { key, revision } if key == event.key() => {
            !matches!(event, Event::Put(item) if &item.revision == revision)
        }
        Condition::Absent { key } if key == event.key() => matches!(event, Event::Put(_)),
        Condition::Present { key } if key == event.key() => {
            !matches!(event, Event::Put(item) if !item.is_expired(SystemTime::now()))
        }
        _ => false,
    }
}

async fn acknowledge_stopped(tasks: RuntimeTasks, enrollment: GuardEnrollment) -> Result<()> {
    let backend = tasks
        .backend
        .clone()
        .ok_or_else(|| Error::internal("durable enrollment has no backend"))?;
    let first = tokio::time::timeout(
        CONTINUITY_DEADLINE,
        enrollment.acknowledge_stopped(&backend),
    )
    .await;
    match first {
        Ok(Ok(())) => Ok(()),
        failure => {
            tracing::warn!(
                guard = enrollment.id(),
                ?failure,
                "stream stopped but its durable acknowledgement is incomplete"
            );
            let recovery = tasks.clone();
            tasks.tracker.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = recovery.shutdown.cancelled() => return,
                        _ = tokio::time::sleep(HEARTBEAT_INTERVAL) => {}
                    }
                    if matches!(
                        tokio::time::timeout(
                            CONTINUITY_DEADLINE,
                            enrollment.acknowledge_stopped(&backend)
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        return;
                    }
                }
            });
            Err(Error::unavailable(
                "stream stopped; durable cancellation acknowledgement is incomplete",
            ))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

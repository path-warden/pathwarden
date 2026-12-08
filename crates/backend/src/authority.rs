//! Positioned authority continuity, not a cache lease or an authorization decision.
//!
//! Consumers install a complete decoded snapshot, then acknowledge each applied change. Only a
//! fresh backend watermark covered by that applied position can refresh continuity. Final policy
//! reads and conditional publication remain mandatory. T04 serving-generation enrollment supplies
//! its predicates to the same watermark round trip.

use crate::{
    Backend, BackendWatermark, Change, ChangeCursor, Condition, ContinuityLoss, PositionedWatch,
    Snapshot, WatchEvent, Watcher,
};
use pw_errs::{Error, Result};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

type AuthorityCompletion = (Result<()>, bool);

/// A maintenance task retained by its authority store and joined by the process supervisor.
/// Construction does not detach the task: dropping an unregistered owner cancels and aborts it.
/// A running process must call `supervise` exactly once to account for completion and cleanup.
pub struct AuthorityTask {
    operation: &'static str,
    cancel: CancellationToken,
    finished: CancellationToken,
    monitor: Mutex<Option<AbortOnDropHandle<AuthorityCompletion>>>,
}

impl AuthorityTask {
    pub fn spawn<F, Fut>(operation: &'static str, work: F) -> Self
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let cancel = CancellationToken::new();
        let future = work(cancel.clone());
        let task_cancel = cancel.clone();
        let finished = CancellationToken::new();
        let completion = finished.clone().drop_guard();
        let monitor = tokio::spawn(async move {
            let _completion = completion;
            let result = future.await;
            // Capture this at completion, not when the parent eventually observes the join.
            (result, task_cancel.is_cancelled())
        });
        Self {
            operation,
            cancel,
            finished,
            monitor: Mutex::new(Some(AbortOnDropHandle::new(monitor))),
        }
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Completion notification for a parent multiplexing dynamically registered tasks.
    /// The parent must still call `supervise` to join and inspect the actual result.
    pub async fn stopped(&self) {
        self.finished.cancelled().await;
    }

    /// Startup-only readiness barrier. A failed startup cancels and joins its monitor.
    pub async fn wait_ready(&self, status: &AuthorityStatus) -> Result<()> {
        let readiness = tokio::select! {
            biased;
            _ = self.stopped() => Err(Error::internal("authority monitor ended during startup")),
            result = status.wait_ready() => result.map(|_| ()),
        };
        if let Err(error) = readiness {
            self.cancel();
            return match self.supervise(CancellationToken::new()).await {
                Ok(()) if matches!(&error, Error::Unavailable(_)) => Err(Error::unavailable(
                    format!("{} failed readiness: {error}", self.operation),
                )),
                Ok(()) => Err(error),
                Err(cause) => Err(cause),
            };
        }
        Ok(())
    }

    pub async fn supervise(&self, shutdown: CancellationToken) -> Result<()> {
        let mut monitor = self
            .monitor
            .lock()
            .map_err(|_| Error::internal("authority task ownership lock poisoned"))?
            .take()
            .ok_or_else(|| {
                Error::internal(format!("owned task {} already supervised", self.operation))
            })?;
        tokio::select! {
            biased;
            joined = &mut monitor => self.completion(joined),
            _ = async {
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = self.cancel.cancelled() => {}
                }
            } => {
                self.cancel();
                match tokio::time::timeout(Duration::from_secs(30), &mut monitor).await {
                    Ok(joined) => self.completion(joined),
                    Err(_) => {
                        monitor.abort();
                        let _ = monitor.await;
                        Err(Error::internal(format!(
                            "owned task {} exceeded shutdown deadline; forced abort",
                            self.operation
                        )))
                    }
                }
            }
        }
    }

    fn completion(
        &self,
        joined: std::result::Result<AuthorityCompletion, tokio::task::JoinError>,
    ) -> Result<()> {
        match joined {
            Ok((Ok(()), true)) => Ok(()),
            Ok((Ok(()), false)) => Err(Error::internal(format!(
                "owned task {} returned before cancellation",
                self.operation
            ))),
            Ok((Err(error), _)) => Err(Error::internal(format!(
                "owned task {} failed: {error}",
                self.operation
            ))),
            Err(error) => {
                // Panic payloads are arbitrary data, not safe diagnostic labels.
                let cause = if error.is_panic() {
                    "panicked"
                } else {
                    "was aborted unexpectedly"
                };
                Err(Error::internal(format!(
                    "owned task {} {cause}",
                    self.operation
                )))
            }
        }
    }
}

impl Drop for AuthorityTask {
    fn drop(&mut self) {
        self.cancel();
        // Poisoning must not prevent the retained AbortOnDropHandle from being dropped.
        let slot = match self.monitor.get_mut() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        slot.take();
    }
}

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
pub const CONTINUITY_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheState {
    Uninitialized,
    Consistent {
        /// Last fresh watermark covered by the applied cache, which may already be further ahead.
        cursor: ChangeCursor,
        /// Revision of the covered authoritative watermark, not a substitute for row predicates.
        revision: String,
        observed_at: Instant,
    },
    Recovering,
    Invalid {
        reason: ContinuityLoss,
    },
}

#[derive(Debug, Clone)]
struct Observation {
    state: CacheState,
    owner: CancellationToken,
    continuity: CancellationToken,
}

/// Shared readiness and continuity observations. Reading this value never refreshes it.
#[derive(Debug, Clone)]
pub struct AuthorityStatus {
    updates: watch::Sender<Observation>,
}

impl Default for AuthorityStatus {
    fn default() -> Self {
        let (updates, _) = watch::channel(Observation {
            state: CacheState::Uninitialized,
            owner: CancellationToken::new(),
            continuity: CancellationToken::new(),
        });
        Self { updates }
    }
}

impl AuthorityStatus {
    pub fn state(&self) -> CacheState {
        let observation = self.updates.borrow();
        match &observation.state {
            CacheState::Consistent { observed_at, .. }
                if Instant::now() >= *observed_at + CONTINUITY_DEADLINE =>
            {
                CacheState::Invalid {
                    reason: ContinuityLoss::BackendUnavailable,
                }
            }
            CacheState::Recovering if observation.owner.is_cancelled() => CacheState::Invalid {
                reason: ContinuityLoss::Disconnected,
            },
            state => state.clone(),
        }
    }

    pub fn lease(&self) -> Result<ContinuityLease> {
        let updates = self.updates.subscribe();
        let continuity = updates.borrow().continuity.clone();
        let lease = ContinuityLease {
            updates,
            continuity,
        };
        lease.check()?;
        Ok(lease)
    }

    pub async fn wait_ready(&self) -> Result<ContinuityLease> {
        let mut updates = self.updates.subscribe();
        tokio::time::timeout(CONTINUITY_DEADLINE, async {
            loop {
                match self.state() {
                    CacheState::Consistent { .. } => return self.lease(),
                    CacheState::Invalid { reason } => {
                        return Err(Error::unavailable(format!(
                            "authority continuity lost: {reason:?}"
                        )));
                    }
                    CacheState::Uninitialized | CacheState::Recovering => {}
                }
                updates
                    .changed()
                    .await
                    .map_err(|_| Error::unavailable("authority monitor closed"))?;
            }
        })
        .await
        .map_err(|_| Error::unavailable("authority monitor did not become ready"))?
    }

    fn begin_recovery(&self) -> CancellationToken {
        let owner = CancellationToken::new();
        self.updates.send_modify(|observation| {
            observation.owner.cancel();
            observation.continuity.cancel();
            observation.owner = owner.clone();
            observation.continuity = CancellationToken::new();
            observation.state = CacheState::Recovering;
        });
        owner
    }

    fn consistent(&self, owner: &CancellationToken, watermark: &BackendWatermark) {
        self.updates.send_if_modified(|observation| {
            if owner.is_cancelled() {
                return false;
            }
            if observation.continuity.is_cancelled() {
                observation.continuity = CancellationToken::new();
            }
            observation.state = CacheState::Consistent {
                cursor: watermark.cursor,
                revision: watermark.revision.clone(),
                observed_at: watermark.observed_at,
            };
            true
        });
    }

    fn invalidate(&self, owner: &CancellationToken, reason: ContinuityLoss) {
        self.updates.send_if_modified(|observation| {
            // A replaced watcher cannot invalidate or revive its successor.
            if owner.is_cancelled() {
                return false;
            }
            owner.cancel();
            observation.continuity.cancel();
            observation.state = CacheState::Invalid { reason };
            true
        });
    }
}

/// Continuity of one installed cache generation. This is not policy authorization.
/// An old lease stays cancelled even when recovery is faster than a receiver can observe it.
#[derive(Debug, Clone)]
pub struct ContinuityLease {
    updates: watch::Receiver<Observation>,
    continuity: CancellationToken,
}

impl ContinuityLease {
    pub fn check(&self) -> Result<()> {
        let observation = self.updates.borrow();
        if self.continuity.is_cancelled() {
            return Err(Error::unavailable("authority continuity was invalidated"));
        }
        match &observation.state {
            CacheState::Consistent { observed_at, .. }
                if Instant::now() < *observed_at + CONTINUITY_DEADLINE =>
            {
                Ok(())
            }
            _ => Err(Error::unavailable("authority monitor is not current")),
        }
    }

    /// Observe a newly covered watermark without another backend read. Consumers must retain
    /// the observation time: receiving a buffered notification does not make authority fresh.
    pub async fn next_observation(&mut self) -> Result<(ChangeCursor, Instant)> {
        self.updates
            .changed()
            .await
            .map_err(|_| Error::unavailable("authority observation stream closed"))?;
        self.check()?;
        match &self.updates.borrow_and_update().state {
            CacheState::Consistent {
                cursor,
                observed_at,
                ..
            } => Ok((*cursor, *observed_at)),
            _ => Err(Error::unavailable("authority observation is not current")),
        }
    }

    pub async fn cancelled(&self) {
        let mut updates = self.updates.clone();
        loop {
            if self.check().is_err() {
                return;
            }
            let deadline = match &updates.borrow_and_update().state {
                CacheState::Consistent { observed_at, .. } => *observed_at + CONTINUITY_DEADLINE,
                _ => return,
            };
            tokio::select! {
                biased;
                _ = self.continuity.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => if self.check().is_err() { return; },
                changed = updates.changed() => if changed.is_err() { return; },
            }
        }
    }

    /// Gate an in-flight admission, retaining the caller's existing durable operation journal.
    /// Cancellation does not roll back an effect that may already have committed.
    pub async fn guard<T>(&self, operation: impl Future<Output = Result<T>>) -> Result<T> {
        self.check()?;
        tokio::select! {
            biased;
            _ = self.cancelled() => Err(Error::unavailable("authority continuity lost during admission")),
            result = operation => {
                self.check()?;
                result
            }
        }
    }
}

/// One pull-driven positioned monitor. The owner applies data; this module owns continuity.
/// `applied` must follow complete snapshot/change decoding and atomic cache publication.
pub struct AuthorityWatch {
    backend: Arc<dyn Backend>,
    events: Box<dyn Watcher>,
    status: AuthorityStatus,
    owner: CancellationToken,
    heartbeat_checks: Vec<Condition>,
    applied_cursor: Option<ChangeCursor>,
    pending_cursor: Option<ChangeCursor>,
    watermark: Option<BackendWatermark>,
    heartbeat: Interval,
    heartbeat_pending: bool,
    deadline: Instant,
}

impl AuthorityWatch {
    pub async fn open(
        backend: Arc<dyn Backend>,
        prefix: &str,
        status: AuthorityStatus,
        heartbeat_checks: Vec<Condition>,
    ) -> Result<(Self, Snapshot)> {
        let owner = status.begin_recovery();
        let opening = owner.clone().drop_guard();
        let deadline = Instant::now() + CONTINUITY_DEADLINE;
        let positioned =
            match tokio::time::timeout_at(deadline, backend.subscribe_after(prefix, None)).await {
                Ok(Ok(positioned)) => positioned,
                Ok(Err(error)) => {
                    status.invalidate(&owner, ContinuityLoss::BackendUnavailable);
                    return Err(error);
                }
                Err(_) => {
                    status.invalidate(&owner, ContinuityLoss::BackendUnavailable);
                    return Err(Error::unavailable("authority snapshot deadline exceeded"));
                }
            };
        let Some(snapshot) = positioned.snapshot else {
            status.invalidate(&owner, ContinuityLoss::OrderingUncertain);
            return Err(Error::unavailable(
                "authority reset subscription omitted its snapshot",
            ));
        };
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        opening.disarm();
        Ok((
            Self {
                backend,
                events: positioned.events,
                status,
                owner,
                heartbeat_checks,
                applied_cursor: None,
                pending_cursor: Some(snapshot.cursor),
                watermark: None,
                heartbeat,
                heartbeat_pending: false,
                deadline,
            },
            snapshot,
        ))
    }

    /// Adopt an already established replay subscription. The caller must obtain `cursor` from
    /// this backend and subscribe after it before its conditional admission. No cache snapshot
    /// is needed: admission reads current authority, and replay fences subsequent live use.
    pub fn resume(
        backend: Arc<dyn Backend>,
        positioned: PositionedWatch,
        cursor: ChangeCursor,
        status: AuthorityStatus,
        heartbeat_checks: Vec<Condition>,
    ) -> Result<Self> {
        if positioned.snapshot.is_some() {
            return Err(Error::unavailable(
                "replay subscription unexpectedly reset its position",
            ));
        }
        let owner = status.begin_recovery();
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Ok(Self {
            backend,
            events: positioned.events,
            status,
            owner,
            heartbeat_checks,
            applied_cursor: None,
            pending_cursor: Some(cursor),
            watermark: None,
            heartbeat,
            heartbeat_pending: false,
            deadline: Instant::now() + CONTINUITY_DEADLINE,
        })
    }

    pub fn applied(&mut self) -> Result<()> {
        if self.owner.is_cancelled() {
            return Err(Error::unavailable(
                "authority monitor was replaced or invalidated",
            ));
        }
        let Some(cursor) = self.pending_cursor.take() else {
            return self.fail(
                ContinuityLoss::OrderingUncertain,
                "no authority data is awaiting application",
            );
        };
        self.applied_cursor = Some(cursor);
        self.publish_consistency()
    }

    fn publish_consistency(&mut self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return self.fail(
                ContinuityLoss::BackendUnavailable,
                "authority continuity deadline exceeded",
            );
        }
        if let (Some(cursor), Some(watermark)) = (self.applied_cursor, &self.watermark) {
            if cursor.has_reached(watermark.cursor) {
                self.deadline = watermark.observed_at + CONTINUITY_DEADLINE;
                if Instant::now() >= self.deadline {
                    return self.fail(
                        ContinuityLoss::BackendUnavailable,
                        "authority watermark response is stale",
                    );
                }
                self.status.consistent(&self.owner, watermark);
            }
        }
        Ok(())
    }

    fn fail<T>(&mut self, reason: ContinuityLoss, message: &str) -> Result<T> {
        self.status.invalidate(&self.owner, reason);
        Err(Error::unavailable(message))
    }

    /// Return a relevant committed change. Excluded-key progress and fresh heartbeat probes are
    /// handled internally; neither advances a pending, unapplied data mutation.
    /// Cancelling this future retains any unfinished heartbeat; retrying it never extends
    /// the continuity deadline or treats an interrupted backend read as fresh evidence.
    pub async fn next(&mut self) -> Result<Change> {
        if self.pending_cursor.is_some() {
            return self.fail(
                ContinuityLoss::OrderingUncertain,
                "authority data was not applied before advancing the watch",
            );
        }
        let Some(mut applied) = self.applied_cursor else {
            return self.fail(
                ContinuityLoss::OrderingUncertain,
                "authority snapshot has not been applied",
            );
        };
        loop {
            tokio::select! {
                biased;
                _ = self.owner.cancelled() => {
                    return Err(Error::unavailable("authority monitor was replaced or invalidated"));
                }
                _ = tokio::time::sleep_until(self.deadline) => {
                    return self.fail(ContinuityLoss::BackendUnavailable, "authority continuity deadline exceeded");
                }
                _ = async {
                    if !self.heartbeat_pending {
                        self.heartbeat.tick().await;
                    }
                } => {
                    self.heartbeat_pending = true;
                    let result = tokio::select! {
                        biased;
                        _ = self.owner.cancelled() => {
                            return Err(Error::unavailable("authority monitor was replaced or invalidated"));
                        }
                        result = tokio::time::timeout_at(self.deadline, self.backend.watermark(&self.heartbeat_checks)) => result,
                    };
                    let watermark = match result {
                        Ok(Ok(watermark)) => watermark,
                        Ok(Err(error)) => {
                            self.status.invalidate(&self.owner, ContinuityLoss::BackendUnavailable);
                            return Err(error);
                        }
                        Err(_) => return self.fail(ContinuityLoss::BackendUnavailable, "authority watermark deadline exceeded"),
                    };
                    self.heartbeat_pending = false;
                    if !watermark.cursor.same_generation(applied) {
                        return self.fail(ContinuityLoss::GenerationMismatch, "authority watermark generation changed");
                    }
                    if !watermark.cursor.has_reached(applied) || watermark.observed_at > Instant::now() {
                        return self.fail(ContinuityLoss::OrderingUncertain, "authority watermark regressed or has an invalid observation time");
                    }
                    self.watermark = Some(watermark);
                    self.publish_consistency()?;
                }
                event = self.events.next() => {
                    match event {
                        Some(WatchEvent::Change(change)) => {
                            if !change.cursor.same_generation(applied) {
                                return self.fail(ContinuityLoss::GenerationMismatch, "authority change generation changed");
                            }
                            if applied.has_reached(change.cursor) { continue; }
                            self.pending_cursor = Some(change.cursor);
                            return Ok(change);
                        }
                        Some(WatchEvent::Watermark(cursor)) => {
                            if !cursor.same_generation(applied) {
                                return self.fail(ContinuityLoss::GenerationMismatch, "authority stream watermark generation changed");
                            }
                            if applied.has_reached(cursor) { continue; }
                            applied = cursor;
                            self.applied_cursor = Some(cursor);
                            self.publish_consistency()?;
                        }
                        Some(WatchEvent::ContinuityLost { reason, .. }) => {
                            return self.fail(reason, "authority watch lost continuity");
                        }
                        None => return self.fail(ContinuityLoss::Disconnected, "authority watch closed"),
                    }
                }
            }
        }
    }
}

impl Drop for AuthorityWatch {
    fn drop(&mut self) {
        self.status
            .invalidate(&self.owner, ContinuityLoss::Disconnected);
    }
}

/// Fresh authority predicates and the monitors established before reading them.
///
/// The final operation must use `commit` to move these predicates into its existing conditional
/// publication boundary. This transient value neither authorizes from a cache nor owns a session,
/// revocation acknowledgement, retry policy, or a second operation journal.
#[must_use = "authority predicates must fence the existing conditional publication through commit"]
#[derive(Debug, Clone)]
pub struct AdmissionChecks {
    conditions: Vec<Condition>,
    continuity: Vec<ContinuityLease>,
}

impl AdmissionChecks {
    pub fn new(conditions: Vec<Condition>, continuity: ContinuityLease) -> Self {
        Self {
            conditions,
            continuity: vec![continuity],
        }
    }

    pub fn extend(&mut self, mut other: Self) {
        self.conditions.append(&mut other.conditions);
        self.continuity.append(&mut other.continuity);
    }

    pub fn add_conditions(&mut self, mut conditions: Vec<Condition>) {
        self.conditions.append(&mut conditions);
    }

    pub fn conditions(&self) -> &[Condition] {
        &self.conditions
    }

    pub fn check(&self) -> Result<()> {
        for lease in &self.continuity {
            lease.check()?;
        }
        Ok(())
    }

    /// Cancel on any lost dependency, and recheck continuity before exposing the result.
    /// The closure must put every supplied predicate into the existing atomic authority boundary.
    /// Cancellation can leave an ambiguous committed effect; its existing journal owns recovery.
    pub async fn commit<T, F: Future<Output = Result<T>>>(
        self,
        operation: impl FnOnce(Vec<Condition>) -> F,
    ) -> Result<T> {
        self.check()?;
        let Self {
            conditions,
            continuity,
        } = self;
        let operation = operation(conditions);
        // Borrow one pinned effect through either guard path; embedding it in nested
        // guard futures multiplies stack usage for large credential state machines.
        tokio::pin!(operation);
        if let [lease] = continuity.as_slice() {
            return lease.guard(&mut operation).await;
        }
        tokio::select! {
            biased;
            _ = futures::future::select_all(continuity.iter().map(|lease| Box::pin(lease.cancelled()))) => {
                Err(Error::unavailable("authority continuity lost during admission"))
            }
            result = &mut operation => {
                for lease in &continuity {
                    lease.check()?;
                }
                result
            }
        }
    }
}

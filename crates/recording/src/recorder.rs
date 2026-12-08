//! Durable, cancellation-safe recording. A session owns its bounded buffer and persistence worker
//! until acknowledgement or an explicit unrecoverable outcome; caller cancellation never drains it.

use crate::format::{self, StoredEvent};
use crate::index::{chunk_key, chunk_range, index_range, RecordingIndex, RecordingState};
use async_trait::async_trait;
use parking_lot::Mutex as SyncMutex;
use pw_audit::{events, AuditEvent, Log};
use pw_backend::{Backend, Batch, BatchReceipt, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_session::{CloseReason, Recorder, SessionMeta};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Mutex, Notify};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

const BUFFER_BYTES: usize = 64 * 1024;
const OUTPUT_SLICE_BYTES: usize = 32 * 1024;
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
const RETRY_LIFETIME: Duration = Duration::from_secs(30);
const CLOSE_BUDGET: Duration = Duration::from_secs(5);
const IO_BUDGET: Duration = Duration::from_secs(1);
// A writer must renew this lease while it is alive. Recovery only fences an owner after the
// lease expires, so a second process cannot interrupt a live writer that can reach the backend.
const OWNER_LEASE: Duration = Duration::from_secs(5);
const OWNER_RENEW: Duration = Duration::from_secs(1);
const RECOVERY_BATCH: usize = 256;
const OWNER_PREFIX: &str = "recordings/owners/";
const LEASE_PREFIX: &str = "recordings/leases/";

/// Durable identity/outcome receipt, retained after transcript retention. It contains no transcript
/// or user metadata and prevents a reused session ID from acquiring an old chunk namespace.
#[derive(Clone, Serialize, Deserialize)]
struct Owner {
    writer_id: String,
    index_key: String,
    outcome: Outcome,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Outcome {
    Active,
    Closed,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Starting,
    Active,
    Closed,
    Failed,
}

#[derive(Clone, Copy)]
struct Closing {
    reason: CloseReason,
    ended_ms: u64,
    deadline: Instant,
}

#[derive(Default)]
struct Registry {
    stopped: bool,
    sessions: HashMap<String, Arc<Session>>,
}

struct Session {
    meta: SessionMeta,
    state: Mutex<SessionState>,
    closing: SyncMutex<Option<Closing>>,
    phase: watch::Sender<Phase>,
    failure: watch::Sender<Option<&'static str>>,
    wake: Notify,
    worker: SyncMutex<Option<AbortOnDropHandle<()>>>,
}

struct SessionState {
    start: Instant,
    index: RecordingIndex,
    index_revision: String,
    owner: Owner,
    owner_revision: String,
    // A frozen prefix belongs to `pending`; appends may only touch the tail. One allocation and
    // one hard cap cover both. Backend's owned Item API requires a bounded copy for each attempt.
    buf: Vec<u8>,
    buffered_output: u64,
    tail_since: Option<Instant>,
    pending: Option<Pending>,
    accepted_output: u64,
    truncated: bool,
    terminal: bool,
    retry_at: Instant,
    owner_renew_at: Instant,
    closing_batch: Option<(Batch, CloseReason)>,
}

struct Pending {
    len: usize,
    output: u64,
    since: Instant,
    retry_at: Instant,
}

struct Storage {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    max_bytes: u64,
}

/// Per-session storage workers are owned, not detached. Call [`Recorder::shutdown`] for orderly
/// interrupted finalization; dropping the recorder aborts workers and leaves recovery-visible state.
pub struct BackendRecorder {
    storage: Arc<Storage>,
    flush_bytes: usize,
    registry: Arc<SyncMutex<Registry>>,
}

impl BackendRecorder {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>, max_bytes: u64) -> Self {
        Self {
            storage: Arc::new(Storage {
                backend,
                audit,
                max_bytes,
            }),
            flush_bytes: BUFFER_BYTES,
            registry: Arc::new(SyncMutex::new(Registry::default())),
        }
    }

    /// Change the flush trigger, never the 64 KiB ownership cap.
    pub fn with_flush_bytes(mut self, bytes: usize) -> Self {
        self.flush_bytes = bytes.clamp(1, BUFFER_BYTES);
        self
    }

    fn session(&self, id: &str) -> Result<Arc<Session>> {
        self.registry
            .lock()
            .sessions
            .get(id)
            .cloned()
            .ok_or_else(|| Error::unavailable("recording session is not active"))
    }

    async fn append(
        &self,
        session: &Session,
        st: &mut SessionState,
        event: StoredEvent,
        output: u64,
    ) -> Result<()> {
        let line = event.to_json_line()?;
        drop(event);
        if line.len() + 1 > BUFFER_BYTES {
            session.fail("recording buffer capacity exhausted");
            st.terminal = true;
            session.request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
            return Err(Error::unavailable("recording buffer capacity exhausted"));
        }
        if st.buf.len() + line.len() + 1 > BUFFER_BYTES
            && self.storage.flush(session, st).await.is_err()
        {
            st.terminal = true;
            session.fail("recording buffer capacity exhausted");
            session.request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
            return Err(Error::unavailable("recording buffer capacity exhausted"));
        }
        if st.terminal {
            return Err(Error::unavailable("recording is interrupted"));
        }
        if st.buf.capacity() == 0 {
            st.buf = Vec::with_capacity(BUFFER_BYTES);
        }
        st.tail_since.get_or_insert_with(Instant::now);
        st.buf.extend_from_slice(line.as_bytes());
        st.buf.push(b'\n');
        drop(line);
        st.buffered_output += output;
        st.accepted_output += output;
        session.wake.notify_one();
        if st.buf.len() >= self.flush_bytes {
            self.storage.flush(session, st).await?;
        }
        Ok(())
    }
}

impl Drop for BackendRecorder {
    fn drop(&mut self) {
        let mut registry = self.registry.lock();
        registry.stopped = true;
        for session in registry.sessions.values() {
            if let Some(worker) = session.worker.lock().as_ref() {
                worker.abort();
            }
        }
    }
}

impl Session {
    fn fail(&self, reason: &'static str) {
        self.failure.send_if_modified(|failure| {
            if failure.is_some() {
                false
            } else {
                *failure = Some(reason);
                true
            }
        });
        self.wake.notify_one();
    }

    fn request_close(&self, reason: CloseReason, deadline: Instant) -> Closing {
        let closing = *self.closing.lock().get_or_insert_with(|| Closing {
            reason,
            ended_ms: now_ms(),
            deadline,
        });
        self.wake.notify_one();
        closing
    }

    fn io_deadline(&self) -> Instant {
        let normal = Instant::now() + IO_BUDGET;
        self.closing
            .lock()
            .map_or(normal, |closing| normal.min(closing.deadline - IO_BUDGET))
    }

    async fn wait_started(&self) -> Result<()> {
        let mut phase = self.phase.subscribe();
        loop {
            let current = *phase.borrow_and_update();
            match current {
                Phase::Active => return Ok(()),
                Phase::Closed | Phase::Failed => {
                    return Err(Error::unavailable("recording admission failed"))
                }
                Phase::Starting => {}
            }
            phase
                .changed()
                .await
                .map_err(|_| Error::unavailable("recording worker stopped"))?;
        }
    }

    async fn wait_failed(&self) -> Error {
        let mut failure = self.failure.subscribe();
        loop {
            if let Some(reason) = *failure.borrow_and_update() {
                return Error::unavailable(reason);
            }
            if failure.changed().await.is_err() {
                return Error::unavailable("recording worker stopped");
            }
        }
    }

    async fn wait_closed(&self, deadline: Instant) -> Result<()> {
        let mut phase = self.phase.subscribe();
        let mut result = bounded(deadline, async {
            loop {
                let current = *phase.borrow_and_update();
                match current {
                    Phase::Closed => return Ok(()),
                    Phase::Failed => {
                        return Err(Error::unavailable("recording did not finalize durably"))
                    }
                    Phase::Starting | Phase::Active => {}
                }
                phase
                    .changed()
                    .await
                    .map_err(|_| Error::unavailable("recording worker stopped"))?;
            }
        })
        .await;
        if *self.phase.borrow() == Phase::Closed {
            result = Ok(());
        }
        let worker = self.worker.lock().take();
        if let Some(mut worker) = worker {
            match tokio::time::timeout_at(deadline, &mut worker).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) if *self.phase.borrow() != Phase::Closed => {
                    return Err(Error::unavailable("recording worker exited unexpectedly"))
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    worker.abort();
                    let _ = worker.await;
                    if *self.phase.borrow() != Phase::Closed {
                        self.fail("recording close deadline exceeded");
                        return Err(Error::unavailable("recording close deadline exceeded"));
                    }
                }
            }
        }
        result
    }
}

// Borrowed input can exceed the ownership cap. If its caller disappears between bounded slices,
// preserve the accepted prefix but explicitly interrupt the recording rather than claim completeness.
struct OperationGuard<'a> {
    session: &'a Session,
    completed: bool,
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.session.fail("recording operation cancelled");
            self.session
                .request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
        }
    }
}

struct WorkerGuard {
    session: Arc<Session>,
    registry: Weak<SyncMutex<Registry>>,
    completed: bool,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if !self.completed && *self.session.phase.borrow() != Phase::Closed {
            self.session
                .fail("recording worker stopped before durable finalization");
            self.session.phase.send_replace(Phase::Failed);
        }
        if let Some(registry) = self.registry.upgrade() {
            registry
                .lock()
                .sessions
                .remove(&self.session.meta.session_id);
        }
    }
}

fn owner_key(id: &str) -> String {
    format!("{OWNER_PREFIX}{id}")
}
fn lease_key(id: &str) -> String {
    format!("{LEASE_PREFIX}{id}")
}

fn lease_expiry() -> std::time::SystemTime {
    std::time::SystemTime::now() + OWNER_LEASE
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn owner_bytes(owner: &Owner) -> Result<Vec<u8>> {
    serde_json::to_vec(owner).map_err(Error::internal)
}
fn decode_owner(bytes: &[u8]) -> Result<Owner> {
    serde_json::from_slice(bytes).map_err(|_| Error::internal("invalid recording owner receipt"))
}
fn revision(receipt: &BatchReceipt, key: &str) -> Result<String> {
    receipt
        .mutations
        .iter()
        .find(|mutation| mutation.key == key)
        .map(|mutation| mutation.revision.clone())
        .ok_or_else(|| Error::internal("recording mutation receipt missing revision"))
}
async fn bounded<T>(
    deadline: Instant,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    if Instant::now() >= deadline {
        return Err(Error::unavailable(
            "recording persistence deadline exceeded",
        ));
    }
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| Error::unavailable("recording persistence deadline exceeded"))?
}

impl Storage {
    fn checks(&self, st: &SessionState) -> Vec<Condition> {
        vec![
            Condition::Revision {
                key: st.owner.index_key.clone(),
                revision: st.index_revision.clone(),
            },
            Condition::Revision {
                key: owner_key(&st.index.session_id),
                revision: st.owner_revision.clone(),
            },
            Condition::Present {
                key: lease_key(&st.index.session_id),
            },
        ]
    }

    async fn emit(&self, event: AuditEvent, deadline: Instant) {
        let deadline = deadline.min(Instant::now() + IO_BUDGET);
        if bounded(deadline, self.audit.emit(event)).await.is_err() {
            tracing::warn!("recording audit unavailable");
        }
    }

    async fn initialize(&self, session: &Session, st: &mut SessionState) -> Result<()> {
        let key = owner_key(&session.meta.session_id);
        let batch = Batch {
            operation_id: format!("recording:{}:start", session.meta.session_id),
            checks: vec![
                Condition::Absent { key: key.clone() },
                Condition::Absent {
                    key: st.owner.index_key.clone(),
                },
                Condition::Absent {
                    key: lease_key(&session.meta.session_id),
                },
            ],
            writes: vec![
                Mutation::Put(Item::new(key.clone(), owner_bytes(&st.owner)?)),
                Mutation::Put(Item::new(st.owner.index_key.clone(), st.index.to_bytes()?)),
                Mutation::Put(
                    Item::new(
                        lease_key(&session.meta.session_id),
                        session.meta.session_id.as_bytes().to_vec(),
                    )
                    .with_expiry(lease_expiry()),
                ),
            ],
        };
        let receipt = bounded(session.io_deadline(), self.backend.conditional_batch(batch)).await?;
        st.owner_revision = revision(&receipt, &key)?;
        st.index_revision = revision(&receipt, &st.owner.index_key)?;
        self.emit(
            AuditEvent::new(events::RECORDING_STARTED)
                .with("session_id", &session.meta.session_id)
                .with("user", &session.meta.user)
                .with("target", &session.meta.target),
            session.io_deadline(),
        )
        .await;
        session.phase.send_replace(Phase::Active);
        st.owner_renew_at = Instant::now() + OWNER_RENEW;
        Ok(())
    }
    async fn renew_owner(&self, session: &Session, st: &mut SessionState) -> Result<()> {
        let key = owner_key(&session.meta.session_id);
        bounded(
            session.io_deadline(),
            self.backend.conditional_batch(Batch {
                operation_id: format!(
                    "recording:{}:renew:{}",
                    session.meta.session_id, uuid::Uuid::new_v4()
                ),
                checks: vec![
                    Condition::Revision {
                        key,
                        revision: st.owner_revision.clone(),
                    },
                    Condition::Present {
                        key: lease_key(&session.meta.session_id),
                    },
                ],
                writes: vec![Mutation::Put(
                    Item::new(
                        lease_key(&session.meta.session_id),
                        session.meta.session_id.as_bytes().to_vec(),
                    )
                    .with_expiry(lease_expiry()),
                )],
            }),
        )
        .await?;
        st.owner_renew_at = Instant::now() + OWNER_RENEW;
        Ok(())
    }


    async fn flush(&self, session: &Session, st: &mut SessionState) -> Result<()> {
        while !st.buf.is_empty() {
            if st.pending.is_none() {
                st.pending = Some(Pending {
                    len: st.buf.len(),
                    output: st.buffered_output,
                    since: st
                        .tail_since
                        .take()
                        .ok_or_else(|| Error::internal("recording buffer has no age"))?,
                    retry_at: Instant::now(),
                });
            }
            let pending = st
                .pending
                .as_mut()
                .ok_or_else(|| Error::internal("recording pending chunk missing"))?;
            if Instant::now() >= pending.since + RETRY_LIFETIME {
                st.terminal = true;
                session.fail("recording pending chunk retry lifetime exceeded");
                session.request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
                return Err(Error::unavailable(
                    "recording pending chunk retry lifetime exceeded",
                ));
            }
            if Instant::now() < pending.retry_at {
                return Err(Error::unavailable("recording awaiting persistence retry"));
            }
            // Set before awaiting: cancelling this attempt leaves the identical prefix and retry
            // identity owned, even when the backend committed but its ACK was never observed.
            pending.retry_at = Instant::now() + RETRY_INTERVAL;
            let len = pending.len;
            let key = chunk_key(&session.meta.session_id, st.index.chunk_count);
            let mut checks = self.checks(st);
            checks.push(Condition::Absent { key: key.clone() });
            let batch = Batch {
                operation_id: format!(
                    "recording:{}:chunk:{}",
                    session.meta.session_id, st.index.chunk_count
                ),
                checks,
                writes: vec![Mutation::Put(Item::new(key, st.buf[..len].to_vec()))],
            };
            if let Err(error) =
                bounded(session.io_deadline(), self.backend.conditional_batch(batch)).await
            {
                session.fail("recording chunk persistence failed");
                return Err(error);
            }
            let pending = st
                .pending
                .take()
                .ok_or_else(|| Error::internal("recording pending ACK missing"))?;
            st.index.chunk_count += 1;
            st.index.size_bytes += pending.output;
            st.buffered_output -= pending.output;
            st.buf.drain(..pending.len);
        }
        Ok(())
    }

    async fn checkpoint_truncated(&self, session: &Session, st: &mut SessionState) -> Result<()> {
        if !st.truncated || st.index.state == RecordingState::Truncated {
            return Ok(());
        }
        let mut index = st.index.clone();
        index.state = RecordingState::Truncated;
        let batch = Batch {
            operation_id: format!("recording:{}:truncated", session.meta.session_id),
            checks: self.checks(st),
            writes: vec![Mutation::Put(Item::new(index.key(), index.to_bytes()?))],
        };
        let receipt = bounded(session.io_deadline(), self.backend.conditional_batch(batch)).await?;
        st.index_revision = revision(&receipt, &index.key())?;
        st.index = index;
        self.emit(
            AuditEvent::new(events::RECORDING_TRUNCATED)
                .with("session_id", &session.meta.session_id),
            session.io_deadline(),
        )
        .await;
        Ok(())
    }

    async fn finalize(
        &self,
        session: &Session,
        st: &mut SessionState,
        closing: Closing,
    ) -> Result<()> {
        if st.closing_batch.is_none() {
            let reason = if session.failure.borrow().is_some() {
                CloseReason::Interrupted
            } else {
                closing.reason
            };
            let mut index = st.index.clone();
            index.ended_ms = Some(closing.ended_ms);
            index.close_reason = Some(reason);
            index.state = if reason == CloseReason::Interrupted {
                RecordingState::Interrupted
            } else if st.truncated {
                RecordingState::Truncated
            } else {
                RecordingState::Closed
            };
            let mut owner = st.owner.clone();
            owner.outcome = Outcome::Closed;
            st.closing_batch = Some((
                Batch {
                    operation_id: format!("recording:{}:close", session.meta.session_id),
                    checks: self.checks(st),
                    writes: vec![
                        Mutation::Put(Item::new(index.key(), index.to_bytes()?)),
                        Mutation::Put(Item::new(
                            owner_key(&session.meta.session_id),
                            owner_bytes(&owner)?,
                        )),
                        Mutation::Delete {
                            key: lease_key(&session.meta.session_id),
                            expected_revision: None,
                        },
                    ],
                },
                reason,
            ));
        }
        let (batch, reason) = st
            .closing_batch
            .as_ref()
            .ok_or_else(|| Error::internal("recording close intent missing"))?;
        bounded(
            session.io_deadline(),
            self.backend.conditional_batch(batch.clone()),
        )
        .await?;
        // Completion is the durable metadata ACK, not the optional audit sink's availability.
        session.phase.send_replace(Phase::Closed);
        self.emit(
            AuditEvent::new(events::RECORDING_CLOSED)
                .with("session_id", &session.meta.session_id)
                .with("reason", format!("{reason:?}"))
                .with("size_bytes", st.index.size_bytes.to_string())
                .with("chunk_count", st.index.chunk_count.to_string()),
            closing.deadline,
        )
        .await;
        Ok(())
    }

    /// Fence late/ambiguous writes before reading the one possibly committed pending prefix.
    /// The intermediate index deliberately stays Active: an interrupted cleanup can be recovered,
    /// never advertised as complete or selected for retention with unverified counts.
    async fn finalize_failed(
        &self,
        session: &Session,
        st: &mut SessionState,
        closing: Closing,
    ) -> Result<()> {
        let mut owner = st.owner.clone();
        owner.outcome = Outcome::Failed;
        let mut index = st.index.clone();
        index.state = RecordingState::Active;
        index.ended_ms = Some(closing.ended_ms);
        index.close_reason = Some(CloseReason::Interrupted);
        let key = owner_key(&session.meta.session_id);
        let fence = Batch {
            operation_id: format!("recording:{}:abort", session.meta.session_id),
            checks: self.checks(st),
            writes: vec![
                Mutation::Put(Item::new(key.clone(), owner_bytes(&owner)?)),
                Mutation::Put(Item::new(index.key(), index.to_bytes()?)),
            ],
        };
        let receipt = bounded(closing.deadline, self.backend.conditional_batch(fence)).await?;
        let index_revision = revision(&receipt, &index.key())?;
        let owner_revision = revision(&receipt, &key)?;
        if let Some(pending) = &st.pending {
            match bounded(
                closing.deadline,
                self.backend
                    .get(&chunk_key(&session.meta.session_id, index.chunk_count)),
            )
            .await
            {
                Ok(item) if item.value == st.buf[..pending.len] => {
                    index.chunk_count += 1;
                    index.size_bytes += pending.output;
                }
                Ok(_) => return Err(Error::internal("recording pending chunk identity conflict")),
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        index.state = RecordingState::Interrupted;
        bounded(
            closing.deadline,
            self.backend.conditional_batch(Batch {
                operation_id: format!("recording:{}:failed", session.meta.session_id),
                checks: vec![
                    Condition::Revision {
                        key: index.key(),
                        revision: index_revision,
                    },
                    Condition::Revision {
                        key,
                        revision: owner_revision,
                    },
                ],
                writes: vec![Mutation::Put(Item::new(index.key(), index.to_bytes()?))],
            }),
        )
        .await?;
        Ok(())
    }

    async fn run(
        self: Arc<Self>,
        session: Arc<Session>,
        registry: Weak<SyncMutex<Registry>>,
        flush_bytes: usize,
    ) {
        let mut guard = WorkerGuard {
            session: session.clone(),
            registry,
            completed: false,
        };
        let mut st = session.state.lock().await;
        if self.initialize(&session, &mut st).await.is_err() {
            session.fail("recording durable admission failed");
            // Admission may have committed without ACK. Leave it recovery-visible; no user I/O
            // was admitted and no transcript bytes exist to discard.
            session.phase.send_replace(Phase::Failed);
            guard.completed = true;
            return;
        }
        drop(st);
        loop {
            let mut st = session.state.lock().await;
            if session.closing.lock().is_none()
                && Instant::now() >= st.owner_renew_at
                && self.renew_owner(&session, &mut st).await.is_err()
            {
                st.terminal = true;
                session.fail("recording owner lease renewal failed");
                session.request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
            }
            let closing = *session.closing.lock();
            if let Some(closing) = closing {
                if Instant::now() >= closing.deadline - IO_BUDGET {
                    session.fail("recording close did not receive durable acknowledgement");
                    let _ = self.finalize_failed(&session, &mut st, closing).await;
                    // Explicit unrecoverable outcome: do not silently convert discarded ownership
                    // into a successful close, even if a partial Interrupted index was persisted.
                    st.buf = Vec::new();
                    st.pending = None;
                    session.phase.send_replace(Phase::Failed);
                    guard.completed = true;
                    return;
                }
                if Instant::now() >= st.retry_at {
                    let flushed = self.flush(&session, &mut st).await;
                    let result = if flushed.is_ok() && !st.terminal {
                        match self.checkpoint_truncated(&session, &mut st).await {
                            Ok(()) => self.finalize(&session, &mut st, closing).await,
                            Err(error) => Err(error),
                        }
                    } else {
                        Err(Error::unavailable("recording pending close"))
                    };
                    if result.is_ok() {
                        guard.completed = true;
                        return;
                    }
                    session.fail("recording close persistence failed");
                    st.retry_at = Instant::now() + RETRY_INTERVAL;
                }
            } else {
                let due = st
                    .pending
                    .as_ref()
                    .map(|pending| pending.retry_at.min(pending.since + RETRY_LIFETIME))
                    .or_else(|| st.tail_since.map(|since| since + FLUSH_INTERVAL));
                if due.is_some_and(|due| Instant::now() >= due)
                    || (st.pending.is_none() && st.buf.len() >= flush_bytes)
                    || (st.truncated
                        && st.index.state != RecordingState::Truncated
                        && Instant::now() >= st.retry_at)
                {
                    let result = match self.flush(&session, &mut st).await {
                        Ok(()) => self.checkpoint_truncated(&session, &mut st).await,
                        Err(error) => Err(error),
                    };
                    if result.is_err() {
                        session.fail("recording persistence failed");
                        st.retry_at = Instant::now() + RETRY_INTERVAL;
                    }
                }
            }
            let closing = *session.closing.lock();
            let due = if let Some(closing) = closing {
                st.retry_at.min(closing.deadline - IO_BUDGET)
            } else if let Some(pending) = &st.pending {
                pending.retry_at.min(pending.since + RETRY_LIFETIME).min(st.owner_renew_at)
            } else if st.truncated && st.index.state != RecordingState::Truncated {
                st.retry_at.min(st.owner_renew_at)
            } else {
                st.tail_since
                    .map_or(st.owner_renew_at, |since| (since + FLUSH_INTERVAL).min(st.owner_renew_at))
            };
            drop(st);
            tokio::select! {
                _ = session.wake.notified() => {},
                _ = tokio::time::sleep_until(due) => {},
            }
        }
    }
}

#[async_trait]
impl Recorder for BackendRecorder {
    fn is_durable(&self) -> bool {
        true
    }

    fn interrupt(&self, session_id: &str) -> Result<()> {
        // An interruption signal is idempotent after the worker has finished. Only close() can
        // acknowledge the durable outcome; absence from the live registry proves no such outcome.
        if let Ok(session) = self.session(session_id) {
            session.fail("recording producer interrupted");
            session.request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
        }
        Ok(())
    }

    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        if meta.session_id.is_empty() || meta.session_id.contains('/') {
            return Err(Error::bad_parameter("invalid recording session ID"));
        }
        let session = {
            let mut registry = self.registry.lock();
            if registry.stopped {
                return Err(Error::unavailable("recorder is shutting down"));
            }
            if let Some(session) = registry.sessions.get(&meta.session_id) {
                if session.meta != *meta {
                    return Err(Error::already_exists("recording session metadata differs"));
                }
                session.clone()
            } else {
                let index = RecordingIndex::active(meta, now_ms());
                let (phase, _) = watch::channel(Phase::Starting);
                let (failure, _) = watch::channel(None);
                let session = Arc::new(Session {
                    meta: meta.clone(),
                    state: Mutex::new(SessionState {
                        start: Instant::now(),
                        owner: Owner {
                            writer_id: uuid::Uuid::new_v4().to_string(),
                            index_key: index.key(),
                            outcome: Outcome::Active,
                        },
                        index,
                        index_revision: String::new(),
                        owner_revision: String::new(),
                        buf: Vec::new(),
                        buffered_output: 0,
                        tail_since: None,
                        pending: None,
                        accepted_output: 0,
                        truncated: false,
                        terminal: false,
                        retry_at: Instant::now(),
                        owner_renew_at: Instant::now() + OWNER_RENEW,
                        closing_batch: None,
                    }),
                    closing: SyncMutex::new(None),
                    phase,
                    failure,
                    wake: Notify::new(),
                    worker: SyncMutex::new(None),
                });
                registry
                    .sessions
                    .insert(meta.session_id.clone(), session.clone());
                let worker = tokio::spawn(self.storage.clone().run(
                    session.clone(),
                    Arc::downgrade(&self.registry),
                    self.flush_bytes,
                ));
                *session.worker.lock() = Some(AbortOnDropHandle::new(worker));
                session
            }
        };
        let mut guard = OperationGuard {
            session: &session,
            completed: false,
        };
        let result = session.wait_started().await;
        guard.completed = true;
        result
    }

    /// A failed call can own an accepted prefix. Never replay the whole call: the owned worker
    /// retries its immutable storage operation, not user I/O, so neither loss nor duplication occurs.
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()> {
        let session = self.session(session_id)?;
        let mut guard = OperationGuard {
            session: &session,
            completed: false,
        };
        let result = async {
            let mut st = session.state.lock().await;
            if session.closing.lock().is_some()
                || st.terminal
                || *session.phase.borrow() != Phase::Active
            {
                return Err(Error::unavailable("recording is not writable"));
            }
            if st.truncated {
                return Ok(());
            }
            if st
                .accepted_output
                .checked_add(chunk.len() as u64)
                .is_none_or(|total| total > self.storage.max_bytes)
            {
                st.truncated = true;
                session.wake.notify_one();
                self.storage.flush(&session, &mut st).await?;
                if let Err(error) = self.storage.checkpoint_truncated(&session, &mut st).await {
                    session.fail("recording truncation persistence failed");
                    return Err(error);
                }
                return Ok(());
            }
            let offset = st.start.elapsed().as_millis() as u64;
            let before = st.accepted_output;
            for piece in chunk.chunks(OUTPUT_SLICE_BYTES) {
                if let Err(error) = self
                    .append(
                        &session,
                        &mut st,
                        StoredEvent::output(offset, piece),
                        piece.len() as u64,
                    )
                    .await
                {
                    if st.accepted_output - before < chunk.len() as u64 {
                        st.terminal = true;
                        session.fail("recording output was only partially accepted");
                        session
                            .request_close(CloseReason::Interrupted, Instant::now() + CLOSE_BUDGET);
                    }
                    return Err(error);
                }
            }
            Ok(())
        }
        .await;
        guard.completed = true;
        result
    }

    async fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        let session = self.session(session_id)?;
        let mut guard = OperationGuard {
            session: &session,
            completed: false,
        };
        let result = async {
            let mut st = session.state.lock().await;
            if session.closing.lock().is_some()
                || st.terminal
                || *session.phase.borrow() != Phase::Active
            {
                return Err(Error::unavailable("recording is not writable"));
            }
            if st.truncated {
                return Ok(());
            }
            let offset = st.start.elapsed().as_millis() as u64;
            self.append(
                &session,
                &mut st,
                StoredEvent::resize(offset, cols, rows),
                0,
            )
            .await
        }
        .await;
        guard.completed = true;
        result
    }

    async fn failed(&self, session_id: &str) -> Error {
        match self.session(session_id) {
            Ok(session) => session.wait_failed().await,
            Err(_) => match bounded(
                Instant::now() + IO_BUDGET,
                self.storage.backend.get(&owner_key(session_id)),
            )
            .await
            {
                Ok(item) => match decode_owner(&item.value) {
                    Ok(owner) if owner.outcome == Outcome::Closed => std::future::pending().await,
                    _ => Error::unavailable("recording is not durably active"),
                },
                Err(_) => Error::unavailable("recording is not durably active"),
            },
        }
    }

    async fn close_with(&self, session_id: &str, reason: CloseReason) -> Result<()> {
        match self.session(session_id) {
            Ok(session) => {
                let closing = session.request_close(reason, Instant::now() + CLOSE_BUDGET);
                session.wait_closed(closing.deadline).await
            }
            Err(_) => {
                let item = bounded(
                    Instant::now() + IO_BUDGET,
                    self.storage.backend.get(&owner_key(session_id)),
                )
                .await?;
                if decode_owner(&item.value)?.outcome == Outcome::Closed {
                    Ok(())
                } else {
                    Err(Error::unavailable("recording has no acknowledged close"))
                }
            }
        }
    }

    async fn close(&self, session_id: &str) -> Result<()> {
        self.close_with(session_id, CloseReason::Normal).await
    }

    async fn shutdown(&self) -> Result<()> {
        let deadline = Instant::now() + CLOSE_BUDGET;
        let sessions: Vec<_> = {
            let mut registry = self.registry.lock();
            registry.stopped = true;
            registry.sessions.values().cloned().collect()
        };
        let mut joins = JoinSet::new();
        for session in sessions {
            let closing = session.request_close(CloseReason::Interrupted, deadline);
            joins.spawn(async move { session.wait_closed(closing.deadline.min(deadline)).await });
        }
        let mut failed = false;
        while let Some(result) = joins.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                failed = true;
            }
        }
        if failed {
            Err(Error::unavailable(
                "recording shutdown left interrupted persistence",
            ))
        } else {
            Ok(())
        }
    }
}

/// Fence abandoned writers before recounting durable chunks. The intermediate Active row remains
/// recoverable if cancellation/storage failure interrupts the recount. Run before admitting writers.
pub async fn recover_interrupted(backend: &Arc<dyn Backend>) -> Result<usize> {
    let mut cursor = None;
    let mut recovered = 0;
    loop {
        let (count, next) = recover_interrupted_page(backend, cursor.as_deref()).await?;
        recovered += count;
        match next {
            Some(next) => cursor = Some(next),
            None => return Ok(recovered),
        }
    }
}

/// Process one bounded recovery page. The returned key is an exclusive cursor for the next page.
pub async fn recover_interrupted_page(
    backend: &Arc<dyn Backend>,
    cursor: Option<&str>,
) -> Result<(usize, Option<String>)> {
    let (default_start, end) = index_range();
    let start = cursor.unwrap_or(&default_start);
    let items = backend.get_range(start, &end, RECOVERY_BATCH).await?;
    let next = (items.len() == RECOVERY_BATCH)
        .then(|| items.last().map(|item| item.key.clone()))
        .flatten()
        .filter(|key| cursor != Some(key.as_str()));
    let mut recovered = 0;
    for item in items {
        if cursor.is_some_and(|cursor| item.key.as_str() <= cursor) {
            continue;
        }
        let mut index = RecordingIndex::from_bytes(&item.value)?;
        if index.state != RecordingState::Active
            && !(index.state == RecordingState::Truncated && index.ended_ms.is_none())
        {
            continue;
        }
        let key = owner_key(&index.session_id);
        let lease = lease_key(&index.session_id);
        match backend.get(&lease).await {
            Ok(_) => continue,
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let (owner, owner_condition) = match backend.get(&key).await {
            Ok(item) => {
                let mut owner = decode_owner(&item.value)?;
                if owner.index_key != index.key() {
                    return Err(Error::already_exists(
                        "recording recovery identity conflict",
                    ));
                }
                owner.outcome = Outcome::Failed;
                (
                    owner,
                    Condition::Revision {
                        key: key.clone(),
                        revision: item.revision,
                    },
                )
            }
            Err(Error::NotFound(_)) => (
                Owner {
                    writer_id: format!("recovery:{}", item.revision),
                    index_key: index.key(),
                    outcome: Outcome::Failed,
                },
                Condition::Absent { key: key.clone() },
            ),
            Err(error) => return Err(error),
        };
        index.state = RecordingState::Active;
        index.close_reason = Some(CloseReason::Interrupted);
        index.ended_ms.get_or_insert_with(now_ms);
        let fence = match backend
            .conditional_batch(Batch {
                operation_id: format!(
                    "recording:{}:recovery-fence:{}",
                    index.session_id, item.revision
                ),
                checks: vec![
                    Condition::Revision {
                        key: item.key,
                        revision: item.revision,
                    },
                    owner_condition,
                    Condition::Absent { key: lease.clone() },
                ],
                writes: vec![
                    Mutation::Put(Item::new(index.key(), index.to_bytes()?)),
                    Mutation::Put(Item::new(key.clone(), owner_bytes(&owner)?)),
                ],
            })
            .await
        {
            Ok(receipt) => receipt,
            // A live writer renewed between our read and fence. Its revision won; do not
            // convert the race into a startup failure or touch its transcript.
            Err(Error::AlreadyExists(_)) => continue,
            Err(error) => return Err(error),
        };
        let index_revision = revision(&fence, &index.key())?;
        let owner_revision = revision(&fence, &key)?;
        let (cs, ce) = chunk_range(&index.session_id);
        let chunks = backend.get_range(&cs, &ce, 0).await?;
        let mut size = 0u64;
        for chunk in &chunks {
            size += output_bytes_in_chunk(&chunk.value)?;
        }
        index.chunk_count = chunks.len() as u64;
        index.size_bytes = size;
        index.state = RecordingState::Interrupted;
        backend
            .conditional_batch(Batch {
                operation_id: format!(
                    "recording:{}:recovered:{}",
                    index.session_id, index_revision
                ),
                checks: vec![
                    Condition::Revision {
                        key: index.key(),
                        revision: index_revision,
                    },
                    Condition::Revision {
                        key,
                        revision: owner_revision,
                    },
                ],
                writes: vec![Mutation::Put(Item::new(index.key(), index.to_bytes()?))],
            })
            .await?;
        recovered += 1;
    }
    Ok((recovered, next))
}

fn output_bytes_in_chunk(payload: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| Error::internal("invalid recording chunk encoding"))?;
    let mut total = 0u64;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let event = StoredEvent::from_json_line(line)?;
        if event.code == format::EventCode::Output {
            total += event.data()?.len() as u64;
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::{Backend, MemoryBackend};
    use pw_session::SessionKind;
    use pw_test_support::{required, TestResult};

    fn recorder(backend: Arc<dyn Backend>, max_bytes: u64) -> (BackendRecorder, Arc<BackendLog>) {
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let rec = BackendRecorder::new(backend, audit.clone(), max_bytes);
        (rec, audit)
    }

    fn pty_meta(id: &str) -> SessionMeta {
        SessionMeta::new(id, SessionKind::SshPty, "alice", "node-7").with_geometry(120, 40)
    }

    /// Read every chunk of a session in order and reassemble the raw output bytes.
    async fn read_output(backend: &Arc<dyn Backend>, session_id: &str) -> TestResult<Vec<u8>> {
        let (cs, ce) = chunk_range(session_id);
        let items = backend.get_range(&cs, &ce, 0).await?;
        let mut events = Vec::new();
        for item in items {
            let text = String::from_utf8_lossy(&item.value);
            for line in text.lines() {
                if !line.trim().is_empty() {
                    events.push(StoredEvent::from_json_line(line)?);
                }
            }
        }
        Ok(format::reassemble_output(&events)?)
    }

    async fn load_index(
        backend: &Arc<dyn Backend>,
        id: &str,
        started_hint: u64,
    ) -> TestResult<RecordingIndex> {
        // The test controls timing loosely; find the single index record for this session id.
        let (s, e) = index_range();
        let items = backend.get_range(&s, &e, 0).await?;
        let mut found = None;
        for item in &items {
            let idx = RecordingIndex::from_bytes(&item.value)?;
            if idx.session_id == id {
                found = Some(idx);
                break;
            }
        }
        let _ = started_hint;
        required(found, "recording index")
    }

    #[tokio::test]
    async fn output_is_byte_exact_across_flush_boundaries() -> TestResult {
        // A tiny flush threshold forces many chunks; reassembly must be exact and in order (REQ-007).
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let rec = rec.with_flush_bytes(8);
        let id = "s-exact";
        rec.start(&pty_meta(id)).await?;
        let expected: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        for piece in expected.chunks(7) {
            rec.write(id, piece).await?;
        }
        rec.close(id).await?;
        assert_eq!(read_output(&backend, id).await?, expected);
        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(idx.state, RecordingState::Closed);
        assert_eq!(idx.size_bytes, 1000);
        assert!(
            idx.chunk_count > 1,
            "small flush threshold should produce many chunks"
        );
        assert_eq!(idx.close_reason, Some(CloseReason::Normal));
        Ok(())
    }

    #[tokio::test]
    async fn offsets_are_monotonic_millis() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let rec = rec.with_flush_bytes(1); // flush each write into its own chunk
        let id = "s-off";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"a").await?;
        tokio::time::sleep(Duration::from_millis(15)).await;
        rec.write(id, b"b").await?;
        rec.close(id).await?;

        let (cs, ce) = chunk_range(id);
        let items = backend.get_range(&cs, &ce, 0).await?;
        let mut offsets = Vec::new();
        for item in items {
            for line in String::from_utf8_lossy(&item.value).lines() {
                if !line.trim().is_empty() {
                    offsets.push(StoredEvent::from_json_line(line)?.offset_ms);
                }
            }
        }
        assert_eq!(offsets.len(), 2);
        assert!(offsets[0] <= offsets[1], "offsets must be monotonic");
        assert!(
            offsets[1] >= 15,
            "second write is at least 15ms in, got {}",
            offsets[1]
        );
        Ok(())
    }

    #[tokio::test]
    async fn resize_and_geometry_are_recorded() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let id = "s-resize";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"x").await?;
        rec.resize(id, 140, 50).await?;
        rec.close(id).await?;

        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(
            (idx.cols, idx.rows),
            (120, 40),
            "initial geometry preserved (REQ-008)"
        );

        let (cs, ce) = chunk_range(id);
        let items = backend.get_range(&cs, &ce, 0).await?;
        let mut saw_resize = false;
        for item in items {
            for line in String::from_utf8_lossy(&item.value).lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let ev = StoredEvent::from_json_line(line)?;
                if ev.code == format::EventCode::Resize {
                    assert_eq!(ev.data()?, b"140x50");
                    saw_resize = true;
                }
            }
        }
        assert!(saw_resize, "a resize event must be recorded");
        Ok(())
    }

    #[tokio::test]
    async fn empty_session_still_has_index_record() -> TestResult {
        // REQ-019: a session that produced no bytes still finalizes an index record.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let id = "s-empty";
        rec.start(&SessionMeta::new(id, SessionKind::SshExec, "bob", "node-1"))
            .await?;
        rec.close(id).await?;
        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(idx.state, RecordingState::Closed);
        assert_eq!(idx.size_bytes, 0);
        assert_eq!(idx.chunk_count, 0);
        Ok(())
    }

    #[tokio::test]
    async fn size_cap_truncates_without_killing_and_audits() -> TestResult {
        // REQ-004: past the cap, appends stop, state is Truncated, an audit event fires, and write
        // keeps returning Ok (the live session is never terminated by the recorder).
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, audit) = recorder(backend.clone(), 10);
        let id = "s-cap";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"12345").await?; // 5 bytes, under cap
        assert!(rec.write(id, b"6789012").await.is_ok()); // would exceed 10 → truncates, still Ok
        assert!(rec.write(id, b"more").await.is_ok()); // further writes are no-ops, still Ok
        rec.close(id).await?;

        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(
            idx.state,
            RecordingState::Truncated,
            "state stays Truncated through close"
        );
        assert_eq!(idx.size_bytes, 5, "only the pre-cap bytes are recorded");
        let events = audit
            .search(Some(events::RECORDING_TRUNCATED.into()), 0)
            .await?;
        assert_eq!(events.len(), 1, "exactly one truncation audit event");
        Ok(())
    }

    #[tokio::test]
    async fn start_emits_audit_and_persists_active_record() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, audit) = recorder(backend.clone(), 1 << 20);
        let id = "s-start";
        rec.start(&pty_meta(id)).await?;
        let idx = load_index(&backend, id, 0).await?;
        assert_eq!(idx.state, RecordingState::Active);
        assert_eq!(
            audit
                .search(Some(events::RECORDING_STARTED.into()), 0)
                .await?
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn drop_without_close_is_recoverable_as_interrupted() -> TestResult {
        // REQ-002: simulate a crash — write some bytes, flush a chunk, but never close. A fresh
        // process runs recovery: the partial recording is readable and re-stated as Interrupted.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let id = "s-crash";
        {
            let (rec, _audit) = recorder(backend.clone(), 1 << 20);
            let rec = rec.with_flush_bytes(1); // force the write to flush a durable chunk
            rec.start(&pty_meta(id)).await?;
            rec.write(id, b"partial-output").await?;
            // No close: drop the recorder, mimicking a crash.
        }
        // Recovery fences only after the backend lease expires. Delete the liveness key to model
        // an abandoned process without changing the permanent owner revision.
        backend.delete(&lease_key(id)).await?;
        // Before recovery the record is still Active with the chunk present.
        let before = load_index(&backend, id, 0).await?;
        assert_eq!(before.state, RecordingState::Active);
        assert_eq!(read_output(&backend, id).await?, b"partial-output");
        let n = recover_interrupted(&backend).await?;
        assert_eq!(n, 1);
        let after = load_index(&backend, id, 0).await?;
        assert_eq!(after.state, RecordingState::Interrupted);
        assert_eq!(after.close_reason, Some(CloseReason::Interrupted));
        assert_eq!(after.size_bytes, "partial-output".len() as u64);
        assert!(after.chunk_count >= 1);
        // The partial transcript is still byte-exact after recovery.
        assert_eq!(read_output(&backend, id).await?, b"partial-output");
        Ok(())
    }
    #[tokio::test]
    async fn recovery_leaves_live_writer_and_fences_abandoned_writer() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _) = recorder(backend.clone(), 1 << 20);
        let id = "s-live";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"live").await?;
        assert_eq!(recover_interrupted(&backend).await?, 0);
        rec.write(id, b"-writer").await?;
        rec.close(id).await?;
        assert_eq!(read_output(&backend, id).await?, b"live-writer");
        Ok(())
    }
    #[tokio::test]
    async fn stale_writer_cannot_renew_replaced_owner() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _) = recorder(backend.clone(), 1 << 20);
        let rec = rec.with_flush_bytes(1);
        let id = "s-stale";
        rec.start(&pty_meta(id)).await?;
        rec.write(id, b"before-stale").await?;
        let original = backend.get(&owner_key(id)).await?;
        backend.delete(&lease_key(id)).await?;
        assert!(matches!(
            backend
                .conditional_batch(Batch {
                    operation_id: "recording:stale-heartbeat".to_string(),
                    checks: vec![
                        Condition::Revision {
                            key: owner_key(id),
                            revision: original.revision,
                        },
                        Condition::Present {
                            key: lease_key(id),
                        },
                    ],
                    writes: vec![Mutation::Put(
                        Item::new(lease_key(id), id.as_bytes().to_vec())
                            .with_expiry(lease_expiry()),
                    )],
                })
                .await,
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(recover_interrupted(&backend).await?, 1);
        assert!(rec.write(id, b"after-stale").await.is_err());
        drop(rec);
        Ok(())
    }

    #[tokio::test]
    async fn recovery_cursor_reaches_stale_entry_after_live_page() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _) = recorder(backend.clone(), 1 << 20);
        for n in 0..RECOVERY_BATCH {
            let id = format!("s-page-{n:03}");
            rec.start(&pty_meta(&id)).await?;
            rec.close(&id).await?;
        }
        let stale = "s-page-z-abandoned";
        rec.start(&pty_meta(stale)).await?;
        rec.write(stale, b"partial").await?;
        backend.delete(&lease_key(stale)).await?;
        assert_eq!(recover_interrupted(&backend).await?, 1);
        assert_eq!(
            load_index(&backend, stale, 0).await?.state,
            RecordingState::Interrupted
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_sessions_do_not_interleave() -> TestResult {
        // Two sessions recorded through one recorder keep their transcripts separate and exact.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _audit) = recorder(backend.clone(), 1 << 20);
        let rec = Arc::new(rec.with_flush_bytes(4));
        rec.start(&pty_meta("a")).await?;
        rec.start(&pty_meta("b")).await?;
        let r1 = rec.clone();
        let r2 = rec.clone();
        let h1: tokio::task::JoinHandle<TestResult> = tokio::spawn(async move {
            for _ in 0..50 {
                r1.write("a", b"AAAA").await?;
            }
            Ok(())
        });
        let h2: tokio::task::JoinHandle<TestResult> = tokio::spawn(async move {
            for _ in 0..50 {
                r2.write("b", b"BBBB").await?;
            }
            Ok(())
        });
        h1.await??;
        h2.await??;
        rec.close("a").await?;
        rec.close("b").await?;
        assert_eq!(read_output(&backend, "a").await?, vec![b'A'; 200]);
        assert_eq!(read_output(&backend, "b").await?, vec![b'B'; 200]);
        Ok(())
    }

    #[tokio::test]
    async fn unexpected_worker_exit_is_visible_and_recoverable() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (rec, _) = recorder(backend.clone(), 1 << 20);
        rec.start(&pty_meta("worker-exit")).await?;
        let session = rec.session("worker-exit")?;
        required(session.worker.lock().as_ref(), "owned worker")?.abort();
        let failure =
            tokio::time::timeout(Duration::from_secs(1), rec.failed("worker-exit")).await?;
        assert!(matches!(failure, Error::Unavailable(_)));
        assert!(rec.close("worker-exit").await.is_err());
        // A local task failure is not authority to recover a still-leased writer.
        assert_eq!(recover_interrupted(&backend).await?, 0);
        backend.delete(&lease_key("worker-exit")).await?;
        assert_eq!(recover_interrupted(&backend).await?, 1);
        assert_eq!(
            load_index(&backend, "worker-exit", 0).await?.state,
            RecordingState::Interrupted
        );
        Ok(())
    }
}

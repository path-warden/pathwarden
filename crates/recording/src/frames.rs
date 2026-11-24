//! Acknowledged, bounded recording over the agent's duplex reverse-tunnel channel.
//! Start ACKs precede user I/O; close ACKs follow finalization. A separate response reader carries
//! idle recording failures to the SSH process owner even when no further output is produced.

use crate::FailurePolicy;
use async_trait::async_trait;
use base64::Engine;
use parking_lot::Mutex as SyncMutex;
use pw_errs::{Error, Result};
use pw_session::{CloseReason, Recorder, SessionMeta};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Notify, Semaphore};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

const MAX_FRAME: usize = 64 * 1024;
const OUTPUT_SLICE: usize = 32 * 1024;
const BUDGET: Duration = Duration::from_secs(5);
const VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecordingFrame {
    Start(SessionMeta),
    Write {
        session_id: String,
        b64: String,
    },
    Resize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    Close {
        session_id: String,
        reason: CloseReason,
    },
    Interrupt {
        session_id: String,
    },
}
impl RecordingFrame {
    fn session_id(&self) -> &str {
        match self {
            Self::Start(meta) => &meta.session_id,
            Self::Write { session_id, .. }
            | Self::Resize { session_id, .. }
            | Self::Close { session_id, .. }
            | Self::Interrupt { session_id } => session_id,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    frame: RecordingFrame,
}
#[derive(serde::Serialize, serde::Deserialize)]
enum Response {
    Hello {
        version: u16,
        durable: bool,
        strict: bool,
    },
    Ack {
        id: u64,
        accepted: bool,
    },
    Failed {
        session_id: String,
    },
}

async fn write_packet<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    packet: &T,
) -> Result<()> {
    let bytes =
        serde_json::to_vec(packet).map_err(|_| Error::internal("recording frame encode failed"))?;
    if bytes.len() > MAX_FRAME {
        return Err(Error::bad_parameter("recording frame exceeds 64 KiB"));
    }
    writer
        .write_u32(bytes.len() as u32)
        .await
        .map_err(|_| Error::unavailable("recording frame write failed"))?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|_| Error::unavailable("recording frame write failed"))?;
    writer
        .flush()
        .await
        .map_err(|_| Error::unavailable("recording frame flush failed"))
}

async fn read_packet<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let mut prefix = [0; 4];
    prefix[0] = match reader.read_u8().await {
        Ok(byte) => byte,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(Error::unavailable("recording frame read failed")),
    };
    reader
        .read_exact(&mut prefix[1..])
        .await
        .map_err(|_| Error::unavailable("truncated recording frame prefix"))?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(Error::bad_parameter("invalid recording frame length"));
    }
    let mut bytes = vec![0; len];
    reader
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Error::unavailable("truncated recording frame body"))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| Error::bad_parameter("invalid recording frame"))
}

struct RemoteSession {
    gate: Semaphore,
    failed: watch::Sender<bool>,
    closing: SyncMutex<Option<(CloseReason, Instant)>>,
    finalized: watch::Sender<Option<bool>>,
    pending: std::sync::atomic::AtomicUsize,
}
impl RemoteSession {
    fn fail(&self) {
        self.failed.send_replace(true);
        self.close(CloseReason::Interrupted, Instant::now() + BUDGET);
    }
    fn close(&self, reason: CloseReason, deadline: Instant) {
        self.closing.lock().get_or_insert((reason, deadline));
    }
    async fn completion(&self, deadline: Instant) -> Result<()> {
        let mut done = self.finalized.subscribe();
        tokio::time::timeout_at(deadline, async {
            loop {
                let value = *done.borrow_and_update();
                if let Some(value) = value {
                    return if value {
                        Ok(())
                    } else {
                        Err(Error::unavailable(
                            "remote recording close was not acknowledged",
                        ))
                    };
                }
                done.changed()
                    .await
                    .map_err(|_| Error::unavailable("recording transport owner stopped"))?;
            }
        })
        .await
        .map_err(|_| Error::unavailable("remote recording close deadline exceeded"))?
    }
}
struct ForwardState {
    policy: FailurePolicy,
    durable: bool,
    stopped: AtomicBool,
    sessions: SyncMutex<HashMap<String, Arc<RemoteSession>>>,
    receipts: SyncMutex<HashMap<String, bool>>,
    ack: watch::Sender<Option<(u64, bool)>>,
    broken: watch::Sender<bool>,
    wake: Arc<Notify>,
}
impl ForwardState {
    fn session(&self, id: &str) -> Result<Arc<RemoteSession>> {
        self.sessions
            .lock()
            .get(id)
            .cloned()
            .ok_or_else(|| Error::unavailable("remote recording session not admitted"))
    }
    fn fail(&self, session: &RemoteSession) {
        session.fail();
        self.wake.notify_one();
    }
    fn break_transport(&self) {
        self.broken.send_replace(true);
        for session in self.sessions.lock().values() {
            session.fail();
            if session.finalized.borrow().is_none() {
                session.finalized.send_replace(Some(false));
            }
        }
        self.wake.notify_one();
    }
    fn mode_result(&self, session: &RemoteSession, result: Result<()>) -> Result<()> {
        if self.policy == FailurePolicy::BestEffort {
            Ok(())
        } else if *session.failed.borrow() {
            Err(Error::unavailable("remote recording failed"))
        } else {
            result
        }
    }
    fn retire(&self, id: &str, success: bool) {
        self.receipts.lock().insert(id.to_string(), success);
        self.sessions.lock().remove(id);
    }
}
struct TransportGuard(Arc<ForwardState>);
impl Drop for TransportGuard {
    fn drop(&mut self) {
        self.0.break_transport();
    }
}
struct CancelGuard<'a> {
    state: &'a ForwardState,
    session: &'a RemoteSession,
    permit: Option<tokio::sync::SemaphorePermit<'a>>,
    completed: bool,
}
impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.state.fail(self.session);
        }
        drop(self.permit.take());
        self.state.wake.notify_one();
    }
}
struct PendingCommand {
    session: Arc<RemoteSession>,
    wake: Arc<Notify>,
}
impl Drop for PendingCommand {
    fn drop(&mut self) {
        self.session.pending.fetch_sub(1, Ordering::AcqRel);
        self.wake.notify_one();
    }
}
struct Command {
    frame: RecordingFrame,
    pending: PendingCommand,
    deadline: Instant,
    reply: oneshot::Sender<Result<()>>,
}

pub struct ForwardingRecorder {
    state: Arc<ForwardState>,
    commands: mpsc::Sender<Command>,
    reader: SyncMutex<Option<AbortOnDropHandle<()>>>,
    writer: SyncMutex<Option<AbortOnDropHandle<()>>>,
}
impl ForwardingRecorder {
    /// Negotiate the authority's policy before installing this recorder into any user session.
    pub async fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
    ) -> Result<Self> {
        let (mut reader, writer) = tokio::io::split(stream);
        let hello = tokio::time::timeout(BUDGET, read_packet::<_, Response>(&mut reader))
            .await
            .map_err(|_| Error::unavailable("recording admission negotiation timed out"))??;
        let Some(Response::Hello {
            version: VERSION,
            durable,
            strict,
        }) = hello
        else {
            return Err(Error::unavailable("incompatible recording channel"));
        };
        if strict && !durable {
            return Err(Error::unavailable(
                "strict remote recording requires a durable sink",
            ));
        }
        let (ack, _) = watch::channel(None);
        let (broken, _) = watch::channel(false);
        let state = Arc::new(ForwardState {
            policy: if strict {
                FailurePolicy::Strict
            } else {
                FailurePolicy::BestEffort
            },
            durable: strict && durable,
            stopped: AtomicBool::new(false),
            sessions: SyncMutex::new(HashMap::new()),
            receipts: SyncMutex::new(HashMap::new()),
            ack,
            broken,
            wake: Arc::new(Notify::new()),
        });
        let (commands, receiver) = mpsc::channel(8);
        let read_state = state.clone();
        let reader = AbortOnDropHandle::new(tokio::spawn(async move {
            let _guard = TransportGuard(read_state.clone());
            let mut last = 0u64;
            let mut broken = read_state.broken.subscribe();
            loop {
                if *broken.borrow_and_update() {
                    return;
                }
                let packet = tokio::select! {
                    packet = read_packet::<_, Response>(&mut reader) => packet,
                    _ = broken.changed() => return,
                };
                match packet {
                    Ok(Some(Response::Ack { id, accepted })) if last.checked_add(1) == Some(id) => {
                        last = id;
                        read_state.ack.send_replace(Some((id, accepted)));
                    }
                    Ok(Some(Response::Failed { session_id })) => {
                        if let Ok(session) = read_state.session(&session_id) {
                            read_state.fail(&session);
                        } else if !read_state.receipts.lock().contains_key(&session_id) {
                            return;
                        }
                    }
                    _ => return,
                }
            }
        }));
        let write_state = state.clone();
        let writer = AbortOnDropHandle::new(tokio::spawn(async move {
            let _guard = TransportGuard(write_state.clone());
            let _ = Self::write_loop(writer, receiver, &write_state).await;
        }));
        Ok(Self {
            state,
            commands,
            reader: SyncMutex::new(Some(reader)),
            writer: SyncMutex::new(Some(writer)),
        })
    }

    async fn exchange<W: AsyncWrite + Unpin>(
        writer: &mut W,
        state: &ForwardState,
        next: &mut u64,
        frame: RecordingFrame,
        deadline: Instant,
    ) -> Result<bool> {
        *next = next
            .checked_add(1)
            .ok_or_else(|| Error::unavailable("recording sequence exhausted"))?;
        let id = *next;
        let mut acks = state.ack.subscribe();
        let mut broken = state.broken.subscribe();
        tokio::time::timeout_at(deadline, async {
            if *broken.borrow() { return Err(Error::unavailable("recording channel failed")); }
            write_packet(writer, &Request { id, frame }).await?;
            loop {
                let ack = *acks.borrow_and_update();
                if let Some((received, accepted)) = ack {
                    if received == id { return Ok(accepted); }
                    if received > id { return Err(Error::unavailable("recording acknowledgement out of sequence")); }
                }
                if *broken.borrow_and_update() { return Err(Error::unavailable("recording channel failed")); }
                tokio::select! {
                    result = acks.changed() => result.map_err(|_| Error::unavailable("recording acknowledgements stopped"))?,
                    result = broken.changed() => result.map_err(|_| Error::unavailable("recording channel stopped"))?,
                }
            }
        }).await.map_err(|_| Error::unavailable("recording acknowledgement deadline exceeded"))?
    }

    async fn write_loop<W: AsyncWrite + Unpin>(
        mut writer: W,
        mut commands: mpsc::Receiver<Command>,
        state: &ForwardState,
    ) -> Result<()> {
        let mut next = 0;
        loop {
            if *state.broken.borrow() {
                return Err(Error::unavailable("recording channel failed"));
            }
            // Closing is an owned control signal, not a caller-owned queued future. Only close a
            // session after its current write has released the gate (including cancellation).
            let mut close_deadline: Option<Instant> = None;
            let closing: Vec<_> = state
                .sessions
                .lock()
                .iter()
                .filter_map(|(id, session)| {
                    let close = (*session.closing.lock())?;
                    if session.finalized.borrow().is_some() {
                        return None;
                    }
                    close_deadline =
                        Some(close_deadline.map_or(close.1, |deadline| deadline.min(close.1)));
                    if session.gate.available_permits() != 0
                        && session.pending.load(Ordering::Acquire) == 0
                    {
                        Some((id.clone(), session.clone(), close))
                    } else {
                        None
                    }
                })
                .collect();
            if close_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(Error::unavailable(
                    "owned recording close deadline exceeded",
                ));
            }
            let finalized = !closing.is_empty();
            for (session_id, session, (reason, deadline)) in closing {
                let frame = if *session.failed.borrow() {
                    RecordingFrame::Interrupt {
                        session_id: session_id.clone(),
                    }
                } else {
                    RecordingFrame::Close {
                        session_id: session_id.clone(),
                        reason,
                    }
                };
                let deadline = close_deadline.map_or(deadline, |earliest| deadline.min(earliest));
                let accepted =
                    Self::exchange(&mut writer, state, &mut next, frame, deadline).await?;
                // Keep failed sessions inert until the I/O owner closes them. Retiring one here
                // would turn a later best-effort write into an unknown-session error.
                if !*session.failed.borrow() {
                    state.retire(&session_id, accepted);
                }
                session.finalized.send_replace(Some(accepted));
            }
            if finalized {
                continue;
            }
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else { return Ok(()); };
                    let deadline = close_deadline.map_or(command.deadline, |earliest| command.deadline.min(earliest));
                    let accepted = Self::exchange(&mut writer, state, &mut next, command.frame, deadline).await?;
                    let result = if accepted { Ok(()) } else {
                        state.fail(&command.pending.session);
                        Err(Error::unavailable("remote recording operation refused"))
                    };
                    let _ = command.reply.send(result);
                }
                _ = state.wake.notified() => {},
                _ = async {
                    match close_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    async fn request(&self, session: &Arc<RemoteSession>, frame: RecordingFrame) -> Result<()> {
        let deadline = Instant::now() + BUDGET;
        let (reply, result) = oneshot::channel();
        let result = tokio::time::timeout_at(deadline, async {
            session.pending.fetch_add(1, Ordering::AcqRel);
            self.commands
                .send(Command {
                    frame,
                    pending: PendingCommand {
                        session: session.clone(),
                        wake: self.state.wake.clone(),
                    },
                    deadline,
                    reply,
                })
                .await
                .map_err(|_| Error::unavailable("recording transport owner stopped"))?;
            result
                .await
                .map_err(|_| Error::unavailable("recording request owner stopped"))?
        })
        .await
        .map_err(|_| Error::unavailable("recording request deadline exceeded"))?;
        if result.is_err() {
            self.state.fail(session);
        }
        result
    }
}

#[async_trait]
impl Recorder for ForwardingRecorder {
    fn is_durable(&self) -> bool {
        self.state.durable
    }
    fn interrupt(&self, id: &str) -> Result<()> {
        self.state.fail(self.state.session(id)?.as_ref());
        Ok(())
    }

    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        let session = {
            let mut sessions = self.state.sessions.lock();
            if self.state.stopped.load(Ordering::Acquire) {
                return Err(Error::unavailable("recording transport is shutting down"));
            }
            if sessions.contains_key(&meta.session_id)
                || self.state.receipts.lock().contains_key(&meta.session_id)
            {
                return Err(Error::already_exists(
                    "remote recording session already admitted",
                ));
            }
            let (failed, _) = watch::channel(false);
            let (finalized, _) = watch::channel(None);
            let session = Arc::new(RemoteSession {
                gate: Semaphore::new(1),
                failed,
                closing: SyncMutex::new(None),
                finalized,
                pending: std::sync::atomic::AtomicUsize::new(0),
            });
            sessions.insert(meta.session_id.clone(), session.clone());
            session
        };
        let _permit = session
            .gate
            .acquire()
            .await
            .map_err(|_| Error::unavailable("recording session closed"))?;
        let mut guard = CancelGuard {
            state: &self.state,
            session: &session,
            permit: Some(_permit),
            completed: false,
        };
        let result = self
            .request(&session, RecordingFrame::Start(meta.clone()))
            .await;
        if result.is_err() {
            self.state.fail(&session);
        }
        guard.completed = true;
        self.state.mode_result(&session, result)
    }

    async fn write(&self, id: &str, chunk: &[u8]) -> Result<()> {
        let session = self.state.session(id)?;
        let _permit = session
            .gate
            .acquire()
            .await
            .map_err(|_| Error::unavailable("recording session closed"))?;
        let mut guard = CancelGuard {
            state: &self.state,
            session: &session,
            permit: Some(_permit),
            completed: false,
        };
        let result = async {
            for piece in chunk.chunks(OUTPUT_SLICE) {
                if *session.failed.borrow() {
                    return Err(Error::unavailable("remote recording failed"));
                }
                if session.closing.lock().is_some() {
                    return Err(Error::unavailable("remote recording is closing"));
                }
                self.request(
                    &session,
                    RecordingFrame::Write {
                        session_id: id.to_string(),
                        b64: base64::engine::general_purpose::STANDARD.encode(piece),
                    },
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            self.state.fail(&session);
        }
        guard.completed = true;
        self.state.mode_result(&session, result)
    }

    async fn resize(&self, id: &str, cols: u16, rows: u16) -> Result<()> {
        let session = self.state.session(id)?;
        let _permit = session
            .gate
            .acquire()
            .await
            .map_err(|_| Error::unavailable("recording session closed"))?;
        let mut guard = CancelGuard {
            state: &self.state,
            session: &session,
            permit: Some(_permit),
            completed: false,
        };
        let result = if *session.failed.borrow() || session.closing.lock().is_some() {
            Err(Error::unavailable(
                "remote recording is interrupted or closing",
            ))
        } else {
            self.request(
                &session,
                RecordingFrame::Resize {
                    session_id: id.to_string(),
                    cols,
                    rows,
                },
            )
            .await
        };
        if result.is_err() {
            self.state.fail(&session);
        }
        guard.completed = true;
        self.state.mode_result(&session, result)
    }

    async fn failed(&self, id: &str) -> Error {
        if self.state.policy == FailurePolicy::BestEffort {
            return std::future::pending().await;
        }
        let session = match self.state.session(id) {
            Ok(session) => session,
            Err(_) if self.state.receipts.lock().get(id) == Some(&true) => {
                return std::future::pending().await
            }
            Err(error) => return error,
        };
        let mut failed = session.failed.subscribe();
        loop {
            if *failed.borrow_and_update() {
                return Error::unavailable("remote recording failed");
            }
            if failed.changed().await.is_err() {
                return Error::unavailable("remote recording owner stopped");
            }
        }
    }

    async fn close_with(&self, id: &str, reason: CloseReason) -> Result<()> {
        let session = match self.state.session(id) {
            Ok(session) => session,
            Err(error) => {
                return match self.state.receipts.lock().get(id) {
                    Some(true) => Ok(()),
                    Some(false) => Err(Error::unavailable("remote recording close failed")),
                    None => Err(error),
                }
            }
        };
        let deadline = Instant::now() + BUDGET;
        session.close(reason, deadline);
        self.state.wake.notify_one();
        let result = session.completion(deadline).await;
        if session.finalized.borrow().is_none() {
            // An unresolved close cannot leave half of the duplex owner alive. Closing the
            // channel makes the authority interrupt every still-owned recording.
            self.state.break_transport();
        }
        let success = result.is_ok()
            && (self.state.policy == FailurePolicy::BestEffort || !*session.failed.borrow());
        self.state.retire(id, success);
        if success {
            Ok(())
        } else {
            Err(Error::unavailable("remote recording close failed"))
        }
    }
    async fn close(&self, id: &str) -> Result<()> {
        self.close_with(id, CloseReason::Normal).await
    }

    async fn shutdown(&self) -> Result<()> {
        let deadline = Instant::now() + BUDGET;
        self.state.stopped.store(true, Ordering::Release);
        let sessions: Vec<_> = self
            .state
            .sessions
            .lock()
            .iter()
            .map(|(id, session)| (id.clone(), session.clone()))
            .collect();
        for (_, session) in &sessions {
            session.close(CloseReason::Interrupted, deadline);
        }
        self.state.wake.notify_one();
        let mut failed = false;
        for (id, session) in sessions {
            let success = session.completion(deadline).await.is_ok()
                && (self.state.policy == FailurePolicy::BestEffort || !*session.failed.borrow());
            failed |= !success;
            self.state.retire(&id, success);
        }
        let reader = self.reader.lock().take();
        let writer = self.writer.lock().take();
        for mut worker in reader.into_iter().chain(writer) {
            worker.abort();
            let _ = tokio::time::timeout_at(deadline, &mut worker).await;
        }
        if failed {
            Err(Error::unavailable("remote recording shutdown incomplete"))
        } else {
            Ok(())
        }
    }
}

struct ReplayOwner {
    recorder: Arc<dyn Recorder>,
    sessions: HashMap<String, Option<AbortHandle>>,
}
impl Drop for ReplayOwner {
    fn drop(&mut self) {
        for id in self.sessions.keys() {
            if self.recorder.interrupt(id).is_err() {
                tracing::warn!("recording transport interruption could not be owned");
            }
        }
    }
}

async fn notify_failure<W: AsyncWrite + Unpin>(
    writer: &mut W,
    owner: &mut ReplayOwner,
    failure: Option<std::result::Result<String, tokio::task::JoinError>>,
) -> Result<()> {
    match failure {
        Some(Ok(id)) if owner.sessions.contains_key(&id) => {
            owner.recorder.interrupt(&id)?;
            tokio::time::timeout(
                BUDGET,
                write_packet(writer, &Response::Failed { session_id: id }),
            )
            .await
            .map_err(|_| {
                Error::unavailable("recording failure notification deadline exceeded")
            })??;
        }
        Some(Err(error)) if !error.is_cancelled() => {
            return Err(Error::unavailable("recording failure monitor stopped"))
        }
        _ => {}
    }
    Ok(())
}

/// Every operation is acknowledged. The mode is the authority's configured policy, not a choice
/// made by the agent. Losing or cancelling this channel signals owned interrupted finalization.
pub async fn replay_frames<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    recorder: Arc<dyn Recorder>,
    policy: FailurePolicy,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut owner = ReplayOwner {
        recorder: recorder.clone(),
        sessions: HashMap::new(),
    };
    let mut failures = JoinSet::new();
    tokio::time::timeout(
        BUDGET,
        write_packet(
            &mut writer,
            &Response::Hello {
                version: VERSION,
                durable: recorder.is_durable(),
                strict: policy == FailurePolicy::Strict,
            },
        ),
    )
    .await
    .map_err(|_| Error::unavailable("recording negotiation deadline exceeded"))??;
    if policy == FailurePolicy::Strict && !recorder.is_durable() {
        return Err(Error::unavailable(
            "strict recording requires a durable sink",
        ));
    }
    let mut next = 1;
    loop {
        // Keep this decoder future alive across idle failure notifications: read_exact is not
        // cancellation safe, and restarting it could interpret a partial body as a new length.
        let incoming = read_packet::<_, Request>(&mut reader);
        tokio::pin!(incoming);
        let request = loop {
            tokio::select! {
                request = &mut incoming => break request?,
                failure = failures.join_next(), if !failures.is_empty() => notify_failure(&mut writer, &mut owner, failure).await?,
            }
        };
        let Some(request) = request else {
            return if owner.sessions.is_empty() {
                Ok(())
            } else {
                Err(Error::unavailable(
                    "recording channel ended before finalization",
                ))
            };
        };
        if request.id != next {
            return Err(Error::bad_parameter("recording request out of sequence"));
        }
        next = next
            .checked_add(1)
            .ok_or_else(|| Error::unavailable("recording sequence exhausted"))?;
        let id = request.frame.session_id().to_string();
        let start = matches!(request.frame, RecordingFrame::Start(_));
        let close = matches!(
            request.frame,
            RecordingFrame::Close { .. } | RecordingFrame::Interrupt { .. }
        );
        let owned = owner.sessions.contains_key(&id);
        let operation = async {
            if start == owned {
                return Err(Error::bad_parameter("recording lifecycle violation"));
            }
            match request.frame {
                RecordingFrame::Start(meta) => recorder.start(&meta).await,
                RecordingFrame::Write { session_id, b64 } => {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| Error::bad_parameter("invalid recording output encoding"))?;
                    if bytes.len() > OUTPUT_SLICE {
                        return Err(Error::bad_parameter("recording output slice exceeds bound"));
                    }
                    recorder.write(&session_id, &bytes).await
                }
                RecordingFrame::Resize {
                    session_id,
                    cols,
                    rows,
                } => recorder.resize(&session_id, cols, rows).await,
                RecordingFrame::Close { session_id, reason } => {
                    recorder.close_with(&session_id, reason).await
                }
                RecordingFrame::Interrupt { session_id } => {
                    recorder.interrupt(&session_id)?;
                    recorder
                        .close_with(&session_id, CloseReason::Interrupted)
                        .await
                }
            }
        };
        tokio::pin!(operation);
        let result = loop {
            tokio::select! {
                result = &mut operation => break result,
                failure = failures.join_next(), if !failures.is_empty() => notify_failure(&mut writer, &mut owner, failure).await?,
            }
        };
        if start && result.is_ok() {
            let monitored = id.clone();
            let sink = recorder.clone();
            let monitor = failures.spawn(async move {
                sink.failed(&monitored).await;
                monitored
            });
            owner.sessions.insert(id.clone(), Some(monitor));
        } else if !start && owned && result.is_err() {
            recorder.interrupt(&id)?;
        }
        if close && owned {
            if let Some(Some(monitor)) = owner.sessions.remove(&id) {
                monitor.abort();
            }
        }
        tokio::time::timeout(
            BUDGET,
            write_packet(
                &mut writer,
                &Response::Ack {
                    id: request.id,
                    accepted: result.is_ok(),
                },
            ),
        )
        .await
        .map_err(|_| Error::unavailable("recording acknowledgement write deadline exceeded"))??;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{format, BackendRecorder, RecordingStore};
    use pw_audit::BackendLog;
    use pw_backend::{Backend, MemoryBackend};
    use pw_session::{SessionKind, SessionMeta};
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn malformed_prefix_and_oversized_frame_are_rejected_before_reading_a_body() -> TestResult
    {
        let (mut client, mut server) = tokio::io::duplex(16);
        client.write_all(&[0, 1]).await?;
        drop(client);
        assert!(read_packet::<_, Request>(&mut server).await.is_err());

        let (mut client, mut server) = tokio::io::duplex(16);
        client.write_u32(u32::MAX).await?;
        assert!(tokio::time::timeout(
            Duration::from_millis(100),
            read_packet::<_, Request>(&mut server)
        )
        .await?
        .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn agent_forwarding_replays_into_a_durable_recording() -> TestResult {
        // End-to-end pathway pipeline in-process: the agent's ForwardingRecorder frames a session over
        // a pipe; the proxy-side replay_frames decodes it into a BackendRecorder; the store reads the
        // transcript back byte-exact. This exercises REQ-014 without the live tunnel channel.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let recorder: Arc<dyn Recorder> = Arc::new(BackendRecorder::new(
            backend.clone(),
            Arc::new(BackendLog::new(backend.clone())),
            1 << 20,
        ));

        let (client, server) = tokio::io::duplex(1 << 16);
        // Proxy terminator runs concurrently, draining frames into the durable recorder.
        let replay = tokio::spawn(replay_frames(
            server,
            recorder.clone(),
            FailurePolicy::Strict,
        ));

        // Agent side: capture a pathway session through the forwarding recorder.
        let payload: Vec<u8> = (0u8..=255).cycle().take(256 * 1024 + 500).collect();
        {
            let fwd = ForwardingRecorder::new(client).await?;
            let meta = SessionMeta::new("pw-sess", SessionKind::Pathway, "alice", "pw-7")
                .with_geometry(80, 24);
            fwd.start(&meta).await?;
            fwd.resize("pw-sess", 132, 43).await?;
            fwd.write("pw-sess", &payload).await?;
            fwd.close("pw-sess").await?;
            // Dropping fwd closes the write half → EOF for the replay loop.
        }
        replay.await??;

        let store = RecordingStore::new(backend.clone());
        let idx = store.get("pw-sess").await?;
        assert_eq!(idx.kind, SessionKind::Pathway);
        assert_eq!(idx.user, "alice");
        assert_eq!(idx.size_bytes, payload.len() as u64);
        let events = store.stream_events("pw-sess", 0).await?;
        assert_eq!(format::reassemble_output(&events)?, payload);
        Ok(())
    }
}

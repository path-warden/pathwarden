//! Authenticated remote ownership beneath a durable source guard.
//!
//! Data is framed separately from authority challenges. A challenge is answered only by a
//! watermark observed AFTER the source received it; delayed buffered heartbeats cannot renew
//! authority. The receiver measures the three-second lease from challenge SEND, not receipt.
//! STOPPED is emitted only after SessionGuard has joined work and every protocol cleanup.

use crate::execution::{ExecutionAudit, PendingLaunch, SshLaunch};
use crate::guard::{SessionGuard, SessionRuntime};
use bytes::{Buf, BytesMut};
use futures::StreamExt;
use pw_backend::authority::{AuthorityStatus, CONTINUITY_DEADLINE, HEARTBEAT_INTERVAL};
use pw_backend::ChangeCursor;
use pw_errs::{Error, Result};
use pw_identity::forwarded::ForwardedChannel;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

const START: u8 = 1;
const READY: u8 = 2;
const DATA: u8 = 3;
const CHALLENGE: u8 = 4;
const FRESH: u8 = 5;
const STOP: u8 = 6;
const STOPPED: u8 = 7;
const SSH_LAUNCH: u8 = 8;
const SSH_LAUNCH_ACK: u8 = 9;
const CREDIT: u8 = 10;
const END: u8 = 11;
const VERSION: u8 = 5;
const MAX_DATA: usize = 16 * 1024;

mod stream;
pub use stream::ForwardedStream;
use stream::{Consumed, WINDOW, receive_credit, receive_data};

async fn return_credit<W: AsyncWrite + Unpin>(write: &mut W, available: &mut usize, count: usize) -> Result<()> {
    if count == 0 || count > WINDOW - *available {
        return Err(Error::internal("application consumed uncredited forwarded data"));
    }
    *available += count;
    send(write, CREDIT, &(count as u32).to_be_bytes()).await
}

/// The source's negotiated protocol, carried inside the authenticated ownership channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    App,
    Ssh,
    Kubernetes,
    Egress,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: Protocol,
    pub app_assertion: Option<crate::app::AppAssertion>,
}

impl Request {
    fn validate(&self, context: &pw_identity::AuthContext, expires_at: SystemTime) -> Result<()> {
        if let Some(assertion) = &self.app_assertion {
            if self.protocol != Protocol::App {
                return Err(Error::access_denied(
                    "application assertions require the application protocol",
                ));
            }
            assertion.validate(context, expires_at)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    version: u8,
    id: String,
    expires_ms: u64,
    request: Request,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fresh {
    challenge: u64,
    cursor: ChangeCursor,
}

fn reader<R: AsyncRead>(read: R) -> FramedRead<R, LengthDelimitedCodec> {
    FramedRead::new(
        read,
        LengthDelimitedCodec::builder()
            .max_frame_length(MAX_DATA + 1)
            .new_codec(),
    )
}

fn unpack(frame: Option<std::io::Result<BytesMut>>) -> Result<(u8, BytesMut)> {
    let mut bytes = frame
        .ok_or_else(|| Error::unavailable("remote guard disconnected without stopped proof"))?
        .map_err(Error::unavailable)?;
    if bytes.is_empty() {
        return Err(Error::bad_parameter("empty remote guard frame"));
    }
    let kind = bytes.get_u8();
    Ok((kind, bytes))
}

async fn send<W: AsyncWrite + Unpin>(writer: &mut W, kind: u8, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_DATA {
        return Err(Error::bad_parameter("oversized remote guard frame"));
    }
    tokio::time::timeout(HEARTBEAT_INTERVAL, async {
        writer.write_u32((bytes.len() + 1) as u32).await?;
        writer.write_u8(kind).await?;
        writer.write_all(bytes).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| Error::unavailable("remote guard write deadline exceeded"))?
    .map_err(Error::unavailable)
}

async fn send_json<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    kind: u8,
    value: &T,
    buffer: &mut Vec<u8>,
) -> Result<()> {
    buffer.clear();
    serde_json::to_writer(&mut *buffer, value)
        .map_err(|error| Error::internal(format!("remote guard serialization: {error}")))?;
    send(writer, kind, buffer).await
}

/// Run a source stream and own its remote channel through explicit joined STOPPED proof.
/// `open` must return the channel AFTER its authenticated user DER header has been sent.
/// It is polled under the source guard's cancellation; no remote work may start before START.
pub async fn relay<D, S, F>(
    guard: SessionGuard,
    mut downstream: D,
    request: Request,
    open: F,
) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = Result<S>> + Send + 'static,
{
    request.validate(guard.context(), guard.expires_at())?;
    let start = Start {
        version: VERSION,
        id: guard.id().to_owned(),
        expires_ms: guard
            .expires_at()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::unauthenticated("source expiry precedes epoch"))?
            .as_millis()
            .try_into()
            .map_err(|_| Error::unauthenticated("source expiry is unbounded"))?,
        request,
    };
    let status = guard.authority_status();
    let cancel = guard.cancellation_token();
    let audit = guard.execution_audit()?;
    let (mut local, framed, consumed) = stream::pair();
    let (opened_tx, opened_rx) = oneshot::channel();
    let task = AbortOnDropHandle::new(guard.spawn(async move {
        let opened = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            opened = open => opened,
        };
        let stream = match opened {
            Ok(stream) => stream,
            Err(error) => {
                // No START was sent, so the remote protocol cannot have started resources.
                let _ = opened_tx.send(Err(error));
                return Ok(());
            }
        };
        if opened_tx.send(Ok(())).is_err() {
            return Ok(());
        }
        source(stream, framed, start, status, cancel, audit, consumed).await
    }));
    guard
        .with_cleanup(async move {
            task.await.map_err(|error| {
                Error::unavailable(format!("remote guard owner exited: {error}"))
            })?
        })
        .run_until_cancelled(async move {
            opened_rx
                .await
                .map_err(|_| Error::unavailable("remote opening owner exited"))??;
            tokio::io::copy_bidirectional(&mut downstream, &mut local)
                .await
                .map_err(Error::unavailable)?;
            Ok(())
        })
        .await
}

async fn source<S>(
    stream: S,
    mut local: DuplexStream,
    start: Start,
    status: AuthorityStatus,
    cancel: CancellationToken,
    audit: ExecutionAudit,
    consumed: Arc<Consumed>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut lease = status.lease()?;
    let (read, mut write) = tokio::io::split(stream);
    let mut frames = reader(read);
    let mut json = Vec::with_capacity(512);
    send_json(&mut write, START, &start, &mut json).await?;
    let opening_deadline = Instant::now() + CONTINUITY_DEADLINE;
    let mut ready = false;
    let mut pending: Option<(u64, Instant)> = None;
    let mut last_challenge = 0u64;
    let mut data = [0u8; MAX_DATA];
    let mut receive_available = WINDOW;
    let mut send_available = WINDOW;
    let mut sent_end = false;
    let mut received_end = false;
    loop {
        let read_limit = MAX_DATA.min(send_available);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep_until(opening_deadline), if !ready => {
                return Err(Error::unavailable("remote guard admission deadline exceeded"));
            }
            observation = lease.next_observation() => {
                let (cursor, observed_at) = observation?;
                if let Some((challenge, received_at)) = pending {
                    if observed_at >= received_at {
                        send_json(&mut write, FRESH, &Fresh { challenge, cursor }, &mut json).await?;
                        pending = None;
                    }
                }
            }
            count = consumed.next(), if ready => {
                return_credit(&mut write, &mut receive_available, count).await?;
            }
            read = local.read(&mut data[..read_limit]), if ready && !sent_end && send_available != 0 => {
                let count = read.map_err(Error::unavailable)?;
                if count == 0 {
                    sent_end = true;
                    send(&mut write, END, &[]).await?;
                } else {
                    send_available -= count;
                    send(&mut write, DATA, &data[..count]).await?;
                }
            }
            // Outbound data has priority but cannot run past one credit window.
            // Replenishing that window requires reading incoming control/data frames.
            frame = frames.next() => {
                let (kind, bytes) = unpack(frame)?;
                match kind {
                    READY if !ready && bytes.is_empty() => ready = true,
                    CHALLENGE if bytes.len() == 8 && pending.is_none() => {
                        let challenge = u64::from_be_bytes(bytes[..].try_into().map_err(|_| Error::bad_parameter("invalid challenge"))?);
                        if Some(challenge) != last_challenge.checked_add(1) {
                            return Err(Error::unavailable("remote authority challenge was replayed"));
                        }
                        last_challenge = challenge;
                        pending = Some((challenge, Instant::now()));
                    }
                    SSH_LAUNCH if ready => {
                        let launch: SshLaunch = serde_json::from_slice(&bytes)
                            .map_err(|_| Error::bad_parameter("malformed SSH launch audit"))?;
                        let operation = launch.operation.clone();
                        audit.accept(launch).await?;
                        send(&mut write, SSH_LAUNCH_ACK, operation.as_bytes()).await?;
                    }
                    DATA if ready && !received_end => {
                        receive_data(&mut receive_available, bytes.len())?;
                        // Credit covers free duplex capacity, so this cannot wait for the app.
                        local.write_all(&bytes).await.map_err(Error::unavailable)?;
                    }
                    CREDIT if ready => receive_credit(&mut send_available, &bytes)?,
                    END if ready && !received_end && bytes.is_empty() => {
                        received_end = true;
                        local.shutdown().await.map_err(Error::unavailable)?;
                    }
                    STOPPED if bytes.as_ref() == start.id.as_bytes() => return Ok(()),
                    _ => return Err(Error::bad_parameter("unexpected remote guard response")),
                }
            }
        }
    }
    send(&mut write, STOP, &[]).await?;
    tokio::time::timeout(CONTINUITY_DEADLINE, async {
        loop {
            let (kind, bytes) = unpack(frames.next().await)?;
            match kind {
                STOPPED if bytes.as_ref() == start.id.as_bytes() => return Ok(()),
                DATA | CREDIT | END | CHALLENGE | READY | SSH_LAUNCH => {}
                _ => return Err(Error::bad_parameter("invalid stopped acknowledgement")),
            }
        }
    })
    .await
    .map_err(|_| Error::unavailable("remote resource stop is unacknowledged; fencing required"))?
}

/// Install remote authority monitoring before invoking local admission/work. The opaque channel
/// binds context and control bytes to the same authenticated proxy transport. The callback must
/// run its owned work through the supplied guard and attach all child/pump cleanup to that guard.
pub async fn serve<F, Fut>(
    runtime: &SessionRuntime,
    channel: ForwardedChannel,
    run: F,
) -> Result<()>
where
    F: FnOnce(SessionGuard, ForwardedStream, Request) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let context = channel.context().clone();
    serve_authenticated(runtime, channel, context, run).await
}

async fn serve_authenticated<S, F, Fut>(
    runtime: &SessionRuntime,
    channel: S,
    context: pw_identity::AuthContext,
    run: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(SessionGuard, ForwardedStream, Request) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let (read, write) = tokio::io::split(channel);
    let mut frames = reader(read);
    let (kind, bytes) = unpack(
        tokio::time::timeout(CONTINUITY_DEADLINE, frames.next())
            .await
            .map_err(|_| Error::unavailable("source guard did not provide admission"))?,
    )?;
    if kind != START {
        return Err(Error::bad_parameter("missing source guard admission"));
    }
    let start: Start = serde_json::from_slice(&bytes).map_err(|error| {
        Error::bad_parameter(format!("malformed source guard admission: {error}"))
    })?;
    if start.version != VERSION || start.id.is_empty() || start.id.len() > 512 {
        return Err(Error::bad_parameter("invalid source guard identity"));
    }
    let expires_at = UNIX_EPOCH
        .checked_add(Duration::from_millis(start.expires_ms))
        .ok_or_else(|| Error::unauthenticated("invalid source guard expiry"))?;
    if expires_at <= SystemTime::now() {
        return Err(Error::unauthenticated("source guard already expired"));
    }
    start.request.validate(&context, expires_at)?;
    let (local, framed, consumed) = stream::pair();
    let (lease_tx, lease_rx) = watch::channel(None);
    let (fresh_tx, fresh_rx) = oneshot::channel();
    let (admitted_tx, admitted_rx) = oneshot::channel();
    let (stopped_tx, stopped_rx) = oneshot::channel();
    let (audit_tx, audit_rx) = mpsc::channel(8);
    let id = start.id.clone();
    let task = AbortOnDropHandle::new(runtime.spawn(async move {
        receiver(
            frames,
            write,
            framed,
            ReceiverControl {
                id,
                lease: lease_tx,
                fresh: fresh_tx,
                admitted: admitted_rx,
                stopped: stopped_rx,
                audit_requests: audit_rx,
                consumed,
            },
        )
        .await
    }));
    match tokio::time::timeout(CONTINUITY_DEADLINE, fresh_rx).await {
        Ok(Ok(())) => {}
        failure => {
            task.abort();
            let _ = task.await;
            return Err(Error::unavailable(format!(
                "source freshness admission failed: {failure:?}"
            )));
        }
    }
    let mut guard = SessionGuard::follow(
        runtime,
        context,
        start.id,
        expires_at,
        lease_rx,
        async move {
            // This future runs AFTER work, monitor, and every installed cleanup have been joined.
            stopped_tx
                .send(())
                .map_err(|_| Error::unavailable("remote acknowledgement owner exited"))?;
            task.await.map_err(|error| {
                Error::unavailable(format!("remote acknowledgement owner exited: {error}"))
            })?
        },
    )?;
    guard.install_execution_audit(audit_tx);
    admitted_tx
        .send(())
        .map_err(|_| Error::unavailable("remote admission owner exited"))?;
    run(guard, local, start.request).await
}

/// Serve the same monitored forwarding protocol over a same-cluster replica channel.
pub async fn serve_replica<F, Fut>(
    runtime: &SessionRuntime,
    channel: pw_identity::replica::ReplicaChannel,
    run: F,
) -> Result<()>
where
    F: FnOnce(SessionGuard, ForwardedStream, Request) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let context = channel.context().clone();
    serve_authenticated(runtime, channel, context, run).await
}

struct ReceiverControl {
    id: String,
    lease: watch::Sender<Option<Instant>>,
    fresh: oneshot::Sender<()>,
    admitted: oneshot::Receiver<()>,
    stopped: oneshot::Receiver<()>,
    audit_requests: mpsc::Receiver<PendingLaunch>,
    consumed: Arc<Consumed>,
}

async fn receiver<R, W>(
    mut frames: FramedRead<R, LengthDelimitedCodec>,
    mut write: W,
    mut local: DuplexStream,
    control: ReceiverControl,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let ReceiverControl {
        id,
        lease,
        fresh,
        mut admitted,
        mut stopped,
        mut audit_requests,
        consumed,
    } = control;
    let mut fresh = Some(fresh);
    let mut ready = false;
    let mut stopping = false;
    let mut challenge = 0u64;
    let mut pending: Option<(u64, Instant)> = None;
    let mut cursor: Option<ChangeCursor> = None;
    let mut deadline = Instant::now() + CONTINUITY_DEADLINE;
    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut data = [0u8; MAX_DATA];
    let mut json = Vec::with_capacity(512);
    let mut audit_pending: Option<(String, oneshot::Sender<()>)> = None;
    let mut receive_available = WINDOW;
    let mut send_available = WINDOW;
    let mut sent_end = false;
    let mut received_end = false;
    loop {
        let read_limit = MAX_DATA.min(send_available);
        tokio::select! {
            biased;
            confirmed = &mut stopped => {
                confirmed.map_err(|_| Error::unavailable("remote work stopped without joined cleanup"))?;
                send(&mut write, STOPPED, id.as_bytes()).await?;
                return Ok(());
            }
            _ = tokio::time::sleep_until(deadline), if !stopping => {
                audit_pending.take();
                lease.send_replace(None);
                stopping = true;
                if fresh.is_some() { return Err(Error::unavailable("initial source freshness deadline exceeded")); }
            }
            accepted = &mut admitted, if !ready => {
                accepted.map_err(|_| Error::unavailable("remote guard was not installed"))?;
                if stopping { return Err(Error::unavailable("source expired before remote admission")); }
                send(&mut write, READY, &[]).await?;
                ready = true;
            }
            _ = heartbeat.tick(), if !stopping && pending.is_none() => {
                challenge = challenge.checked_add(1).ok_or_else(|| Error::unavailable("authority challenge exhausted"))?;
                let sent_at = Instant::now();
                send(&mut write, CHALLENGE, &challenge.to_be_bytes()).await?;
                pending = Some((challenge, sent_at));
            }
            launch = audit_requests.recv(), if ready && !stopping && audit_pending.is_none() => {
                let launch = launch.ok_or_else(|| Error::unavailable("SSH launch auditor exited"))?;
                send_json(&mut write, SSH_LAUNCH, &launch.launch, &mut json).await?;
                audit_pending = Some((launch.launch.operation, launch.accepted));
            }
            count = consumed.next(), if ready && !stopping => {
                return_credit(&mut write, &mut receive_available, count).await?;
            }
            read = local.read(&mut data[..read_limit]), if ready && !stopping && !sent_end && send_available != 0 => {
                let count = read.map_err(Error::unavailable)?;
                if count == 0 {
                    sent_end = true;
                    send(&mut write, END, &[]).await?;
                } else {
                    send_available -= count;
                    send(&mut write, DATA, &data[..count]).await?;
                }
            }
            frame = frames.next() => {
                let (kind, bytes) = unpack(frame)?;
                match kind {
                    FRESH if !stopping => {
                        let proof: Fresh = serde_json::from_slice(&bytes)
                            .map_err(|_| Error::bad_parameter("malformed source freshness response"))?;
                        let (expected, sent_at) = pending.take()
                            .ok_or_else(|| Error::unavailable("unsolicited source freshness response"))?;
                        if proof.challenge != expected || Instant::now() >= sent_at + CONTINUITY_DEADLINE
                            || cursor.is_some_and(|previous| !proof.cursor.has_reached(previous)) {
                            return Err(Error::unavailable("source freshness response is replayed or discontinuous"));
                        }
                        cursor = Some(proof.cursor);
                        deadline = sent_at + CONTINUITY_DEADLINE;
                        lease.send_replace(Some(deadline));
                        if let Some(fresh) = fresh.take() {
                            fresh.send(()).map_err(|_| Error::unavailable("remote admission caller exited"))?;
                        }
                    }
                    SSH_LAUNCH_ACK if ready && !stopping => {
                        let (operation, accepted) = audit_pending.take()
                            .ok_or_else(|| Error::bad_parameter("unsolicited SSH launch audit acknowledgement"))?;
                        if bytes.as_ref() != operation.as_bytes() {
                            return Err(Error::bad_parameter("SSH launch audit acknowledgement mismatch"));
                        }
                        let _ = accepted.send(());
                    }
                    DATA if ready && !stopping && !received_end => {
                        receive_data(&mut receive_available, bytes.len())?;
                        local.write_all(&bytes).await.map_err(Error::unavailable)?;
                    }
                    CREDIT if ready && !stopping => receive_credit(&mut send_available, &bytes)?,
                    END if ready && !stopping && !received_end && bytes.is_empty() => {
                        received_end = true;
                        local.shutdown().await.map_err(Error::unavailable)?;
                    }
                    STOP if bytes.is_empty() => {
                        audit_pending.take();
                        lease.send_replace(None);
                        stopping = true;
                        if fresh.is_some() {
                            // No fresh proof has reached serve(), so no guard/work can exist yet.
                            send(&mut write, STOPPED, id.as_bytes()).await?;
                            return Ok(());
                        }
                    }
                    DATA | CREDIT | END | FRESH | SSH_LAUNCH_ACK if stopping => {},
                    _ => return Err(Error::bad_parameter("unexpected source guard frame")),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

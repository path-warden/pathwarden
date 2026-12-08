//! SSH access server: russh handler doing certificate auth + command execution (Requirement 11);
//! optionally recording session transcripts through a [`Recorder`] (specs/session-recording §3.3).
//!
//! russh verifies the SSH certificate's signature and key ownership, then calls
//! [`russh::server::Handler::auth_openssh_certificate`]; we additionally validate the certificate
//! against the cluster CA and the requested login ([`crate::validate_user_cert`]) — the
//! security-critical decision, unit-tested in [`crate`]. Exec and shell requests, with or without a
//! PTY, share [`PreparedCommand`] and the resolved OS identity transition.
//!
//! The configured [`Recorder`] captures exec and shell output, terminal resizes, and finalization.
//! An explicitly configured [`pw_session::NoopRecorder`] disables transcript capture without
//! bypassing authority admission, mandatory account-launch audit, or owned cleanup.
//!
//! The end-to-end certificate-auth tests use russh's external-signer certificate path. This avoids
//! the pinned client's broken inline certificate-signature path while still exercising the complete
//! SSH wire exchange and the server's signature, CA, validity, and principal checks.

use crate::{validate_user_cert, OsIdentityResolver, PreparedCommand};
// Only the test-module `Recorder` stand-ins need `#[async_trait]` now that the russh Handler impls
// use native async fn (russh 0.65).
#[cfg(test)]
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::{ssh::AuthenticatedSshHandler, AuthContext};
use pw_locks::LockStore;
use pw_session::guard::{SessionGuard, SessionRuntime};
#[cfg(test)]
use pw_session::NoopRecorder;
use pw_session::execution::{SshChannelAction, SshChannelAuthorizer, SshChannelProof};
use pw_session::{CloseReason, ExecutionAudit, Recorder, SessionKind, SessionMeta};
use russh::server::{Auth, Config, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use ssh_key::{Certificate, PrivateKey, PublicKey};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

struct OwnedTasks {
    tasks: JoinSet<Result<()>>,
    failure: Option<String>,
}

struct Resources {
    cancel: CancellationToken,
    owned: Mutex<OwnedTasks>,
}

impl Resources {
    async fn spawn(
        &self,
        work: impl std::future::Future<Output = Result<()>> + Send + 'static,
    ) -> Result<()> {
        let mut owned = self.owned.lock().await;
        while let Some(result) = owned.tasks.try_join_next() {
            if let Err(error) = result.map_err(Error::unavailable).and_then(|result| result) {
                owned.failure.get_or_insert_with(|| error.to_string());
            }
        }
        if self.cancel.is_cancelled() || owned.failure.is_some() {
            return Err(Error::unavailable("SSH resource owner has stopped"));
        }
        owned.tasks.spawn(work);
        Ok(())
    }

    async fn close(&self) -> Result<()> {
        self.cancel.cancel();
        let mut owned = self.owned.lock().await;
        while let Some(result) = owned.tasks.join_next().await {
            if let Err(error) = result.map_err(Error::unavailable).and_then(|result| result) {
                owned.failure.get_or_insert_with(|| error.to_string());
            }
        }
        match owned.failure.take() {
            Some(error) => Err(Error::unavailable(error)),
            None => Ok(()),
        }
    }
}

struct ConnectionOwner {
    task: Option<JoinHandle<()>>,
    io_cancel: CancellationToken,
    resources: Arc<Resources>,
    runtime: Arc<SessionRuntime>,
}

impl ConnectionOwner {
    async fn close(mut self) -> Result<()> {
        self.io_cancel.cancel();
        self.resources.cancel.cancel();
        let joined = match self.task.take() {
            Some(task) => task.await.map_err(Error::unavailable),
            None => Ok(()),
        };
        let resources = self.resources.close().await;
        joined?;
        resources
    }
}

impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        self.io_cancel.cancel();
        self.resources.cancel.cancel();
        if let Some(task) = self.task.take() {
            let resources = self.resources.clone();
            self.runtime.spawn(async move {
                if let Err(error) = task.await {
                    tracing::error!(%error, "SSH driver owner failed");
                }
                if let Err(error) = resources.close().await {
                    tracing::error!(%error, "SSH cleanup remains unproven");
                }
            });
        }
    }
}

struct Authentication {
    context: AuthContext,
    authority: Vec<pw_backend::Condition>,
    permit: oneshot::Sender<ExecutionAudit>,
}

/// Channel input and its cancellation owner; process cleanup belongs to Resources.
struct ShellSession {
    writer: Option<ChannelInput>,
    _cancel: tokio_util::sync::DropGuard,
}

enum ChannelInput {
    Pty(pty_process::OwnedWritePty),
    Pipe(tokio::process::ChildStdin),
}

impl ChannelInput {
    async fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Pty(writer) => writer.write_all(bytes).await,
            Self::Pipe(writer) => writer.write_all(bytes).await,
        }
    }
}

enum ChannelOutput {
    Pty(pty_process::OwnedReadPty),
    Pipe(tokio::process::ChildStdout),
}

impl ChannelOutput {
    async fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Pty(reader) => match reader.read(bytes).await {
                Err(error)
                    if error.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) =>
                {
                    Ok(0)
                }
                result => result,
            },
            Self::Pipe(reader) => reader.read(bytes).await,
        }
    }
}

struct PtyRequest {
    term: String,
    cols: u16,
    rows: u16,
}

struct ProcessOutput {
    handle: russh::server::Handle,
    channel: ChannelId,
    recorder: Arc<dyn Recorder>,
    session_id: String,
    cancel: CancellationToken,
}

impl ProcessOutput {
    async fn run(
        self,
        group: crate::process::ProcessGroup,
        mut reader: ChannelOutput,
        stderr: Option<tokio::process::ChildStderr>,
    ) -> Result<()> {
        let pump = async {
            let mut out = vec![0u8; 16 * 1024];
            let mut err = vec![0u8; 16 * 1024];
            let mut stdout_open = true;
            let mut stderr = stderr;
            let mut failure = Box::pin(self.recorder.failed(&self.session_id));
            let reason = loop {
                if !stdout_open && stderr.is_none() {
                    break CloseReason::Normal;
                }
                let (read, extended) = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => break CloseReason::Interrupted,
                    recording_error = &mut failure => {
                        tracing::warn!("recording persistence failed, ending session: {recording_error}");
                        break CloseReason::Interrupted;
                    },
                    read = reader.read(&mut out), if stdout_open => (read, false),
                    read = async {
                        match stderr.as_mut() {
                            Some(reader) => reader.read(&mut err).await,
                            None => std::future::pending().await,
                        }
                    }, if stderr.is_some() => (read, true),
                };
                let count = match read {
                    Ok(0) => {
                        if extended {
                            stderr = None;
                        } else {
                            stdout_open = false;
                        }
                        continue;
                    }
                    Ok(count) => count,
                    Err(_) => break CloseReason::Interrupted,
                };
                let bytes = if extended {
                    &err[..count]
                } else {
                    &out[..count]
                };
                let recorded = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => break CloseReason::Interrupted,
                    _ = &mut failure => break CloseReason::Interrupted,
                    recorded = tee_output(&self.recorder, &self.session_id, bytes) => recorded,
                };
                if !recorded {
                    break CloseReason::Interrupted;
                }
                let sent = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => break CloseReason::Interrupted,
                    _ = &mut failure => break CloseReason::Interrupted,
                    sent = async {
                        if extended {
                            self.handle.extended_data(self.channel, 1, bytes.to_vec()).await
                        } else {
                            self.handle.data(self.channel, bytes.to_vec()).await
                        }
                    } => sent,
                };
                if sent.is_err() {
                    break CloseReason::Interrupted;
                }
            };
            if reason != CloseReason::Normal {
                self.cancel.cancel();
            }
            reason
        };
        let stopping = async {
            let stopped = group.wait(self.cancel.clone()).await;
            if stopped.is_err() {
                self.cancel.cancel();
            }
            stopped
        };
        let (stopped, reason) = tokio::join!(stopping, pump);
        if let Err(error) = self.recorder.close_with(&self.session_id, reason).await {
            tracing::warn!(%error, "SSH recording finalization failed");
        }
        let status = stopped?;
        let code = status.code().unwrap_or(255).max(0) as u32;
        let _ = self.handle.exit_status_request(self.channel, code).await;
        let _ = self.handle.eof(self.channel).await;
        let _ = self.handle.close(self.channel).await;
        Ok(())
    }
}

fn now_unix() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(error) => {
            tracing::error!(%error, "system clock is before Unix epoch");
            0
        }
    }
}

/// A fresh, cluster-unique recording/session id.
fn new_session_id() -> String {
    format!("ssh-{}", uuid::Uuid::new_v4())
}

/// Parse cluster SSH CA public keys from their OpenSSH `authorized_keys` representations.
pub fn parse_ssh_ca_pubkeys(openssh: &[String]) -> Result<Vec<PublicKey>> {
    let mut keys = Vec::with_capacity(openssh.len());
    for s in openssh {
        keys.push(
            PublicKey::from_openssh(s)
                .map_err(|e| Error::bad_parameter(format!("ssh ca pubkey: {e}")))?,
        );
    }
    Ok(keys)
}

/// Tee one PTY output chunk to the recorder. Returns `true` to keep the session running, `false` if
/// recording failed under a strict policy (the caller then tears the session down, REQ-021).
async fn tee_output(recorder: &Arc<dyn Recorder>, session_id: &str, chunk: &[u8]) -> bool {
    match recorder.write(session_id, chunk).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!("recording write failed, ending session: {e}");
            false
        }
    }
}


#[derive(Default)]
struct ChannelProof {
    id: Option<String>,
    signature: Option<String>,
    invalid: bool,
}

impl ChannelProof {
    fn receive(&mut self, name: &str, value: &str) -> bool {
        let (slot, hex) = match name {
            "PATHWARD_ACTION_ID" => (&mut self.id, value.strip_prefix("a1.").filter(|id| id.len() == 64)),
            "PATHWARD_ACTION_SIGNATURE" => (&mut self.signature, Some(value).filter(|s| s.len() == 128)),
            _ => return false,
        };
        if self.invalid || slot.is_some() || !hex.is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
            self.invalid = true;
            return false;
        }
        *slot = Some(value.to_owned());
        true
    }

    fn finish(self) -> Result<SshChannelProof> {
        match (self.invalid, self.id, self.signature) {
            (false, Some(id), Some(signature)) => Ok(SshChannelProof { id, signature }),
            _ => Err(Error::access_denied("incomplete or invalid SSH channel proof")),
        }
    }
}

/// Per-connection SSH access handler.
struct SshAccessHandler {
    ca_pubkeys: Arc<Vec<PublicKey>>,
    login: String,
    target: String,
    recorder: Arc<dyn Recorder>,
    resolver: OsIdentityResolver,
    shells: HashMap<ChannelId, ShellSession>,
    channel_proofs: HashMap<ChannelId, ChannelProof>,
    ptys: HashMap<ChannelId, PtyRequest>,
    session_ids: HashMap<ChannelId, String>,
    authority: Vec<pw_backend::Condition>,
    authenticated: Option<oneshot::Sender<Authentication>>,
    execution_audit: Option<ExecutionAudit>,
    resources: Arc<Resources>,
    cancel: CancellationToken,
}

impl SshAccessHandler {
    fn new(
        ca_pubkeys: Arc<Vec<PublicKey>>,
        authenticated: oneshot::Sender<Authentication>,
        resources: Arc<Resources>,
        recorder: Arc<dyn Recorder>,
        target: String,
        resolver: OsIdentityResolver,
    ) -> Self {
        SshAccessHandler {
            ca_pubkeys,
            login: String::new(),
            target,
            recorder,
            resolver,
            shells: HashMap::new(),
            channel_proofs: HashMap::new(),
            ptys: HashMap::new(),
            session_ids: HashMap::new(),
            authority: Vec::new(),
            authenticated: Some(authenticated),
            execution_audit: None,
            cancel: resources.cancel.clone(),
            resources,
        }
    }

    /// Prepare, audit, record and launch the same account-owned process for every supported request.
    async fn start_command(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
        command: Option<&str>,
    ) -> Result<()> {
        if self.session_ids.contains_key(&channel) {
            return Err(Error::access_denied("SSH channel is already executing"));
        }
        let resolver = self.resolver;
        let account = resolver.resolve(&self.login)?;
        let mut plan = match command {
            Some(command) => resolver.prepare_exec(account, command)?,
            None => resolver.prepare_shell(account, None)?,
        };
        let proof = self.channel_proofs.remove(&channel).map(ChannelProof::finish).transpose()?;
        let action = SshChannelAction::new(command, proof);
        let geometry = self.ptys.get(&channel).map(|pty| (pty.cols, pty.rows));
        if let Some(pty) = self.ptys.get(&channel) {
            plan = plan.with_terminal(&pty.term)?;
        }
        let session_id = new_session_id();
        let kind = match (geometry, command) {
            (Some(_), _) => SessionKind::SshPty,
            (None, Some(_)) => SessionKind::SshExec,
            (None, None) => SessionKind::SshShell,
        };
        let mut meta = SessionMeta::new(&session_id, kind, plan.account().name(), &self.target);
        if let Some(command) = command {
            meta = meta.with_command(command);
        }
        if let Some((cols, rows)) = geometry {
            meta = meta.with_geometry(cols, rows);
        }
        self.recorder.start(&meta).await?;
        let launch = async {
            let audit = self.execution_audit.as_ref().ok_or_else(|| Error::unavailable("SSH execution auditor is missing"))?;
            audit.ssh_channel_launch(
                &session_id,
                plan.account().name(),
                plan.account().uid(),
                plan.account().gid(),
                Some(action),
            ).await?;
            self.session_ids.insert(channel, session_id.clone());
            self.spawn_process(channel, session, session_id.clone(), plan, geometry).await
        }.await;
        if launch.is_err() {
            self.session_ids.remove(&channel);
            if let Err(error) = self.recorder.close_with(&session_id, CloseReason::Interrupted).await {
                tracing::warn!(%error, "failed to finalize rejected SSH launch recording");
            }
        }
        launch
    }

    async fn spawn_process(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
        session_id: String,
        plan: PreparedCommand,
        geometry: Option<(u16, u16)>,
    ) -> Result<()> {
        let cancelled = self.cancel.child_token();
        let channel_owner = cancelled.clone().drop_guard();
        let output = ProcessOutput {
            handle: session.handle(),
            channel,
            recorder: self.recorder.clone(),
            session_id,
            cancel: cancelled.clone(),
        };
        let (writer_tx, writer_rx) = oneshot::channel();
        self.resources
            .spawn(async move {
                if cancelled.is_cancelled() {
                    return Err(Error::access_denied("SSH launch owner stopped"));
                }
                let changed = crate::process::ProcessGroup::notifications()?;
                let (group, reader, writer, stderr) = if let Some((cols, rows)) = geometry {
                    let (pty, pts) = pty_process::open().map_err(Error::unavailable)?;
                    pty.resize(pty_process::Size::new(rows, cols))
                        .map_err(Error::unavailable)?;
                    let child = plan.spawn_pty(pts)?;
                    let group = crate::process::ProcessGroup::new(child, changed)?;
                    let (reader, writer) = pty.into_split();
                    (
                        group,
                        ChannelOutput::Pty(reader),
                        ChannelInput::Pty(writer),
                        None,
                    )
                } else {
                    let mut child = plan.spawn_stdio()?;
                    let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
                    let group = crate::process::ProcessGroup::new(child, changed)?;
                    let (Some(stdin), Some(stdout), Some(stderr)) = pipes else {
                        cancelled.cancel();
                        group.wait(cancelled).await?;
                        return Err(Error::internal("SSH launch did not supply owned pipes"));
                    };
                    (
                        group,
                        ChannelOutput::Pipe(stdout),
                        ChannelInput::Pipe(stdin),
                        Some(stderr),
                    )
                };
                if writer_tx.send(writer).is_err() {
                    cancelled.cancel();
                }
                output.run(group, reader, stderr).await
            })
            .await?;
        let writer = writer_rx
            .await
            .map_err(|_| Error::unavailable("SSH process owner exited"))?;
        self.shells.insert(
            channel,
            ShellSession {
                writer: Some(writer),
                _cancel: channel_owner,
            },
        );
        session
            .channel_success(channel)
            .map_err(Error::unavailable)?;
        Ok(())
    }
}

impl AuthenticatedSshHandler for SshAccessHandler {
    async fn authenticated(
        &mut self,
        context: AuthContext,
        login: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        let Some(authenticated) = self.authenticated.take() else {
            return Ok(reject());
        };
        let (permit, ready) = oneshot::channel();
        if authenticated
            .send(Authentication {
                context,
                authority: std::mem::take(&mut self.authority),
                permit,
            })
            .is_err()
        {
            return Ok(reject());
        }
        let Ok(audit) = ready.await else {
            return Ok(reject());
        };
        self.execution_audit = Some(audit);
        self.login = login.to_owned();
        Ok(Auth::Accept)
    }
}

fn reject() -> Auth {
    Auth::reject()
}

impl Handler for SshAccessHandler {
    type Error = russh::Error;

    /// Accept the offer phase so the client proceeds to send a signed certificate; the actual trust
    /// decision happens in [`Self::auth_openssh_certificate`].
    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _key: PublicKeyOffer<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    /// Raw public keys (non-certificate) are never trusted.
    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(reject())
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> std::result::Result<Auth, Self::Error> {
        if validate_user_cert(certificate, &self.ca_pubkeys, user, now_unix()).is_err() {
            return Ok(reject());
        }
        self.authority = match certificate
            .extensions()
            .get(pw_identity::ssh::AUTHORITY_EXTENSION)
        {
            Some(encoded) => match serde_json::from_str(encoded) {
                Ok(checks) => checks,
                Err(_) => return Ok(reject()),
            },
            None => Vec::new(),
        };
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let Ok(command) = std::str::from_utf8(data) else {
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        };
        if let Err(error) = self.start_command(channel, session, Some(command)).await {
            tracing::warn!(%error, "SSH account execution denied");
            session.channel_failure(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    /// Accept a PTY allocation request, capturing the requested geometry for the recording header.
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let term = match crate::validate_term(term) {
            Ok(term)
                if !self.ptys.contains_key(&channel)
                    && !self.session_ids.contains_key(&channel) =>
            {
                term
            }
            _ => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        self.ptys.insert(
            channel,
            PtyRequest {
                term,
                cols: col_width.min(u16::MAX as u32) as u16,
                rows: row_height.min(u16::MAX as u32) as u16,
            },
        );
        session.channel_success(channel)?;
        Ok(())
    }

    /// Shell requests use pipes unless the client explicitly requested a PTY.
    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Err(error) = self.start_command(channel, session, None).await {
            tracing::warn!(%error, "SSH account shell denied");
            session.channel_failure(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    /// Client data is forwarded only to the owned process's input.
    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(writer) = self
            .shells
            .get_mut(&channel)
            .and_then(|shell| shell.writer.as_mut())
        {
            if let Err(error) = writer.write_all(data).await {
                tracing::warn!(%error, "failed to write SSH process input");
                self.cancel.cancel();
            }
        }
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(shell) = self.shells.get_mut(&channel) {
            // Dropping piped stdin delivers EOF without cancelling the process or its output.
            shell.writer.take();
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let accepted = matches!(variable_name, "PATHWARD_ACTION_ID" | "PATHWARD_ACTION_SIGNATURE")
            && !self.session_ids.contains_key(&channel)
            && self.channel_proofs.entry(channel).or_default().receive(variable_name, variable_value);
        if accepted {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        // No subsystem is implemented; never translate an arbitrary name into a command.
        // Terminate after the failure reply because this channel has no valid execution state.
        session.channel_failure(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(pty) = self.ptys.get_mut(&channel) {
            let cols = col_width.min(u16::MAX as u32) as u16;
            let rows = row_height.min(u16::MAX as u32) as u16;
            pty.cols = cols;
            pty.rows = rows;
            if let Some(ChannelInput::Pty(writer)) = self
                .shells
                .get(&channel)
                .and_then(|shell| shell.writer.as_ref())
            {
                if let Err(error) = writer.resize(pty_process::Size::new(rows, cols)) {
                    tracing::warn!(%error, "failed to resize SSH PTY");
                    self.cancel.cancel();
                }
            }
        }
        if let Some(session_id) = self
            .session_ids
            .get(&channel)
            .filter(|_| self.ptys.contains_key(&channel))
        {
            let cols = col_width.min(u16::MAX as u32) as u16;
            let rows = row_height.min(u16::MAX as u32) as u16;
            if let Err(error) = self.recorder.resize(session_id, cols, rows).await {
                tracing::warn!(%error, "failed to record SSH PTY resize");
                self.cancel.cancel();
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        // The channel token stops the owned group; Resources joins process and recording cleanup.
        self.shells.remove(&channel);
        self.channel_proofs.remove(&channel);
        self.ptys.remove(&channel);
        self.session_ids.remove(&channel);
        // Complete the bidirectional close handshake for russh 0.65 clients.
        session.close(channel)?;
        Ok(())
    }
}

pub type SshPolicyFactory =
    dyn Fn(&AuthContext, &[pw_backend::Condition]) -> Arc<dyn SshChannelAuthorizer>
        + Send
        + Sync;
enum Admission {
    Local(Arc<dyn LockStore>, Option<Arc<SshPolicyFactory>>),
    Forwarded(Box<SessionGuard>),
}
/// Shared resources for one SSH session.
pub struct SshSessionConfig {
    pub recorder: Arc<dyn Recorder>,
    pub target: String,
    pub runtime: Arc<SessionRuntime>,
}

impl SshSessionConfig {
    pub fn new(recorder: Arc<dyn Recorder>, target: impl Into<String>, runtime: Arc<SessionRuntime>) -> Self {
        Self {
            recorder,
            target: target.into(),
            runtime,
        }
    }
}

/// Serve SSH using an explicitly finite live trust view.
pub async fn serve_ssh_session<R>(
    stream: R,
    host_key: PrivateKey,
    trust: &pw_ca::TrustView,
    session: SshSessionConfig,
    lock_store: Arc<dyn LockStore>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    trust.check(std::time::SystemTime::now())?;
    let keys = parse_ssh_ca_pubkeys(trust.public_keys())?;
    serve_connection(
        stream,
        host_key,
        keys,
        session,
        Admission::Local(lock_store, None),
        trust.valid_until(),
        OsIdentityResolver::default(),
    )
    .await
}

/// Serve inner SSH under authenticated source ownership with finite live trust.
pub async fn serve_ssh_session_with_parent<R>(
    stream: R,
    host_key: PrivateKey,
    trust: &pw_ca::TrustView,
    session: SshSessionConfig,
    parent: SessionGuard,
    resolver: OsIdentityResolver,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    trust.check(std::time::SystemTime::now())?;
    let keys = parse_ssh_ca_pubkeys(trust.public_keys())?;
    serve_connection(
        stream,
        host_key,
        keys,
        session,
        Admission::Forwarded(Box::new(parent)),
        trust.valid_until(),
        resolver,
    )
    .await
}
pub async fn serve_ssh_session_with_policy<R>(
    stream: R,
    host_key: PrivateKey,
    trust: &pw_ca::TrustView,
    session: SshSessionConfig,
    lock_store: Arc<dyn LockStore>,
    factory: Arc<SshPolicyFactory>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    trust.check(SystemTime::now())?;
    let keys = parse_ssh_ca_pubkeys(trust.public_keys())?;
    serve_connection(
        stream,
        host_key,
        keys,
        session,
        Admission::Local(lock_store, Some(factory)),
        trust.valid_until(),
        OsIdentityResolver::default(),
    )
    .await
}


async fn serve_connection<R>(
    stream: R,
    host_key: PrivateKey,
    ca_pubkeys: Vec<PublicKey>,
    session: SshSessionConfig,
    admission: Admission,
    trust_deadline: std::time::SystemTime,
    resolver: OsIdentityResolver,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let SshSessionConfig {
        recorder,
        target,
        runtime,
    } = session;
    let resources = Arc::new(Resources {
        cancel: CancellationToken::new(),
        owned: Mutex::new(OwnedTasks {
            tasks: JoinSet::new(),
            failure: None,
        }),
    });
    let parent_context = match &admission {
        Admission::Forwarded(parent) => Some(parent.context().clone()),
        Admission::Local(_, _) => None,
    };
    let parent_cancel = match &admission {
        Admission::Forwarded(parent) => parent.cancellation_token(),
        Admission::Local(_, _) => CancellationToken::new(),
    };
    let (auth_tx, auth_rx) = oneshot::channel();
    let (result_tx, result_rx) = oneshot::channel();
    let handler = SshAccessHandler::new(
        Arc::new(ca_pubkeys),
        auth_tx,
        resources.clone(),
        recorder,
        target,
        resolver,
    );
    let config = Arc::new(Config {
        keys: vec![host_key],
        ..Default::default()
    });
    let io_cancel = CancellationToken::new();
    let transport_cancel = io_cancel.clone();
    let finished = CancellationToken::new();
    let finished_owner = finished.clone().drop_guard();
    let resource_owner = resources.cancel.clone().drop_guard();
    let task = runtime.spawn(async move {
        let _finished = finished_owner;
        let _resources = resource_owner;
        let result = async {
            let (_, running) = pw_identity::ssh::run_ssh(
                config,
                stream,
                handler,
                parent_context,
                transport_cancel,
            )
            .await
            .map_err(Error::unavailable)?;
            running.await.map_err(Error::unavailable)
        }
        .await;
        let _ = result_tx.send(result);
    });
    let owner = ConnectionOwner {
        task: Some(task),
        io_cancel,
        resources,
        runtime: runtime.clone(),
    };
    // Install cleanup before yielding: aborting the caller during authentication must not let a
    // forwarded guard acknowledge while russh's independently driven connection is still alive.
    let (admission, owner) = match admission {
        Admission::Forwarded(parent) => (
            Admission::Forwarded(Box::new(parent.with_cleanup(owner.close()))),
            None,
        ),
        local => (local, Some(owner)),
    };
    let authenticated = tokio::select! {
        biased;
        _ = parent_cancel.cancelled() => return Err(Error::access_denied("SSH source authority stopped before authentication")),
        authenticated = auth_rx => authenticated.map_err(|_| Error::unauthenticated("SSH transport did not authenticate"))?,
        _ = finished.cancelled() => return Err(Error::unauthenticated("SSH connection ended before authentication")),
        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => return Err(Error::unavailable("SSH authentication deadline exceeded")),
    };
    let guard = match admission {
        Admission::Forwarded(parent) => parent.restrict_to(authenticated.context)?,
        Admission::Local(locks, policy) => {
            let subject = authenticated.context.source_identity().username.as_str();
            let subject_key = pw_locks::revocation::subject_key(subject);
            let has_canonical_epoch = authenticated.authority.iter().any(|condition| {
                pw_locks::revocation::subject_epoch_condition(condition) == Some(subject_key.as_str())
            });
            if !has_canonical_epoch {
                return Err(Error::access_denied("SSH certificate lacks signed canonical subject epoch"));
            }
            let mut checks = locks.check_guarded(subject).await?;
            let policy_authorizer = policy.map(|factory| factory(&authenticated.context, &authenticated.authority));
            checks.add_conditions(authenticated.authority);
            let expires_at = authenticated.context.expires_at();
            let mut guard = SessionGuard::admit(&runtime, authenticated.context, checks, expires_at.min(trust_deadline)).await?;
            if let Some(policy_authorizer) = policy_authorizer {
                guard.with_ssh_channel_authorizer(policy_authorizer)?;
            }
            let owner = owner.ok_or_else(|| Error::internal("SSH connection owner missing"))?;
            guard.with_cleanup(owner.close())
        }
    };
    let audit = guard.execution_audit()?;
    let trust_remaining = trust_deadline
        .duration_since(std::time::SystemTime::now())
        .unwrap_or_default();
    guard
        .run_until_cancelled(async move {
            tokio::select! {
                biased;
                _ = tokio::time::sleep(trust_remaining) => Err(Error::access_denied("SSH trust view expired")),
                result = async {
                    authenticated
                        .permit
                        .send(audit)
                        .map_err(|_| Error::unavailable("SSH authentication owner exited"))?;
                    result_rx
                        .await
                        .map_err(|_| Error::unavailable("SSH connection owner exited"))?
                } => result,
            }
        })
        .await
}

#[cfg(test)]
async fn serve_ssh<R>(stream: R, host_key: PrivateKey, trust: pw_ca::TrustView) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
    let locks = Arc::new(pw_locks::BackendLockStore::new(backend.clone()).await?);
    let runtime = Arc::new(SessionRuntime::new(backend));
    let result = serve_ssh_session(
        stream,
        host_key,
        &trust,
        SshSessionConfig::new(Arc::new(NoopRecorder), "test", runtime.clone()),
        locks,
    )
    .await;
    runtime.shutdown().await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_adminops::accounts::{AccountDeactivation, AccountLifecycle};
    use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
    use pw_backend::{Backend, MemoryBackend};
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, SshHostReq, SshUserReq};
    use pw_session::{BufferEvent, BufferRecorder};
    use pw_test_support::{required, TestResult};
    use russh::keys::agent::AgentIdentity;
    use russh::{ChannelMsg, Disconnect};
    use signature::Signer as _;
    use ssh_encoding::Encode as _;
    use ssh_key::certificate::{Builder as CertificateBuilder, CertType};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    async fn test_ca(cluster: &str, key: &[u8]) -> TestResult<CertAuthority> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        Ok(
            CertAuthority::load_or_init(cluster, Encryptor::from_master(key)?, backend, audit)
                .await?,
        )
    }

    struct ClientHandler;
    impl russh::client::Handler for ClientHandler {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> std::result::Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// In-process equivalent of an SSH agent for russh's external-signer certificate flow.
    ///
    /// russh 0.65's inline `authenticate_openssh_cert` path does not produce a signature that its
    /// server accepts. Its `FutureCertificate` path is the supported compatibility route and is
    /// also what a real OpenSSH agent-backed client exercises.
    struct PrivateKeySigner {
        key: PrivateKey,
    }

    #[derive(Debug)]
    struct PrivateKeySignerError(String);

    impl std::fmt::Display for PrivateKeySignerError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(&self.0)
        }
    }

    impl std::error::Error for PrivateKeySignerError {}

    impl From<russh::SendError> for PrivateKeySignerError {
        fn from(error: russh::SendError) -> Self {
            Self(error.to_string())
        }
    }

    impl russh::Signer for PrivateKeySigner {
        type Error = PrivateKeySignerError;

        async fn auth_sign(
            &mut self,
            _identity: &AgentIdentity,
            _hash_alg: Option<ssh_key::HashAlg>,
            mut to_sign: Vec<u8>,
        ) -> std::result::Result<Vec<u8>, Self::Error> {
            let signature = self
                .key
                .try_sign(&to_sign)
                .map_err(|error| PrivateKeySignerError(error.to_string()))?;
            let mut encoded = Vec::new();
            signature
                .encode(&mut encoded)
                .map_err(|error| PrivateKeySignerError(error.to_string()))?;
            let encoded_len = u32::try_from(encoded.len())
                .map_err(|error| PrivateKeySignerError(error.to_string()))?;
            to_sign.extend_from_slice(&encoded_len.to_be_bytes());
            to_sign.extend_from_slice(&encoded);
            Ok(to_sign)
        }
    }

    async fn authenticate_wire(
        login: &str,
        cert_pem: &str,
        key_pem: &str,
        trust: pw_ca::TrustView,
    ) -> TestResult<bool> {
        let cert = Certificate::from_openssh(cert_pem)?;
        let subject_key = PrivateKey::from_openssh(key_pem)?;
        let (server_io, client_io) = tokio::io::duplex(1 << 18);
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let server_task = tokio::spawn(async move { serve_ssh(server_io, host_key, trust).await });

        let config = Arc::new(russh::client::Config::default());
        let mut handle = match russh::client::connect_stream(config, client_io, ClientHandler).await
        {
            Ok(handle) => handle,
            Err(error) => {
                let _ = server_task.await;
                return Err(error.into());
            }
        };
        let mut signer = PrivateKeySigner { key: subject_key };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            handle.authenticate_certificate_with(login, cert, None, &mut signer),
        )
        .await;
        let success = result
            .as_ref()
            .is_ok_and(|result| result.as_ref().is_ok_and(|result| result.success()));
        let disconnected = handle
            .disconnect(Disconnect::ByApplication, "test complete", "")
            .await;
        drop(handle);
        match server_task.await? {
            // Admission may close the transport before its rejection is flushed.
            // Require both a typed server refusal and no successful client auth.
            Err(Error::Unauthenticated(_) | Error::AccessDenied(_)) if !success => Ok(false),
            Err(error) => Err(error.into()),
            Ok(()) => {
                let result = result??;
                disconnected?;
                Ok(result.success())
            }
        }
    }

    /// A recorder whose `start` fails on demand (a stand-in for a strict policy's start refusal).
    struct StartFailRecorder;
    #[async_trait]
    impl Recorder for StartFailRecorder {
        async fn start(&self, _meta: &SessionMeta) -> Result<()> {
            Err(Error::unavailable("start refused"))
        }
        async fn write(&self, _id: &str, _chunk: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn close(&self, _id: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn tee_output_records_and_continues() {
        // REQ-010: PTY output is teed to the recorder; a successful write keeps the session running.
        let recorder = Arc::new(BufferRecorder::new());
        let rec: Arc<dyn Recorder> = recorder.clone();
        assert!(tee_output(&rec, "s1", b"line-1\r\n").await);
        assert!(tee_output(&rec, "s1", b"line-2\r\n").await);
        assert_eq!(recorder.recorded("s1"), b"line-1\r\nline-2\r\n");
    }

    struct OutputChannel(Option<tokio::sync::oneshot::Sender<(russh::server::Handle, ChannelId)>>);

    impl russh::server::Handler for OutputChannel {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            reply.accept().await;
            if let Some(output) = self.0.take() {
                let _ = output.send((session.handle(), channel.id()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn process_output_reaps_quiet_failed_recording_and_finishes_normal_eof() -> TestResult {
        // Exercise the actual output owner and process group without requiring a root NSS fixture.
        // The in-memory SSH peer supplies only a channel; this is not an authentication test.
        for interrupted in [true, false] {
            let backend: Arc<dyn Backend> = MemoryBackend::new();
            let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
            let recorder = Arc::new(pw_recording::PolicyRecorder::new(
                Arc::new(pw_recording::BackendRecorder::new(
                    backend.clone(),
                    audit.clone(),
                    1 << 20,
                )),
                audit,
                pw_recording::FailurePolicy::Strict,
            ));
            let meta = SessionMeta::new("output-owner", SessionKind::SshExec, "fixture", "local");
            recorder.start(&meta).await?;
            let (output, ready) = tokio::sync::oneshot::channel();
            let mut config = russh::server::Config::default();
            config.keys.push(PrivateKey::random(
                &mut rand::rng(),
                ssh_key::Algorithm::Ed25519,
            )?);
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let serving = tokio::spawn(async move {
                russh::server::run_stream(Arc::new(config), server_io, OutputChannel(Some(output)))
                    .await?
                    .await
            });
            let mut client = russh::client::connect_stream(
                Arc::new(russh::client::Config::default()),
                client_io,
                ClientHandler,
            )
            .await?;
            assert!(client.authenticate_none("fixture").await?.success());
            let mut channel = client.channel_open_session().await?;
            let (handle, channel_id) = ready.await?;
            let changed = crate::process::ProcessGroup::notifications()?;
            let mut command = tokio::process::Command::new(if interrupted {
                "/bin/sleep"
            } else {
                "/usr/bin/printf"
            });
            command.arg(if interrupted { "30" } else { "done" });
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .process_group(0);
            let mut child = command.spawn()?;
            let reader = required(child.stdout.take(), "child stdout")?;
            let stderr = child.stderr.take();
            let group = crate::process::ProcessGroup::new(child, changed)?;
            let pump = ProcessOutput {
                handle,
                channel: channel_id,
                recorder: recorder.clone(),
                session_id: meta.session_id.clone(),
                cancel: CancellationToken::new(),
            };
            let pumping = tokio::spawn(pump.run(group, ChannelOutput::Pipe(reader), stderr));
            if interrupted {
                recorder.interrupt(&meta.session_id)?;
            }
            let (bytes, status, failed) = collect_execution(&mut channel).await?;
            assert!(!failed);
            if interrupted {
                assert!(bytes.is_empty());
                assert!(matches!(status, Some(code) if code != 0));
            } else {
                assert_eq!(bytes, b"done");
                assert_eq!(status, Some(0));
            }
            tokio::time::timeout(Duration::from_secs(5), pumping).await???;
            let index = pw_recording::RecordingStore::new(backend)
                .get(&meta.session_id)
                .await?;
            assert_eq!(
                index.close_reason,
                Some(if interrupted {
                    CloseReason::Interrupted
                } else {
                    CloseReason::Normal
                })
            );
            client
                .disconnect(Disconnect::ByApplication, "test complete", "")
                .await?;
            drop(channel);
            drop(client);
            serving.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn serve_ssh_session_serves_and_rejects_auth_none() -> TestResult {
        // The `:3022` per-connection entry serves SSH: a client completes the transport handshake and
        // `auth none` is rejected (only OpenSSH certificates are accepted).
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let ca = test_ca("auth-none", b"auth-none").await?;
        let trust = ca.trust_view(CaType::Ssh).await?;
        let server_task = tokio::spawn(async move { serve_ssh(server_io, host_key, trust).await });
        let config = Arc::new(russh::client::Config::default());
        let mut session = russh::client::connect_stream(config, client_io, ClientHandler).await?;
        let accepted = session.authenticate_none("user").await?;
        assert!(
            !accepted.success(),
            "auth none must be rejected by the SSH access server"
        );
        drop(session);
        match server_task.await? {
            Err(Error::Unauthenticated(_)) => {}
            Err(error) => return Err(error.into()),
            Ok(()) => return Err("unauthenticated SSH connection unexpectedly succeeded".into()),
        }
        Ok(())
    }
    struct WireExecution {
        client: russh::client::Handle<ClientHandler>,
        serving: tokio::task::JoinHandle<Result<()>>,
        runtime: Arc<SessionRuntime>,
        audit: Arc<dyn Log>,
        backend: Arc<dyn Backend>,
        trust: pw_ca::TrustView,
        cert_pem: String,
        key_pem: String,
    }

    impl WireExecution {
        async fn open(login: &str, recorder: Arc<dyn Recorder>) -> TestResult<Self> {
            let backend = MemoryBackend::new();
            let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
            let ca = CertAuthority::load_or_init(
                "execution",
                Encryptor::from_master(b"execution")?,
                backend.clone(),
                audit.clone(),
            )
            .await?;
            let user = ca
                .issue_ssh_user(SshUserReq {
                    operation_id: "wire-execution".into(),
                    actor: "system".into(),
                    expires: None,
                    username: "operator".into(),
                    principals: vec![login.into()],
                    ttl: Duration::from_secs(60),
                    checks: vec![pw_backend::Condition::Absent {
                        key: "test/revoked".into(),
                    }],
                })
                .await?;
            let certificate = Certificate::from_openssh(&user.cert_pem)?;
            let cert_pem = user.cert_pem.clone();
            let key_pem = user.key_pem.clone();
            let mut signer = PrivateKeySigner {
                key: PrivateKey::from_openssh(&key_pem)?,
            };
            let trust = ca.trust_view(CaType::Ssh).await?;
            let server_trust = trust.clone();
            let locks = Arc::new(pw_locks::BackendLockStore::new(backend.clone()).await?);
            let runtime = Arc::new(SessionRuntime::new(backend.clone()));
            let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
            let (server_io, client_io) = tokio::io::duplex(1 << 18);
            let owner = runtime.clone();
            let serving = tokio::spawn(async move {
                serve_ssh_session(
                    server_io,
                    host_key,
                    &server_trust,
                    SshSessionConfig::new(recorder, "fixture", owner),
                    locks,
                )
                .await
            });
            let mut client = russh::client::connect_stream(
                Arc::new(russh::client::Config::default()),
                client_io,
                ClientHandler,
            )
            .await?;
            assert!(client
                .authenticate_certificate_with(login, certificate, None, &mut signer)
                .await?
                .success());
            Ok(Self {
                client,
                serving,
                runtime,
                audit,
                backend,
                trust,
                cert_pem,
                key_pem,
            })
        }

        async fn finish(self) -> TestResult {
            self.client
                .disconnect(Disconnect::ByApplication, "test complete", "")
                .await?;
            drop(self.client);
            self.serving.await??;
            self.runtime.shutdown().await?;
            Ok(())
        }
    }

    async fn collect_execution(
        channel: &mut russh::Channel<russh::client::Msg>,
    ) -> TestResult<(Vec<u8>, Option<u32>, bool)> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut output = Vec::new();
            let mut status = None;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data }) => output.extend_from_slice(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => status = Some(exit_status),
                    Some(ChannelMsg::Failure) => return Ok((output, status, true)),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        return Ok((output, status, false))
                    }
                    _ => {}
                }
            }
        })
        .await?
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice and bob NSS accounts"]
    async fn ssh_requests_use_resolved_accounts_and_mandatory_audit_without_recording() -> TestResult
    {
        assert_eq!(std::fs::read_to_string("/root/private")?, "root-private");
        let command = r#"{
printf '\nPW_BEGIN\n'
/usr/bin/id -u
/usr/bin/id -G
/usr/bin/pwd
if /usr/bin/cat /root/private >/dev/null 2>&1; then echo root=readable; else echo root=denied; fi
if /usr/bin/cat /home/alice/private >/dev/null 2>&1; then echo alice=readable; else echo alice=denied; fi
if /usr/bin/cat /home/bob/private >/dev/null 2>&1; then echo bob=readable; else echo bob=denied; fi
while IFS= read -r line; do case "$line" in Uid:*|Gid:*|CapEff:*|CapPrm:*|CapInh:*|CapAmb:*) printf '%s\n' "$line";; esac; done < /proc/self/status
printf 'PW_ENV\n'
/usr/bin/env
printf '\nPW_END\n'
exit
}
"#;
        for (login, uid, gid, groups) in [
            ("alice", "1001", "1001", "1001 3001"),
            ("bob", "1002", "2002", "2002"),
        ] {
            for mode in ["exec", "shell", "pty"] {
                let wire = WireExecution::open(login, Arc::new(NoopRecorder)).await?;
                let mut channel = wire.client.channel_open_session().await?;
                if mode == "pty" {
                    channel
                        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                        .await?;
                }
                if mode == "exec" {
                    channel.exec(true, command).await?;
                } else {
                    channel.request_shell(true).await?;
                    channel.data(command.as_bytes()).await?;
                    if mode == "shell" {
                        channel.eof().await?;
                    }
                }
                let (output, status, denied) = collect_execution(&mut channel).await?;
                assert!(!denied, "{login} {mode}");
                assert_eq!(status, Some(0), "{login} {mode}");
                let output = String::from_utf8(output)?.replace("\r\n", "\n");
                let (_, output) =
                    required(output.split_once("\nPW_BEGIN\n"), "account facts start")?;
                let (output, _) = required(output.split_once("\nPW_END\n"), "account facts end")?;
                let (facts, environment) =
                    required(output.split_once("PW_ENV\n"), "account environment")?;
                let mut lines = facts.lines();
                assert_eq!(lines.next(), Some(uid));
                assert_eq!(lines.next(), Some(groups));
                assert_eq!(lines.next(), Some(format!("/home/{login}").as_str()));
                assert_eq!(lines.next(), Some("root=denied"));
                assert_eq!(
                    lines.next(),
                    Some(if login == "alice" {
                        "alice=readable"
                    } else {
                        "alice=denied"
                    })
                );
                assert_eq!(
                    lines.next(),
                    Some(if login == "bob" {
                        "bob=readable"
                    } else {
                        "bob=denied"
                    })
                );
                for (field, expected) in [("Uid:", uid), ("Gid:", gid)] {
                    let value = required(
                        facts.lines().find_map(|line| line.strip_prefix(field)),
                        "credential IDs",
                    )?;
                    assert_eq!(
                        value.split_whitespace().collect::<Vec<_>>(),
                        vec![expected; 4]
                    );
                }
                for field in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"] {
                    let value = required(
                        facts.lines().find_map(|line| line.strip_prefix(field)),
                        "capability set",
                    )?;
                    assert_eq!(value.trim(), "0000000000000000");
                }
                let environment: std::collections::BTreeMap<_, _> = environment
                    .lines()
                    .map(|line| line.split_once('=').ok_or("malformed environment"))
                    .collect::<std::result::Result<_, _>>()?;
                assert_eq!(environment.get("USER"), Some(&login));
                assert_eq!(environment.get("LOGNAME"), Some(&login));
                assert_eq!(
                    environment.get("HOME").copied(),
                    Some(format!("/home/{login}").as_str())
                );
                assert_eq!(environment.get("SHELL"), Some(&"/bin/bash"));
                assert_eq!(
                    environment.get("PATH"),
                    Some(&"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
                );
                assert_eq!(
                    environment.get("TERM").copied(),
                    if mode == "pty" { Some("xterm") } else { None }
                );
                assert!(environment.keys().all(|name| matches!(
                    *name,
                    "HOME" | "SHELL" | "USER" | "LOGNAME" | "PATH" | "PWD" | "SHLVL" | "_" | "TERM"
                )));
                let events = wire
                    .audit
                    .search(Some(pw_audit::events::SSH_LAUNCH_AUTHORIZED.into()), 10)
                    .await?;
                assert_eq!(events.len(), 1);
                assert_eq!(
                    events[0].fields.get("actor").map(String::as_str),
                    Some("operator")
                );
                assert_eq!(
                    events[0].fields.get("account").map(String::as_str),
                    Some(login)
                );
                assert_eq!(events[0].fields.get("uid").map(String::as_str), Some(uid));
                assert_eq!(events[0].fields.get("gid").map(String::as_str), Some(gid));
                wire.finish().await?;
            }
        }
        assert!(
            !std::path::Path::new("/root/ssh-startup-executed").exists(),
            "privileged shell sourced daemon startup environment"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn ssh_shell_with_and_without_pty_runs_as_target_account() -> TestResult {
        for pty in [false, true] {
            let recorder = Arc::new(BufferRecorder::new());
            let wire = WireExecution::open("alice", recorder.clone()).await?;
            let mut channel = wire.client.channel_open_session().await?;
            if pty {
                channel
                    .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                    .await?;
            }
            channel.request_shell(true).await?;
            channel
                .data(
                    &b"printf '\\nUID='; /usr/bin/id -u; printf 'HOME=%s\\n' \"$HOME\"; exit\n"[..],
                )
                .await?;
            if !pty {
                channel.eof().await?;
            }
            let (output, status, denied) = collect_execution(&mut channel).await?;
            assert!(!denied);
            assert_eq!(status, Some(0));
            let output = String::from_utf8(output)?;
            assert!(output.lines().any(|line| line.trim() == "UID=1001"));
            assert!(output.lines().any(|line| line.trim() == "HOME=/home/alice"));
            let audit = wire
                .audit
                .search(Some(pw_audit::events::SSH_LAUNCH_AUTHORIZED.into()), 10)
                .await?;
            let launch = required(audit.first(), "durable SSH launch")?;
            let id = required(launch.fields.get("session_id"), "recording correlation")?;
            assert_eq!(recorder.recorded(id), output.as_bytes());
            let lifecycle = recorder.events(id);
            let expected = if pty {
                SessionKind::SshPty
            } else {
                SessionKind::SshShell
            };
            assert!(lifecycle
                .iter()
                .any(|event| matches!(event, BufferEvent::Started(meta) if meta.kind == expected)));
            assert!(matches!(
                lifecycle.last(),
                Some(BufferEvent::Closed(CloseReason::Normal))
            ));
            wire.finish().await?;
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn ssh_empty_pty_exec_is_not_an_interactive_shell() -> TestResult {
        let wire = WireExecution::open("alice", Arc::new(NoopRecorder)).await?;
        let mut channel = wire.client.channel_open_session().await?;
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await?;
        channel.exec(true, "").await?;
        let (output, status, denied) = collect_execution(&mut channel).await?;
        assert!(!denied);
        assert_eq!(status, Some(0));
        assert!(output.is_empty());
        wire.finish().await
    }

    #[tokio::test]
    #[ignore = "requires isolated root fixture and sentinel /root/private"]
    async fn ssh_never_inherits_privileged_descriptors_in_piped_or_pty_exec() -> TestResult {
        use std::os::fd::AsRawFd;
        assert_eq!(std::fs::read_to_string("/root/private")?, "root-private");
        let private = std::fs::File::open("/root/private")?;
        let inherited = rustix::io::fcntl_dupfd_cloexec(&private, 64)?;
        rustix::io::fcntl_setfd(&inherited, rustix::io::FdFlags::empty())?;
        for pty in [false, true] {
            let wire = WireExecution::open("alice", Arc::new(NoopRecorder)).await?;
            let mut channel = wire.client.channel_open_session().await?;
            if pty {
                channel
                    .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                    .await?;
            }
            // Duplicate the inherited descriptor itself: reopening /proc/self/fd would recheck DAC.
            let command = format!(
                "/usr/bin/id -u; if /usr/bin/cat <&{}; then exit 91; fi",
                inherited.as_raw_fd()
            );
            channel.exec(true, command).await?;
            let (output, status, denied) = collect_execution(&mut channel).await?;
            assert!(!denied);
            assert_eq!(status, Some(0));
            let output = String::from_utf8(output)?;
            assert!(output.lines().any(|line| line.trim() == "1001"));
            assert!(!output.contains("root-private"));
            wire.finish().await?;
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn strict_recording_refusal_precedes_user_code() -> TestResult {
        let wire = WireExecution::open("alice", Arc::new(StartFailRecorder)).await?;
        let mut channel = wire.client.channel_open_session().await?;
        let marker = format!("/tmp/{}", new_session_id());
        channel
            .exec(true, format!("printf executed > {marker}"))
            .await?;
        let (_, _, denied) = collect_execution(&mut channel).await?;
        assert!(denied);
        assert!(!std::path::Path::new(&marker).exists());
        assert!(wire
            .audit
            .search(Some(pw_audit::events::SSH_LAUNCH_AUTHORIZED.into()), 10)
            .await?
            .is_empty());
        wire.finish().await
    }

    #[tokio::test]
    async fn ssh_rejects_environment_terminal_injection_and_unknown_subsystems() -> TestResult {
        let wire = WireExecution::open("alice", Arc::new(NoopRecorder)).await?;
        let mut channel = wire.client.channel_open_session().await?;
        channel
            .set_env(true, "LD_PRELOAD", "/tmp/untrusted.so")
            .await?;
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
        channel
            .request_pty(true, "xterm\nLD_PRELOAD=bad", 80, 24, 0, 0, &[])
            .await?;
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
        channel.request_subsystem(true, "sftp").await?;
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
        channel.close().await?;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), channel.wait()).await?,
            Some(ChannelMsg::Close)
        ));
        assert!(wire
            .audit
            .search(Some(pw_audit::events::SSH_LAUNCH_AUTHORIZED.into()), 10)
            .await?
            .is_empty());
        wire.finish().await
    }

    #[tokio::test]
    async fn ssh_wire_rejects_unadmitted_certificate() -> TestResult {
        let ca = test_ca("unadmitted", b"unadmitted").await?;
        let trust = ca.trust_view(CaType::Ssh).await?;
        let subject_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let key_pem = subject_key.to_openssh(ssh_key::LineEnding::LF)?;
        let ca_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut builder = CertificateBuilder::new(
            vec![0x42; CertificateBuilder::RECOMMENDED_NONCE_SIZE],
            subject_key.public_key(),
            now.saturating_sub(60),
            now + 3600,
        )?;
        builder.cert_type(CertType::User)?;
        builder.valid_principal("alice")?;
        let certificate = builder.sign(&ca_key)?;
        assert!(!authenticate_wire("alice", &certificate.to_openssh()?, &key_pem, trust).await?);
        Ok(())
    }

    #[tokio::test]
    async fn ssh_wire_finite_ca_retirement_enforces_prepared_commit_and_cutoff() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let policy = pw_ca::RotationPolicy::new(
            Duration::from_secs(6),
            Duration::from_secs(1),
            Duration::from_secs(3),
        )?;
        let ca = CertAuthority::load_or_init_with_policy(
            "ssh-retirement",
            Encryptor::from_master(b"ssh-retirement")?,
            backend,
            audit,
            policy,
        )
        .await?;
        let request = |operation_id: &str| SshUserReq {
            operation_id: operation_id.into(),
            actor: "test".into(),
            expires: None,
            username: "operator".into(),
            principals: vec!["alice".into()],
            ttl: Duration::from_secs(60),
            checks: vec![pw_backend::Condition::Absent {
                key: "test/ssh-retirement-revoked".into(),
            }],
        };

        let old = ca.issue_ssh_user(request("ssh-old")).await?;
        let stable = ca.trust_view(CaType::Ssh).await?;
        assert!(authenticate_wire("alice", &old.cert_pem, &old.key_pem, stable).await?);

        ca.prepare_rotation(CaType::Ssh, "ssh-retirement-1", "test", Vec::new())
            .await?;
        let prepared = ca.trust_view(CaType::Ssh).await?;
        assert_eq!(prepared.phase(), pw_ca::RotationPhase::Prepared);
        // Prepared material is distributed as metadata only; the wire verifier still accepts the
        // active generation and cannot authorize a certificate signed by the pending key.
        assert!(authenticate_wire("alice", &old.cert_pem, &old.key_pem, prepared.clone(),).await?);

        ca.commit_rotation(CaType::Ssh, "ssh-retirement-1", "test", Vec::new())
            .await?;
        let committed = ca.trust_view(CaType::Ssh).await?;
        let new = ca.issue_ssh_user(request("ssh-new")).await?;
        assert!(!authenticate_wire("alice", &new.cert_pem, &new.key_pem, prepared).await?);
        assert!(authenticate_wire("alice", &old.cert_pem, &old.key_pem, committed.clone(),).await?);
        assert!(authenticate_wire("alice", &new.cert_pem, &new.key_pem, committed.clone(),).await?);

        // Without reconciliation, protocol verification must still reject the retired signer.
        let cutoff = pw_test_support::required(committed.overlap_deadline(), "SSH overlap cutoff")?;
        if let Ok(remaining) = cutoff.duration_since(SystemTime::now()) {
            tokio::time::sleep(remaining + Duration::from_millis(20)).await;
        }
        assert_eq!(
            ca.rotation_status(CaType::Ssh).await?.phase,
            pw_ca::RotationPhase::Committed
        );
        let current = ca.trust_view(CaType::Ssh).await?;
        assert!(!authenticate_wire("alice", &old.cert_pem, &old.key_pem, current.clone(),).await?);
        assert!(authenticate_wire("alice", &new.cert_pem, &new.key_pem, current).await?);

        // A held serving view is finite too; it cannot keep authorizing after its own deadline.
        assert!(
            authenticate_wire("alice", &new.cert_pem, &new.key_pem, committed)
                .await
                .is_err()
        );
        Ok(())
    }
    #[tokio::test]
    async fn ssh_account_deletion_stops_live_channel_and_fences_stale_cert() -> TestResult {
        let wire = WireExecution::open("alice", Arc::new(NoopRecorder)).await?;
        let mut channel = wire.client.channel_open_session().await?;
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await?;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), channel.wait()).await?,
            Some(ChannelMsg::Success)
        ));

        let accounts = AccountLifecycle::new(wire.backend.clone(), wire.audit.clone(), None)?;
        accounts
            .deactivate(
                AccountDeactivation::DeleteScim("operator"),
                "operator",
                "ssh-account-deletion",
                Vec::new(),
            )
            .await?;

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(channel.wait().await, Some(ChannelMsg::Close) | None) {
                    break;
                }
            }
        })
        .await?;
        drop(wire.client);
        assert!(tokio::time::timeout(Duration::from_secs(3), wire.serving)
            .await??
            .is_err());
        wire.runtime.shutdown().await?;

        // A fresh serving owner using the same authority must reject the old, still
        // cryptographically valid certificate after the account tombstone is committed.
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let (server_io, client_io) = tokio::io::duplex(1 << 18);
        let locks = Arc::new(pw_locks::BackendLockStore::new(wire.backend.clone()).await?);
        let runtime = Arc::new(SessionRuntime::new(wire.backend.clone()));
        let owner = runtime.clone();
        let trust = wire.trust.clone();
        let serving = tokio::spawn(async move {
            serve_ssh_session(
                server_io,
                host_key,
                &trust,
                SshSessionConfig::new(Arc::new(NoopRecorder), "fixture", owner),
                locks,
            )
            .await
        });
        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect_stream(config, client_io, ClientHandler).await?;
        let certificate = Certificate::from_openssh(&wire.cert_pem)?;
        let subject_key = PrivateKey::from_openssh(&wire.key_pem)?;
        let mut signer = PrivateKeySigner { key: subject_key };
        let authenticated = tokio::time::timeout(
            Duration::from_secs(5),
            client.authenticate_certificate_with("alice", certificate, None, &mut signer),
        )
        .await?;
        assert!(
            !authenticated.as_ref().is_ok_and(|result| result.success()),
            "stale signed credentials must not open a new SSH session"
        );
        drop(client);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), serving).await??,
            Err(Error::AccessDenied(_))
        ));
        runtime.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn ssh_wire_rejects_untrusted_principal_expired_and_host_identities() -> TestResult {
        let trusted_ca = test_ca("trusted", b"trusted").await?;
        let trusted_trust = trusted_ca.trust_view(CaType::Ssh).await?;

        let untrusted_ca = test_ca("other", b"other").await?;
        let untrusted = untrusted_ca
            .issue_ssh_user(SshUserReq {
                operation_id: "ssh-untrusted-user-cert".into(),
                actor: "system".into(),
                expires: None,
                username: "alice".into(),
                principals: vec!["alice".into()],
                ttl: Duration::from_secs(3600),
                checks: vec![pw_backend::Condition::Absent {
                    key: "test/ssh-revoked".into(),
                }],
            })
            .await?;
        assert!(
            !authenticate_wire(
                "alice",
                &untrusted.cert_pem,
                &untrusted.key_pem,
                trusted_trust.clone(),
            )
            .await?,
            "a certificate from an untrusted CA must be rejected"
        );

        let wrong_principal = trusted_ca
            .issue_ssh_user(SshUserReq {
                operation_id: "ssh-wrong-principal-cert".into(),
                actor: "system".into(),
                expires: None,
                username: "bob".into(),
                principals: vec!["bob".into()],
                ttl: Duration::from_secs(3600),
                checks: vec![pw_backend::Condition::Absent {
                    key: "test/ssh-revoked".into(),
                }],
            })
            .await?;
        assert!(
            !authenticate_wire(
                "alice",
                &wrong_principal.cert_pem,
                &wrong_principal.key_pem,
                trusted_trust.clone(),
            )
            .await?,
            "the login must be derived from a permitted certificate principal"
        );

        let expired = trusted_ca
            .issue_ssh_user(SshUserReq {
                operation_id: "ssh-expired-user-cert".into(),
                actor: "system".into(),
                expires: None,
                username: "alice".into(),
                principals: vec!["alice".into()],
                ttl: Duration::from_secs(1),
                checks: vec![pw_backend::Condition::Absent {
                    key: "test/ssh-revoked".into(),
                }],
            })
            .await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !authenticate_wire(
                "alice",
                &expired.cert_pem,
                &expired.key_pem,
                trusted_trust.clone(),
            )
            .await?,
            "an expired certificate must be rejected"
        );

        let host_identity = trusted_ca
            .issue_ssh_host(SshHostReq {
                operation_id: "ssh-host-identity-cert".into(),
                actor: "system".into(),
                expires: None,
                node_name: "node-1".into(),
                principals: vec!["node-1".into()],
                ttl: Duration::from_secs(3600),
                checks: Vec::new(),
            })
            .await?;
        assert!(
            !authenticate_wire(
                "node-1",
                &host_identity.cert_pem,
                &host_identity.key_pem,
                trusted_trust,
            )
            .await?,
            "a host identity must not be accepted as a user identity"
        );
        Ok(())
    }

    enum Revoke {
        SubjectLock,
        SignedAuthority,
        BackendClosure,
        InnerExpiry,
    }

    async fn revoke_live_shell(revoke: Revoke) -> TestResult {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init(
            "ssh-live",
            Encryptor::from_master(b"live")?,
            backend.clone(),
            audit.clone(),
        )
        .await?;
        let login = "bob".to_owned();
        let credential = ca
            .issue_ssh_user(SshUserReq {
                operation_id: "live-ssh".into(),
                actor: "system".into(),
                username: "alice".into(),
                principals: vec![login.clone()],
                ttl: Duration::from_secs(if matches!(revoke, Revoke::InnerExpiry) {
                    3
                } else {
                    60
                }),
                expires: None,
                checks: vec![pw_backend::Condition::Absent {
                    key: "test/ssh-revoked".into(),
                }],
            })
            .await?;
        let certificate = Certificate::from_openssh(&credential.cert_pem)?;
        let mut signer = PrivateKeySigner {
            key: PrivateKey::from_openssh(&credential.key_pem)?,
        };
        let trust = ca.trust_view(CaType::Ssh).await?;
        let locks = Arc::new(pw_locks::BackendLockStore::new(backend.clone()).await?);
        let runtime = Arc::new(SessionRuntime::new(backend.clone()));
        let parent = if matches!(revoke, Revoke::InnerExpiry) {
            let tls = ca
                .issue_tls(pw_ca::TlsCertReq {
                    operation_id: "ssh-parent-tls".into(),
                    actor: "system".into(),
                    username: "alice".into(),
                    roles: Vec::new(),
                    traits: Default::default(),
                    cluster: "ssh-live".into(),
                    ttl: Duration::from_secs(60),
                    expires: None,
                    renewable: false,
                    bot_name: None,
                    pinned_ip: None,
                    route_to_app: None,
                    route_to_database: None,
                    route_to_cluster: None,
                    bot_instance: None,
                    host_binding: None,
                    generation: None,
                    mfa_verified: false,
                    checks: Vec::new(),
                })
                .await?;
            let roots = ca.ca_certs(CaType::Tls).await?;
            let transport = pw_test_support::transport_context(
                pw_tls::server_config(&tls.cert_pem, &tls.key_pem, &roots, &[])?,
                pw_tls::client_config(&roots, Some((&tls.cert_pem, &tls.key_pem)), &[])?,
                "alice",
                None,
            )
            .await?;
            let context = required(
                transport.auth_context().cloned(),
                "authenticated TLS parent",
            )?;
            assert!(context.expires_at() > std::time::SystemTime::now() + Duration::from_secs(30));
            let checks = locks.check_guarded("alice").await?;
            Some(
                SessionGuard::admit(&runtime, context.clone(), checks, context.expires_at())
                    .await?,
            )
        } else {
            None
        };
        let (server_io, client_io) = tokio::io::duplex(1 << 18);
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let serving = {
            let runtime = runtime.clone();
            tokio::spawn(async move {
                match parent {
                    Some(parent) => {
                        serve_ssh_session_with_parent(
                            server_io,
                            host_key,
                            &trust,
                            SshSessionConfig::new(Arc::new(NoopRecorder), "node", runtime.clone()),
                            parent,
                            OsIdentityResolver::default(),
                        )
                        .await
                    }
                    None => {
                        serve_ssh_session(
                            server_io,
                            host_key,
                            &trust,
                            SshSessionConfig::new(Arc::new(NoopRecorder), "node", runtime.clone()),
                            locks,
                        )
                        .await
                    }
                }
            })
        };
        let mut client = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_io,
            ClientHandler,
        )
        .await?;
        assert!(client
            .authenticate_certificate_with(&login, certificate, None, &mut signer)
            .await?
            .success());
        let mut channel = client.channel_open_session().await?;
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await?;
        channel.request_shell(true).await?;
        channel
            .data(&b"/bin/bash -c 'sleep 60 & printf \"\\nPW_OWNED=%s:%s:%s\\n\" \"$1\" \"$$\" \"$!\"; wait' -- \"$$\" &\n"[..])
            .await?;
        let (leader, job, descendant) = tokio::time::timeout(Duration::from_secs(3), async {
            let mut received = Vec::new();
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data }) => received.extend_from_slice(&data),
                    Some(ChannelMsg::Close | ChannelMsg::Eof) | None => {
                        return TestResult::Err("SSH shell closed before starting jobs".into())
                    }
                    _ => {}
                }
                for line in std::str::from_utf8(&received)?.lines() {
                    let Some(ids) = line.trim().strip_prefix("PW_OWNED=") else {
                        continue;
                    };
                    let Some((leader, jobs)) = ids.split_once(':') else {
                        continue;
                    };
                    let Some((job, descendant)) = jobs.split_once(':') else {
                        continue;
                    };
                    if let (Ok(leader), Ok(job), Ok(descendant)) = (
                        leader.parse::<i32>(),
                        job.parse::<i32>(),
                        descendant.parse::<i32>(),
                    ) {
                        return Ok((
                            required(rustix::process::Pid::from_raw(leader), "shell PID")?,
                            required(rustix::process::Pid::from_raw(job), "job PID")?,
                            required(rustix::process::Pid::from_raw(descendant), "grandchild PID")?,
                        ));
                    }
                }
            }
        })
        .await??;
        rustix::process::test_kill_process(leader)?;
        rustix::process::test_kill_process(job)?;
        rustix::process::test_kill_process(descendant)?;
        match revoke {
            Revoke::SubjectLock => {
                // A different replica locks the authenticated subject, not the requested OS login.
                let replica = pw_locks::BackendLockStore::new(backend.clone()).await?;
                replica
                    .create_audited(
                        pw_locks::Lock::new("alice", "incident"),
                        audit,
                        AuditIntent::new(
                            AuditEvent::new("lock.created")
                                .for_operation("ssh-live-lock", "commit"),
                            Vec::new(),
                            None,
                        ),
                    )
                    .await?;
            }
            Revoke::SignedAuthority => {
                backend
                    .put(pw_backend::Item::new(
                        "test/ssh-revoked",
                        b"revoked".to_vec(),
                    ))
                    .await?;
            }
            Revoke::BackendClosure => backend.close().await?,
            Revoke::InnerExpiry => {} // The signed inner credential expires without a source lock.
        }
        assert!(tokio::time::timeout(Duration::from_secs(4), serving)
            .await??
            .is_err());
        assert_eq!(
            rustix::process::test_kill_process(leader),
            Err(rustix::io::Errno::SRCH)
        );
        assert_eq!(
            rustix::process::test_kill_process(descendant),
            Err(rustix::io::Errno::SRCH)
        );
        assert_eq!(
            rustix::process::test_kill_process(job),
            Err(rustix::io::Errno::SRCH)
        );
        drop(channel);
        drop(client);
        if let Err(error) = runtime.shutdown().await {
            if !matches!(revoke, Revoke::BackendClosure) {
                return Err(error.into());
            }
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn subject_lock_waits_for_ssh_shell_and_job_reaping() -> TestResult {
        revoke_live_shell(Revoke::SubjectLock).await
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn signed_authority_change_stops_live_ssh_jobs() -> TestResult {
        revoke_live_shell(Revoke::SignedAuthority).await
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn backend_closure_stops_live_ssh_jobs() -> TestResult {
        revoke_live_shell(Revoke::BackendClosure).await
    }

    #[tokio::test]
    #[ignore = "requires isolated root launcher fixture with alice NSS account"]
    async fn inner_ssh_expiry_stops_jobs_before_live_parent_expires() -> TestResult {
        revoke_live_shell(Revoke::InnerExpiry).await
    }

    #[test]
    fn partial_or_repeated_env_proof_cannot_downgrade_to_an_ordinary_launch() {
        let id = format!("a1.{}", "a".repeat(64));
        let mut partial = ChannelProof::default();
        assert!(partial.receive("PATHWARD_ACTION_ID", &id));
        assert!(partial.finish().is_err());
        let mut duplicate = ChannelProof::default();
        assert!(duplicate.receive("PATHWARD_ACTION_SIGNATURE", &"1".repeat(128)));
        assert!(duplicate.receive("PATHWARD_ACTION_ID", &id));
        assert!(!duplicate.receive("PATHWARD_ACTION_ID", &id));
        assert!(duplicate.finish().is_err());
    }
}

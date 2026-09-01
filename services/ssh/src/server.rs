//! SSH access server: russh handler doing certificate auth + command execution (Requirement 11);
//! optionally recording session transcripts through a [`Recorder`] (specs/session-recording §3.3).
//!
//! russh verifies the SSH certificate's signature and key ownership, then calls
//! [`russh::server::Handler::auth_openssh_certificate`]; we additionally validate the certificate
//! against the cluster CA and the requested login ([`crate::validate_user_cert`]) — the
//! security-critical decision, unit-tested in [`crate`]. Authorized sessions run commands via
//! [`crate::run_command`] and interactive shells in a PTY.
//!
//! When a [`Recorder`] is wired in (via [`SshAccessHandler::with_recording`]), interactive (PTY) and
//! `exec` sessions are captured: the server's plaintext output is teed to the recorder, terminal
//! resizes are recorded, and the recording is finalized when the session ends. With the default
//! [`NoopRecorder`] the behavior is byte-for-byte the same as before recording existed (REQ-013).
//!
//! The end-to-end certificate-auth tests use russh's external-signer certificate path. This avoids
//! the pinned client's broken inline certificate-signature path while still exercising the complete
//! SSH wire exchange and the server's signature, CA, validity, and principal checks.

use crate::{run_command, validate_user_cert};
// Only the test-module `Recorder` stand-ins need `#[async_trait]` now that the russh Handler impls
// use native async fn (russh 0.62).
#[cfg(test)]
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_locks::LockStore;
use pw_session::{CloseReason, NoopRecorder, Recorder, SessionKind, SessionMeta};
use russh::server::{Auth, Config, Handler, Msg, Session};
use russh::{Channel, ChannelId, Disconnect};
use ssh_key::{Certificate, PrivateKey, PublicKey};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Watch the lock store for `principal`; cancel `cancel` as soon as a lock appears (or the principal
/// is already locked). Mirrors `services/app::session::monitor_lock` for the SSH access path, so an
/// operator's `lock create` tears down a live SSH session immediately (Requirement 11.5).
async fn watch_lock(lock_store: Arc<dyn LockStore>, principal: String, cancel: CancellationToken) {
    if lock_store.check(&principal).await.is_err() {
        cancel.cancel();
        return;
    }
    let mut watcher = match lock_store.watch(&principal).await {
        Ok(w) => w,
        Err(_) => return,
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            event = watcher.next() => match event {
                Some(pw_backend::Event::Put(_)) => {
                    cancel.cancel();
                    return;
                }
                Some(_) => continue,
                None => return,
            }
        }
    }
}

/// An interactive shell bound to a channel: the PTY write half (for client input) and the child
/// process handle (kept alive for the session's lifetime).
struct ShellSession {
    writer: tokio::io::WriteHalf<pty_process::Pty>,
    _child: tokio::process::Child,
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

/// Record and run an `exec` command: open a recording (metadata carries the command line, REQ-011),
/// run the command, record its output, and finalize. Returns the command's output and exit code, or
/// `None` if recording refuses to start under a strict failure policy — in which case the caller
/// rejects the channel before running anything (REQ-022).
async fn record_and_exec(
    recorder: &Arc<dyn Recorder>,
    session_id: &str,
    login: &str,
    target: &str,
    command: &str,
) -> Option<(Vec<u8>, i32)> {
    let meta =
        SessionMeta::new(session_id, SessionKind::SshExec, login, target).with_command(command);
    if recorder.start(&meta).await.is_err() {
        // Strict policy: recording could not start, so no user I/O flows.
        return None;
    }
    let (output, code) = match run_command(login, command).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::warn!(%error, "SSH command execution failed");
            (b"exec error\n".to_vec(), 1)
        }
    };
    if recorder.write(session_id, &output).await.is_err() {
        // Strict policy: the command already ran, but recording its output failed. Finalize the
        // partial recording as interrupted and still return the output to the client.
        if let Err(error) = recorder
            .close_with(session_id, CloseReason::Interrupted)
            .await
        {
            tracing::warn!(%error, "failed to finalize interrupted SSH recording");
        }
        return Some((output, code));
    }
    if let Err(error) = recorder.close_with(session_id, CloseReason::Normal).await {
        tracing::warn!(%error, "failed to finalize SSH recording");
    }
    Some((output, code))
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

/// Per-connection SSH access handler.
pub struct SshAccessHandler {
    ca_pubkeys: Arc<Vec<PublicKey>>,
    login: String,
    /// The node/target identifier recorded in session metadata.
    target: String,
    recorder: Arc<dyn Recorder>,
    shells: HashMap<ChannelId, ShellSession>,
    /// Requested PTY geometry per channel, captured at `pty_request` for the recording header.
    pty_geom: HashMap<ChannelId, (u16, u16)>,
    /// Live recording session id per channel, for resize/finalize correlation.
    session_ids: HashMap<ChannelId, String>,
    /// When set, a lock on the authenticated principal cancels this token, tearing the connection
    /// down (Requirement 11.5).
    lock_store: Option<Arc<dyn LockStore>>,
    cancel: CancellationToken,
}

impl SshAccessHandler {
    pub fn new(ca_pubkeys: Arc<Vec<PublicKey>>) -> Self {
        SshAccessHandler {
            ca_pubkeys,
            login: String::new(),
            target: "unknown".to_string(),
            recorder: Arc::new(NoopRecorder),
            shells: HashMap::new(),
            pty_geom: HashMap::new(),
            session_ids: HashMap::new(),
            lock_store: None,
            cancel: CancellationToken::new(),
        }
    }

    /// Enable recording of this connection's sessions through `recorder`, tagging recordings with
    /// `target` (the node identifier).
    pub fn with_recording(
        mut self,
        recorder: Arc<dyn Recorder>,
        target: impl Into<String>,
    ) -> Self {
        self.recorder = recorder;
        self.target = target.into();
        self
    }

    /// Enable live-session lock kill: on successful auth, a watcher on the authenticated principal
    /// cancels `cancel` (dropping the connection) the moment a lock appears (Requirement 11.5).
    pub fn with_lock_kill(
        mut self,
        lock_store: Option<Arc<dyn LockStore>>,
        cancel: CancellationToken,
    ) -> Self {
        self.lock_store = lock_store;
        self.cancel = cancel;
        self
    }

    /// Spawn an interactive `/bin/sh` in a PTY bound to `channel`, teeing PTY output to `session_id`'s
    /// recording and to the client; the PTY write half is retained so [`Handler::data`] forwards
    /// client keystrokes.
    async fn spawn_shell(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
        session_id: String,
    ) -> Result<()> {
        let pty = pty_process::Pty::new().map_err(|e| Error::internal(format!("pty: {e}")))?;
        let pts = pty
            .pts()
            .map_err(|e| Error::internal(format!("pts: {e}")))?;
        let child = pty_process::Command::new("/bin/sh")
            .spawn(&pts)
            .map_err(|e| Error::internal(format!("shell spawn: {e}")))?;
        let (mut reader, writer) = tokio::io::split(pty);
        self.shells.insert(
            channel,
            ShellSession {
                writer,
                _child: child,
            },
        );

        // Pump PTY output to the recorder and then the channel until EOF (or a strict recording
        // failure), finalizing the recording when the pump ends.
        let handle = session.handle();
        let recorder = self.recorder.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let reason = loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break CloseReason::Normal,
                    Err(_) => break CloseReason::Interrupted,
                    Ok(n) => {
                        if !tee_output(&recorder, &session_id, &buf[..n]).await {
                            break CloseReason::Interrupted;
                        }
                        if handle.data(channel, buf[..n].to_vec()).await.is_err() {
                            break CloseReason::Normal;
                        }
                    }
                }
            };
            if handle.eof(channel).await.is_err() {
                tracing::debug!("failed to send SSH channel EOF");
            }
            if handle.close(channel).await.is_err() {
                tracing::debug!("failed to close SSH channel");
            }
            if let Err(error) = recorder.close_with(&session_id, reason).await {
                tracing::warn!(%error, "failed to finalize SSH PTY recording");
            }
        });
        Ok(())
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
        _key: &PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    /// Raw public keys (non-certificate) are never trusted.
    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: &PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(reject())
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> std::result::Result<Auth, Self::Error> {
        match validate_user_cert(certificate, &self.ca_pubkeys, user, now_unix()) {
            Ok(()) => {
                self.login = user.to_string();
                // Start the live lock watcher for the now-known principal (Requirement 11.5).
                if let Some(lock_store) = &self.lock_store {
                    tokio::spawn(watch_lock(
                        lock_store.clone(),
                        self.login.clone(),
                        self.cancel.clone(),
                    ));
                }
                Ok(Auth::Accept)
            }
            Err(_) => Ok(reject()),
        }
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
        let command = String::from_utf8_lossy(data).to_string();
        let session_id = new_session_id();
        // Race the command against the lock watcher: a long-running exec must not block the session
        // event loop, or a mid-exec lock could not tear the connection down (Requirement 11.5). On
        // cancellation we drop the command future (ending the child) and close the channel so the
        // client returns promptly; `serve_ssh_session` then sends the disconnect.
        let exec = record_and_exec(
            &self.recorder,
            &session_id,
            &self.login,
            &self.target,
            &command,
        );
        tokio::select! {
            outcome = exec => match outcome {
                Some((output, code)) => {
                    session.channel_success(channel)?;
                    session.data(channel, output)?;
                    session.exit_status_request(channel, code.max(0) as u32)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                }
                None => {
                    // Strict recording refusal: reject the session before any output flows.
                    session.channel_failure(channel)?;
                    session.close(channel)?;
                }
            },
            _ = self.cancel.cancelled() => {
                session.eof(channel)?;
                session.close(channel)?;
            }
        }
        Ok(())
    }

    /// Accept a PTY allocation request, capturing the requested geometry for the recording header.
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.pty_geom.insert(
            channel,
            (
                col_width.min(u16::MAX as u32) as u16,
                row_height.min(u16::MAX as u32) as u16,
            ),
        );
        session.channel_success(channel)?;
        Ok(())
    }

    /// Start an interactive shell in a PTY for `channel`, opening its recording first.
    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let (cols, rows) = self.pty_geom.get(&channel).copied().unwrap_or((80, 24));
        let session_id = new_session_id();
        let meta = SessionMeta::new(&session_id, SessionKind::SshPty, &self.login, &self.target)
            .with_geometry(cols, rows);
        if self.recorder.start(&meta).await.is_err() {
            // Strict recording refusal: refuse the shell before any I/O (REQ-022).
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        self.session_ids.insert(channel, session_id.clone());
        match self.spawn_shell(channel, session, session_id.clone()).await {
            Ok(()) => session.channel_success(channel)?,
            Err(e) => {
                tracing::warn!("shell spawn failed: {e}");
                // The recording was opened but the shell never started; finalize it interrupted.
                if let Err(error) = self
                    .recorder
                    .close_with(&session_id, CloseReason::Interrupted)
                    .await
                {
                    tracing::warn!(%error, "failed to finalize recording after shell spawn failure");
                }
                self.session_ids.remove(&channel);
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    /// Forward client keystrokes to the shell's PTY.
    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(shell) = self.shells.get_mut(&channel) {
            if let Err(error) = shell.writer.write_all(data).await {
                tracing::warn!(%error, "failed to write SSH client data to PTY");
                self.cancel.cancel();
            }
        }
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
        if let Some(session_id) = self.session_ids.get(&channel) {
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
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        // Drop the shell (and its child) when the channel closes; the PTY pump finalizes the
        // recording when it observes EOF. Any late finalize is a no-op on an already-closed recording.
        self.shells.remove(&channel);
        self.pty_geom.remove(&channel);
        self.session_ids.remove(&channel);
        Ok(())
    }
}

/// Serve the SSH access protocol over `stream` until the session ends (no recording).
pub async fn serve_ssh<R>(stream: R, host_key: PrivateKey, ca_pubkeys: Vec<PublicKey>) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let handler = SshAccessHandler::new(Arc::new(ca_pubkeys));
    serve_with_handler(stream, host_key, handler).await
}

/// Serve the SSH access protocol over `stream`, recording sessions through `recorder` (tagged with
/// `target`).
pub async fn serve_ssh_recording<R>(
    stream: R,
    host_key: PrivateKey,
    ca_pubkeys: Vec<PublicKey>,
    recorder: Arc<dyn Recorder>,
    target: impl Into<String>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let handler = SshAccessHandler::new(Arc::new(ca_pubkeys)).with_recording(recorder, target);
    serve_with_handler(stream, host_key, handler).await
}

/// Serve one SSH access connection with recording **and** live lock kill (Requirement 11.5): sessions
/// are recorded through `recorder` (tagged `target`), and a lock on the authenticated principal
/// (watched via `lock_store`) drops the connection immediately. This is the entry the `:3022` access
/// listener uses per accepted connection.
pub async fn serve_ssh_session<R>(
    stream: R,
    host_key: PrivateKey,
    ca_pubkeys: Vec<PublicKey>,
    recorder: Arc<dyn Recorder>,
    target: impl Into<String>,
    lock_store: Option<Arc<dyn LockStore>>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let cancel = CancellationToken::new();
    let handler = SshAccessHandler::new(Arc::new(ca_pubkeys))
        .with_recording(recorder, target)
        .with_lock_kill(lock_store, cancel.clone());
    let config = Config {
        keys: vec![host_key],
        ..Default::default()
    };
    let running = russh::server::run_stream(Arc::new(config), stream, handler)
        .await
        .map_err(|e| Error::unavailable(format!("ssh server start: {e}")))?;
    // russh runs the session in a detached task; simply dropping `running` (its `JoinHandle`) would
    // leave that task — and the client's connection — alive. So on a lock we send an explicit
    // SSH_MSG_DISCONNECT via the session handle, which tears the live connection down (Requirement
    // 11.5). The handle is cloned before the select so `running` can still be moved into it.
    let handle = running.handle();
    tokio::select! {
        r = running => r.map_err(|e| Error::unavailable(format!("ssh session: {e}")))?,
        _ = cancel.cancelled() => {
            tracing::info!("ssh session terminated by lock");
            if let Err(error) = handle
                .disconnect(Disconnect::ByApplication, "session locked".into(), String::new())
                .await
            {
                tracing::warn!(%error, "failed to disconnect locked SSH session");
            }
        }
    }
    Ok(())
}

async fn serve_with_handler<R>(
    stream: R,
    host_key: PrivateKey,
    handler: SshAccessHandler,
) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let config = Config {
        keys: vec![host_key],
        ..Default::default()
    };
    let running = russh::server::run_stream(Arc::new(config), stream, handler)
        .await
        .map_err(|e| Error::unavailable(format!("ssh server start: {e}")))?;
    running
        .await
        .map_err(|e| Error::unavailable(format!("ssh session: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, SshHostReq, SshUserReq};
    use pw_session::{BufferEvent, BufferRecorder};
    use pw_test_support::{required, TestResult};
    use russh::keys::agent::AgentIdentity;
    use russh::ChannelMsg;
    use signature::Signer as _;
    use ssh_encoding::Encode as _;
    use std::time::Duration;

    struct ClientHandler;
    impl russh::client::Handler for ClientHandler {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _key: &PublicKey,
        ) -> std::result::Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// In-process equivalent of an SSH agent for russh's external-signer certificate flow.
    ///
    /// russh 0.62's inline `authenticate_openssh_cert` path does not produce a signature that its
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
        ca_pubkeys: Vec<PublicKey>,
    ) -> TestResult<bool> {
        let cert = Certificate::from_openssh(cert_pem)?;
        let subject_key = PrivateKey::from_openssh(key_pem)?;
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let (server_io, client_io) = tokio::io::duplex(1 << 18);
        let server_task =
            tokio::spawn(async move { serve_ssh(server_io, host_key, ca_pubkeys).await });

        let config = Arc::new(russh::client::Config::default());
        let mut handle = russh::client::connect_stream(config, client_io, ClientHandler).await?;
        let mut signer = PrivateKeySigner { key: subject_key };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            handle.authenticate_certificate_with(login, cert, None, &mut signer),
        )
        .await??;
        handle
            .disconnect(Disconnect::ByApplication, "test complete", "")
            .await?;
        drop(handle);
        match server_task.await? {
            Ok(()) => {}
            Err(Error::Unavailable(message)) if message.contains("early eof") => {}
            Err(error) => return Err(error.into()),
        }
        Ok(result.success())
    }

    #[tokio::test]
    async fn parse_ssh_ca_pubkeys_roundtrip() -> TestResult {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let pems = ca.ca_certs(CaType::Ssh).await?;
        let keys = parse_ssh_ca_pubkeys(&pems)?;
        assert_eq!(keys.len(), 1);
        Ok(())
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

    /// A recorder whose `write` fails (a stand-in for a strict policy's mid-session failure).
    struct WriteFailRecorder;
    #[async_trait]
    impl Recorder for WriteFailRecorder {
        async fn write(&self, _id: &str, _chunk: &[u8]) -> Result<()> {
            Err(Error::unavailable("write boom"))
        }
        async fn close(&self, _id: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn record_and_exec_captures_command_and_output() -> TestResult {
        // REQ-011: the command line is recorded (in metadata) and the command's output is captured.
        let recorder = Arc::new(BufferRecorder::new());
        let rec: Arc<dyn Recorder> = recorder.clone();
        let got = record_and_exec(&rec, "s1", "alice", "node-7", "echo hello-rec").await;
        assert_eq!(got, Some((b"hello-rec\n".to_vec(), 0)));
        assert_eq!(recorder.recorded("s1"), b"hello-rec\n");
        let events = recorder.events("s1");
        let started = required(
            events.iter().find_map(|e| match e {
                BufferEvent::Started(m) => Some(m.clone()),
                _ => None,
            }),
            "recording started event",
        )?;
        assert_eq!(started.kind, SessionKind::SshExec);
        assert_eq!(started.user, "alice");
        assert_eq!(started.target, "node-7");
        assert_eq!(started.command.as_deref(), Some("echo hello-rec"));
        assert!(matches!(
            events.last(),
            Some(BufferEvent::Closed(CloseReason::Normal))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn record_and_exec_refuses_on_strict_start_failure() {
        // REQ-022: if recording can't start under strict policy, the exec is refused (returns None)
        // before the command's output is produced to the client.
        let rec: Arc<dyn Recorder> = Arc::new(StartFailRecorder);
        let got = record_and_exec(&rec, "s1", "alice", "node-7", "echo should-not-matter").await;
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn record_and_exec_disabled_recorder_still_runs() {
        // REQ-013: with the no-op recorder the command runs and returns output normally.
        let rec: Arc<dyn Recorder> = Arc::new(NoopRecorder);
        let got = record_and_exec(&rec, "s1", "alice", "node-7", "echo plain").await;
        assert_eq!(got, Some((b"plain\n".to_vec(), 0)));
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

    #[tokio::test]
    async fn tee_output_stops_on_strict_write_failure() {
        // REQ-021: a write failure (strict policy surfaces Err) tells the pump to end the session.
        let rec: Arc<dyn Recorder> = Arc::new(WriteFailRecorder);
        assert!(!tee_output(&rec, "s1", b"x").await);
    }

    #[tokio::test]
    async fn watch_lock_cancels_when_a_lock_appears() -> TestResult {
        // Requirement 11.5: a lock created mid-session cancels the connection's token.
        let locks: Arc<dyn LockStore> = Arc::new(pw_locks::BackendLockStore::new(
            pw_backend::MemoryBackend::new(),
        ));
        let cancel = CancellationToken::new();
        let (ls, c2) = (locks.clone(), cancel.clone());
        let watcher = tokio::spawn(async move { watch_lock(ls, "alice".into(), c2).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!cancel.is_cancelled(), "no lock yet");
        locks
            .create(pw_locks::Lock::new("alice", "incident"))
            .await?;
        tokio::time::timeout(std::time::Duration::from_secs(2), cancel.cancelled()).await?;
        assert!(cancel.is_cancelled());
        watcher.await?;
        Ok(())
    }

    #[tokio::test]
    async fn watch_lock_cancels_immediately_if_already_locked() -> TestResult {
        let locks: Arc<dyn LockStore> = Arc::new(pw_locks::BackendLockStore::new(
            pw_backend::MemoryBackend::new(),
        ));
        locks.create(pw_locks::Lock::new("bob", "x")).await?;
        let cancel = CancellationToken::new();
        watch_lock(locks, "bob".into(), cancel.clone()).await;
        assert!(
            cancel.is_cancelled(),
            "an already-locked principal cancels at once"
        );
        Ok(())
    }

    #[tokio::test]
    async fn serve_ssh_session_serves_and_rejects_auth_none() -> TestResult {
        // The `:3022` per-connection entry serves SSH: a client completes the transport handshake and
        // `auth none` is rejected (only OpenSSH certificates are accepted).
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let server_task = tokio::spawn(async move {
            serve_ssh_session(
                server_io,
                host_key,
                Vec::new(),
                Arc::new(NoopRecorder),
                "node-1",
                None,
            )
            .await
        });
        let config = Arc::new(russh::client::Config::default());
        let mut session = russh::client::connect_stream(config, client_io, ClientHandler).await?;
        let accepted = session.authenticate_none("user").await?;
        assert!(
            !accepted.success(),
            "auth none must be rejected by the SSH access server"
        );
        drop(session);
        match server_task.await? {
            Ok(()) => {}
            Err(Error::Unavailable(message)) if message.contains("early eof") => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn ssh_exec_with_valid_cert() -> TestResult {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let user = ca
            .issue_ssh_user(SshUserReq {
                username: "alice".into(),
                principals: vec!["alice".into()],
                ttl: Duration::from_secs(3600),
            })
            .await?;
        let cert = Certificate::from_openssh(&user.cert_pem)?;
        let subject_key = PrivateKey::from_openssh(&user.key_pem)?;
        let ca_pubkeys = parse_ssh_ca_pubkeys(&ca.ca_certs(CaType::Ssh).await?)?;
        let host_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)?;

        let (server_io, client_io) = tokio::io::duplex(1 << 18);
        let server_task =
            tokio::spawn(async move { serve_ssh(server_io, host_key, ca_pubkeys).await });

        let config = Arc::new(russh::client::Config::default());
        let mut handle = russh::client::connect_stream(config, client_io, ClientHandler).await?;
        let mut signer = PrivateKeySigner { key: subject_key };
        let authed = handle
            .authenticate_certificate_with("alice", cert, None, &mut signer)
            .await?;
        assert!(authed.success());

        let mut channel = handle.channel_open_session().await?;
        channel.exec(true, "echo hello-ssh").await?;
        let mut got = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data })) => got.extend_from_slice(&data),
                Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) | Err(_) => break,
                Ok(Some(_)) => continue,
            }
        }
        assert_eq!(String::from_utf8_lossy(&got).trim(), "hello-ssh");
        handle
            .disconnect(Disconnect::ByApplication, "test complete", "")
            .await?;
        drop(handle);
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn ssh_wire_rejects_untrusted_principal_expired_and_host_identities() -> TestResult {
        let trusted_ca = CertAuthority::new("trusted", Encryptor::from_master(b"trusted")?)?;
        let trusted_pubkeys = parse_ssh_ca_pubkeys(&trusted_ca.ca_certs(CaType::Ssh).await?)?;

        let untrusted_ca = CertAuthority::new("other", Encryptor::from_master(b"other")?)?;
        let untrusted = untrusted_ca
            .issue_ssh_user(SshUserReq {
                username: "alice".into(),
                principals: vec!["alice".into()],
                ttl: Duration::from_secs(3600),
            })
            .await?;
        assert!(
            !authenticate_wire(
                "alice",
                &untrusted.cert_pem,
                &untrusted.key_pem,
                trusted_pubkeys.clone(),
            )
            .await?,
            "a certificate from an untrusted CA must be rejected"
        );

        let wrong_principal = trusted_ca
            .issue_ssh_user(SshUserReq {
                username: "bob".into(),
                principals: vec!["bob".into()],
                ttl: Duration::from_secs(3600),
            })
            .await?;
        assert!(
            !authenticate_wire(
                "alice",
                &wrong_principal.cert_pem,
                &wrong_principal.key_pem,
                trusted_pubkeys.clone(),
            )
            .await?,
            "the login must be derived from a permitted certificate principal"
        );

        let expired = trusted_ca
            .issue_ssh_user(SshUserReq {
                username: "alice".into(),
                principals: vec!["alice".into()],
                ttl: Duration::from_secs(1),
            })
            .await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !authenticate_wire(
                "alice",
                &expired.cert_pem,
                &expired.key_pem,
                trusted_pubkeys.clone(),
            )
            .await?,
            "an expired certificate must be rejected"
        );

        let host_identity = trusted_ca
            .issue_ssh_host(SshHostReq {
                node_name: "node-1".into(),
                principals: vec!["node-1".into()],
                ttl: Duration::from_secs(3600),
            })
            .await?;
        assert!(
            !authenticate_wire(
                "node-1",
                &host_identity.cert_pem,
                &host_identity.key_pem,
                trusted_pubkeys,
            )
            .await?,
            "a host identity must not be accepted as a user identity"
        );
        Ok(())
    }
}

//! Relay-side inner SSH server: per-channel cert verification and pluggable bridging
//! (design.md §2.4, §3.7; Requirement 10.2-4, 13.3).
//!
//! Each SSH channel carries a length-prefixed app-certificate DER as its first bytes. The relay
//! reads and verifies that header against the cluster CA ([`ChannelVerifier`]), then hands the
//! channel (as a byte stream) plus the resolved route to a [`ChannelBridge`]. The bridge decides
//! how to forward — a raw TCP copy for `tcp://` apps, or an HTTP reverse-proxy (with JWT injection)
//! for `http://` apps — keeping the tunnel crate free of app-protocol knowledge. A channel whose
//! header fails verification is dropped (no anonymous fallback).

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::RouteToApp;
use russh::client::{Handler as ClientHandler, Msg, Session};
use russh::Channel;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::connection::RelaySession;
use crate::MAX_CERT_LEN;

/// A bidirectional byte stream (e.g. an SSH channel).
pub trait RwStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> RwStream for T {}

/// Verifies a channel's app-certificate DER and resolves it to a route.
#[async_trait]
pub trait ChannelVerifier: Send + Sync {
    async fn verify(&self, cert_der: &[u8]) -> Result<RouteToApp>;
}

/// Bridges a verified channel to its upstream (raw TCP or HTTP reverse-proxy).
#[async_trait]
pub trait ChannelBridge: Send + Sync {
    async fn bridge(&self, stream: Box<dyn RwStream>, route: RouteToApp) -> Result<()>;
}

/// A generic per-channel handler: given the channel as a raw byte stream, do whatever the consumer
/// needs (verify+bridge an app cert, serve an SSH session, or speak a framed RPC). This is the seam
/// that lets one tunnel mechanism serve app relays, the Pathways host-agent RPC, and in-VM SSH
/// access (design.md §3.6). The cert-routed app behavior is the provided [`CertRoutedHandler`].
#[async_trait]
pub trait ChannelHandler: Send + Sync {
    async fn handle(&self, stream: Box<dyn RwStream>) -> Result<()>;
}

/// Relay configuration shared across all channels of one tunnel connection (the app-relay case).
pub struct RelayConfig {
    pub verifier: Arc<dyn ChannelVerifier>,
    pub bridge: Arc<dyn ChannelBridge>,
}

/// The provided [`ChannelHandler`] that preserves the original app-relay behavior: read the
/// length-prefixed cert header, verify it, then hand the channel to a [`ChannelBridge`].
pub struct CertRoutedHandler {
    verifier: Arc<dyn ChannelVerifier>,
    bridge: Arc<dyn ChannelBridge>,
}

impl CertRoutedHandler {
    pub fn new(verifier: Arc<dyn ChannelVerifier>, bridge: Arc<dyn ChannelBridge>) -> Self {
        CertRoutedHandler { verifier, bridge }
    }
}

#[async_trait]
impl ChannelHandler for CertRoutedHandler {
    async fn handle(&self, mut stream: Box<dyn RwStream>) -> Result<()> {
        let cert = read_cert_header(&mut stream).await?;
        let route = self.verifier.verify(&cert).await?;
        self.bridge.bridge(stream, route).await
    }
}

/// Relay-side inner SSH **client** handler (one per tunnel connection). To match Teleport, the proxy
/// is the SSH server and opens channels *toward* the relay; each arrives via
/// [`ClientHandler::server_channel_open_session`] and is dispatched to the per-channel
/// [`ChannelHandler`] (teleport-parity-hardening Requirement 5).
struct RelayClientHandler {
    handler: Arc<dyn ChannelHandler>,
}

impl RelayClientHandler {
    fn new(handler: Arc<dyn ChannelHandler>) -> Self {
        RelayClientHandler { handler }
    }
}

/// Read a `[u32 big-endian len][len bytes cert]` header from `stream`. The single implementation of
/// the certificate channel framing, shared by the relay and the federation leaf bridge.
pub async fn read_cert_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| Error::bad_parameter(format!("tunnel header len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CERT_LEN {
        return Err(Error::bad_parameter("tunnel: invalid cert header length"));
    }
    let mut cert = vec![0u8; len];
    stream
        .read_exact(&mut cert)
        .await
        .map_err(|e| Error::bad_parameter(format!("tunnel header cert: {e}")))?;
    Ok(cert)
}

impl ClientHandler for RelayClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // The outer TLS mTLS authenticates the proxy; reject SSH certificates we do not validate.
        Ok(matches!(
            server_key,
            russh::keys::PublicKeyOrCertificate::PublicKey { .. }
        ))
    }

    async fn server_channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.accept().await;
        let handler = self.handler.clone();
        tokio::spawn(async move {
            let stream = channel.into_stream();
            if let Err(e) = handler.handle(Box::new(stream)).await {
                tracing::debug!("tunnel channel handler ended: {e}");
            }
        });
        Ok(())
    }
}

/// Run the relay's inner SSH **client** over `stream`: authenticate to the proxy by publickey, then
/// dispatch every channel the proxy opens to `handler` until the session ends. This is the generic
/// entry point; [`serve_relay`] is the app-relay specialization. `ssh_key` is the relay's SSH auth
/// key — the authoritative identity remains the outer mTLS peer, and the proxy accepts this key
/// (teleport-parity-hardening Requirement 5, Option B: mTLS-authoritative).
pub async fn serve_relay_with<R>(
    stream: R,
    ssh_key: russh::keys::PrivateKey,
    handler: Arc<dyn ChannelHandler>,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_relay_with_aux(stream, ssh_key, handler, None).await
}

/// A callback invoked once, after inner-SSH auth, with a channel the relay opens *toward* the proxy.
/// Used by the Pathway agent to establish its recording channel (specs/session-recording §3.4).
pub type AuxChannelCb = Box<dyn FnOnce(Box<dyn RwStream>) + Send>;

/// Like [`serve_relay_with`], but after authenticating, opens one extra channel toward the proxy and
/// hands its byte stream to `on_aux` (before entering the run loop). If opening the aux channel fails
/// it is logged and the tunnel still runs (recording is best-effort at the transport level).
pub async fn serve_relay_with_aux<R>(
    stream: R,
    ssh_key: russh::keys::PrivateKey,
    handler: Arc<dyn ChannelHandler>,
    on_aux: Option<AuxChannelCb>,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut session = establish_relay_with_aux(stream, ssh_key, handler, on_aux).await?;
    session.wait_closed().await
}

/// An authenticated inner-SSH relay session.
pub struct EstablishedRelay {
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

/// Establish and authenticate inner SSH, returning before the long-lived session closes.
pub async fn establish_relay<R>(
    stream: R,
    ssh_key: russh::keys::PrivateKey,
    handler: Arc<dyn ChannelHandler>,
) -> Result<EstablishedRelay>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    establish_relay_with_aux(stream, ssh_key, handler, None).await
}

async fn establish_relay_with_aux<R>(
    stream: R,
    ssh_key: russh::keys::PrivateKey,
    handler: Arc<dyn ChannelHandler>,
    on_aux: Option<AuxChannelCb>,
) -> Result<EstablishedRelay>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use russh::keys::key::PrivateKeyWithHashAlg;
    let config = Arc::new(russh::client::Config::default());
    let mut handle =
        russh::client::connect_stream(config, stream, RelayClientHandler::new(handler))
            .await
            .map_err(|e| Error::unavailable(format!("relay ssh connect: {e}")))?;
    let accepted = handle
        .authenticate_publickey("relay", PrivateKeyWithHashAlg::new(Arc::new(ssh_key), None))
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh auth: {e}")))?;
    if !accepted.success() {
        return Err(Error::access_denied("relay inner ssh auth rejected"));
    }
    if let Some(cb) = on_aux {
        match handle.channel_open_session().await {
            Ok(channel) => cb(Box::new(channel.into_stream())),
            Err(e) => tracing::warn!("relay aux (recording) channel open failed: {e}"),
        }
    }
    let task = tokio::spawn(async move {
        handle
            .await
            .map_err(|e| Error::unavailable(format!("relay ssh session: {e}")))
    });
    Ok(EstablishedRelay { task: Some(task) })
}

#[async_trait]
impl crate::connection::RelaySession for EstablishedRelay {
    async fn wait_closed(&mut self) -> Result<()> {
        let task = self
            .task
            .as_mut()
            .ok_or_else(|| Error::internal("relay SSH task already consumed"))?;
        let result = task.await;
        self.task.take();
        result.map_err(|error| {
            Error::internal(if error.is_panic() {
                "relay SSH session task panicked"
            } else {
                "relay SSH session task was aborted unexpectedly"
            })
        })?
    }

    async fn close(mut self: Box<Self>) -> Result<()> {
        let Some(task) = self.task.take() else {
            return Ok(());
        };
        task.abort();
        match task.await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(Error::internal(if error.is_panic() {
                "relay SSH session task panicked while closing"
            } else {
                "relay SSH session task failed while closing"
            })),
        }
    }
}

impl Drop for EstablishedRelay {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Run the relay's inner SSH server with the cert-routed app-relay behavior (verify each channel's
/// cert header, then bridge). A thin wrapper over [`serve_relay_with`] preserving the original API.
pub async fn serve_relay<R>(
    stream: R,
    host_key: russh::keys::PrivateKey,
    cfg: Arc<RelayConfig>,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handler = Arc::new(CertRoutedHandler::new(
        cfg.verifier.clone(),
        cfg.bridge.clone(),
    ));
    serve_relay_with(stream, host_key, handler).await
}

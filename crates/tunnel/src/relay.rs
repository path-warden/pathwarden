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
use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use russh::Channel;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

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

/// Relay-side SSH server handler (one instance per tunnel connection), generic over the per-channel
/// [`ChannelHandler`].
struct StreamRelayHandler {
    handler: Arc<dyn ChannelHandler>,
}

impl StreamRelayHandler {
    fn new(handler: Arc<dyn ChannelHandler>) -> Self {
        StreamRelayHandler { handler }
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

#[async_trait]
impl ServerHandler for StreamRelayHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
        // Trust boundary is the outer TLS mTLS; inner SSH auth is intentionally `none`.
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let handler = self.handler.clone();
        tokio::spawn(async move {
            let stream = channel.into_stream();
            if let Err(e) = handler.handle(Box::new(stream)).await {
                tracing::debug!("tunnel channel handler ended: {e}");
            }
        });
        Ok(true)
    }
}

/// Run the relay's inner SSH server over `stream`, dispatching every channel to `handler`, until the
/// session ends. This is the generic entry point; [`serve_relay`] is the app-relay specialization.
pub async fn serve_relay_with<R>(
    stream: R,
    host_key: russh::keys::PrivateKey,
    handler: Arc<dyn ChannelHandler>,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = ServerConfig {
        keys: vec![host_key],
        ..Default::default()
    };
    let running = russh::server::run_stream(Arc::new(config), stream, StreamRelayHandler::new(handler))
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh start: {e}")))?;
    running
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh session: {e}")))?;
    Ok(())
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
    let handler = Arc::new(CertRoutedHandler::new(cfg.verifier.clone(), cfg.bridge.clone()));
    serve_relay_with(stream, host_key, handler).await
}

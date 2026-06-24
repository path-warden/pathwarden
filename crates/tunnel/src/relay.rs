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

const MAX_CERT_LEN: usize = 4096;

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

/// Relay configuration shared across all channels of one tunnel connection.
pub struct RelayConfig {
    pub verifier: Arc<dyn ChannelVerifier>,
    pub bridge: Arc<dyn ChannelBridge>,
}

/// Relay-side SSH server handler (one instance per tunnel connection).
pub struct RelayHandler {
    cfg: Arc<RelayConfig>,
}

impl RelayHandler {
    pub fn new(cfg: Arc<RelayConfig>) -> Self {
        RelayHandler { cfg }
    }
}

/// Read a `[u32 big-endian len][len bytes cert]` header from `stream`.
async fn read_cert_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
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
impl ServerHandler for RelayHandler {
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
        let cfg = self.cfg.clone();
        // Bridge the channel as a stream: read the cert header, verify, then hand off to the bridge.
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let cert = match read_cert_header(&mut stream).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("tunnel channel header error: {e}");
                    return;
                }
            };
            let route = match cfg.verifier.verify(&cert).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("tunnel channel verify rejected: {e}");
                    return;
                }
            };
            if let Err(e) = cfg.bridge.bridge(Box::new(stream), route).await {
                tracing::debug!("tunnel channel bridge ended: {e}");
            }
        });
        Ok(true)
    }
}

/// Run the relay's inner SSH server over `stream` until the session ends.
pub async fn serve_relay<R>(
    stream: R,
    host_key: russh::keys::PrivateKey,
    cfg: Arc<RelayConfig>,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = ServerConfig {
        keys: vec![host_key],
        ..Default::default()
    };
    let running = russh::server::run_stream(Arc::new(config), stream, RelayHandler::new(cfg))
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh start: {e}")))?;
    running
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh session: {e}")))?;
    Ok(())
}

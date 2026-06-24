//! Relay-side inner SSH server: per-channel cert verification and upstream bridging
//! (design.md §2.4, §3.7; Requirement 10.2-4).
//!
//! Each SSH channel carries a length-prefixed app-certificate DER as its first bytes. The relay
//! accumulates and parses that header, verifies it against the cluster CA (via the injected
//! [`ChannelVerifier`]), dials the resolved upstream (via [`Upstream`]), and then bridges the SSH
//! channel to the upstream socket in both directions. A channel whose header fails verification is
//! closed without ever contacting an upstream (fail-closed; no anonymous fallback).

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::RouteToApp;
use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use russh::{Channel, ChannelId, CryptoVec};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;

const MAX_CERT_LEN: usize = 4096;

/// Verifies a channel's app-certificate DER and resolves it to a route. Production implementations
/// verify the signature against the cluster CA and read the `RouteToApp` extension.
#[async_trait]
pub trait ChannelVerifier: Send + Sync {
    async fn verify(&self, cert_der: &[u8]) -> Result<RouteToApp>;
}

/// Dials the upstream for a verified route.
#[async_trait]
pub trait Upstream: Send + Sync {
    async fn dial(&self, route: &RouteToApp) -> Result<TcpStream>;
}

/// Relay configuration shared across all channels of one tunnel connection.
pub struct RelayConfig {
    pub verifier: Arc<dyn ChannelVerifier>,
    pub dialer: Arc<dyn Upstream>,
}

enum Bridge {
    /// Still accumulating the length-prefixed cert header.
    AwaitingHeader { buf: Vec<u8> },
    /// Header verified and upstream connected; channel data is forwarded here.
    Active { upstream: OwnedWriteHalf },
    /// Rejected or finished; further data is ignored.
    Closed,
}

/// Relay-side SSH server handler (one instance per tunnel connection).
pub struct RelayHandler {
    cfg: Arc<RelayConfig>,
    bridges: HashMap<ChannelId, Bridge>,
}

impl RelayHandler {
    pub fn new(cfg: Arc<RelayConfig>) -> Self {
        RelayHandler {
            cfg,
            bridges: HashMap::new(),
        }
    }
}

/// Parse `[u32 big-endian len][len bytes cert]` from `buf`. Returns the cert and any trailing
/// payload once the full header is present, or `None` if more bytes are needed. Errors if the
/// advertised length is implausible.
fn try_parse_header(buf: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_CERT_LEN {
        return Err(Error::bad_parameter("tunnel: invalid cert header length"));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let cert = buf[4..4 + len].to_vec();
    let payload = buf[4 + len..].to_vec();
    Ok(Some((cert, payload)))
}

fn spawn_upstream_reader(
    mut upstream: tokio::net::tcp::OwnedReadHalf,
    handle: russh::server::Handle,
    channel: ChannelId,
) {
    tokio::spawn(async move {
        let mut buf = [0u8; 16_384];
        loop {
            match upstream.read(&mut buf).await {
                Ok(0) => {
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                    break;
                }
                Ok(n) => {
                    if handle
                        .data(channel, CryptoVec::from(buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = handle.close(channel).await;
                    break;
                }
            }
        }
    });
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
        self.bridges
            .insert(channel.id(), Bridge::AwaitingHeader { buf: Vec::new() });
        Ok(true)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        match self.bridges.remove(&channel) {
            Some(Bridge::AwaitingHeader { mut buf }) => {
                buf.extend_from_slice(data);
                match try_parse_header(&buf) {
                    Ok(None) => {
                        self.bridges
                            .insert(channel, Bridge::AwaitingHeader { buf });
                    }
                    Ok(Some((cert, payload))) => {
                        self.activate(channel, cert, payload, session).await;
                    }
                    Err(_) => {
                        let _ = session.handle().close(channel).await;
                        self.bridges.insert(channel, Bridge::Closed);
                    }
                }
            }
            Some(Bridge::Active { mut upstream }) => {
                let _ = upstream.write_all(data).await;
                self.bridges.insert(channel, Bridge::Active { upstream });
            }
            Some(Bridge::Closed) => {
                self.bridges.insert(channel, Bridge::Closed);
            }
            None => {}
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        // Dropping the upstream write half closes the upstream connection.
        self.bridges.remove(&channel);
        Ok(())
    }
}

impl RelayHandler {
    /// Verify the cert, dial the upstream, spawn the upstream→channel reader, and forward any
    /// payload that arrived alongside the header. On any failure the channel is closed.
    async fn activate(
        &mut self,
        channel: ChannelId,
        cert: Vec<u8>,
        payload: Vec<u8>,
        session: &mut Session,
    ) {
        let route = match self.cfg.verifier.verify(&cert).await {
            Ok(r) => r,
            Err(_) => {
                let _ = session.handle().close(channel).await;
                self.bridges.insert(channel, Bridge::Closed);
                return;
            }
        };
        let stream = match self.cfg.dialer.dial(&route).await {
            Ok(s) => s,
            Err(_) => {
                let _ = session.handle().close(channel).await;
                self.bridges.insert(channel, Bridge::Closed);
                return;
            }
        };
        let (read_half, mut write_half) = stream.into_split();
        spawn_upstream_reader(read_half, session.handle(), channel);
        if !payload.is_empty() {
            let _ = write_half.write_all(&payload).await;
        }
        self.bridges
            .insert(channel, Bridge::Active { upstream: write_half });
    }
}

/// Run the relay's inner SSH server over `stream` until the session ends.
pub async fn serve_relay<R>(stream: R, host_key: russh::keys::PrivateKey, cfg: Arc<RelayConfig>) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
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

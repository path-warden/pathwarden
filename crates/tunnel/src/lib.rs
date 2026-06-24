//! Reverse SSH tunnel over TLS (design.md §2.4, §3.7; Requirement 10).
//!
//! The relay opens one outbound mTLS connection to the proxy; inside that TLS byte stream both peers
//! run an SSH transport (`russh`). The relay is the SSH **server**, the proxy is the SSH **client**,
//! so the proxy opens channels toward the relay to deliver user/connector requests. SSH channels are
//! the stream-multiplexing primitive. Inner SSH auth is `none` — the TLS mTLS handshake is the trust
//! boundary that authenticates the relay's cluster identity (see design.md §2.4).
//!
//! This module implements the validated core transport: establishing the SSH session over an
//! arbitrary stream, opening channels, and bidirectional channel data. Per-channel upstream bridging
//! (cert-header parse + dial) and the proxy-side `RelayPool` build on top of it.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use russh::{Channel, ChannelId, CryptoVec};
use std::sync::Arc;

/// Generate a fresh Ed25519 SSH host key for a relay's inner SSH server.
pub fn generate_host_key() -> Result<PrivateKey> {
    PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519)
        .map_err(|e| Error::internal(format!("ssh host key: {e}")))
}

/// Relay-side SSH server handler. Inner auth is `none`; channels carry tunneled traffic.
///
/// The spike handler echoes channel data, proving channel open + bidirectional data over the
/// transport. The production relay replaces [`ServerHandler::data`] with cert-header parsing and
/// upstream bridging.
pub struct RelayHandler;

#[async_trait::async_trait]
impl ServerHandler for RelayHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
        // Trust boundary is the outer TLS mTLS; inner SSH auth is intentionally `none`.
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        // Echo (spike). Production: parse the length-prefixed app-cert DER on the first message,
        // verify against the cluster CA, dial the upstream, then bridge.
        session.data(channel, CryptoVec::from(data.to_vec()))?;
        Ok(())
    }
}

/// Proxy-side SSH client handler. The outer TLS already authenticated the relay, so the inner SSH
/// host key is accepted unconditionally.
pub struct ProxyHandler;

#[async_trait::async_trait]
impl russh::client::Handler for ProxyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Run the relay's inner SSH server over `stream` until the session ends.
pub async fn serve_relay<R>(stream: R, host_key: PrivateKey) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let config = ServerConfig {
        keys: vec![host_key],
        ..Default::default()
    };
    let running = russh::server::run_stream(Arc::new(config), stream, RelayHandler)
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh start: {e}")))?;
    running
        .await
        .map_err(|e| Error::unavailable(format!("relay ssh session: {e}")))?;
    Ok(())
}

/// Establish the proxy's inner SSH client over `stream` and complete `none` authentication.
pub async fn connect_proxy<R>(stream: R) -> Result<russh::client::Handle<ProxyHandler>>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let config = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect_stream(config, stream, ProxyHandler)
        .await
        .map_err(|e| Error::unavailable(format!("proxy ssh connect: {e}")))?;
    let accepted = handle
        .authenticate_none("pathwarden")
        .await
        .map_err(|e| Error::unavailable(format!("proxy ssh auth: {e}")))?;
    if !accepted {
        return Err(Error::access_denied("inner ssh auth rejected"));
    }
    Ok(handle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use russh::ChannelMsg;

    /// Read channel messages until the first Data frame, returning its bytes.
    async fn read_one(channel: &mut russh::Channel<russh::client::Msg>) -> Vec<u8> {
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                return data.to_vec();
            }
        }
        Vec::new()
    }

    #[tokio::test]
    async fn channel_roundtrip_over_stream() {
        // Connect relay (SSH server) and proxy (SSH client) over an in-memory duplex; TLS is proven
        // separately, so the spike validates the SSH transport + channel mechanics in isolation.
        let (relay_io, proxy_io) = tokio::io::duplex(65_536);
        let host_key = generate_host_key().unwrap();

        let server = tokio::spawn(async move {
            let _ = serve_relay(relay_io, host_key).await;
        });

        let handle = connect_proxy(proxy_io).await.unwrap();
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.data(&b"ping over ssh channel"[..]).await.unwrap();
        assert_eq!(read_one(&mut channel).await, b"ping over ssh channel");

        drop(channel);
        drop(handle);
        server.abort();
    }

    #[tokio::test]
    async fn multiple_channels_are_independent() {
        let (relay_io, proxy_io) = tokio::io::duplex(65_536);
        let host_key = generate_host_key().unwrap();
        let server = tokio::spawn(async move {
            let _ = serve_relay(relay_io, host_key).await;
        });

        let handle = connect_proxy(proxy_io).await.unwrap();
        let mut a = handle.channel_open_session().await.unwrap();
        let mut b = handle.channel_open_session().await.unwrap();
        a.data(&b"alpha"[..]).await.unwrap();
        b.data(&b"beta"[..]).await.unwrap();
        assert_eq!(read_one(&mut a).await, b"alpha");
        assert_eq!(read_one(&mut b).await, b"beta");
        server.abort();
    }
}

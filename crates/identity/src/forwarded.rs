//! Possession-backed identity on reverse tunnels. Only bytes received from the consumed proxy
//! TLS transport may become a forwarded context; a certificate plus an unrelated TLS proof is
//! insufficient. The relay is the inner SSH CLIENT, and the proxy opens channels towards it.

use crate::transport_io::RevocableIo;
use crate::{parse_cert_der, transport_source_binding, AuthContext};
use pw_backend::authority::CONTINUITY_DEADLINE;
use pw_errs::{Error, Result};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use std::future::Future;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::SystemTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

pub const MAX_CERT_LEN: usize = 16 * 1024;

/// The identity and its authenticated channel cannot be constructed or substituted by callers.
pub struct ForwardedChannel {
    context: AuthContext,
    stream: russh::ChannelStream<russh::client::Msg>,
}

impl ForwardedChannel {
    pub fn context(&self) -> &AuthContext {
        &self.context
    }
}

impl AsyncRead for ForwardedChannel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ForwardedChannel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// One handler/serving runtime per connection. `shutdown` must join its dependent guards and
/// cleanup even when the channel-dispatch future was cancelled during relay teardown.
pub trait ForwardedHandler: Send + Sync + 'static {
    fn handle(&self, channel: ForwardedChannel) -> impl Future<Output = Result<()>> + Send;
    /// Host lifecycle channels have explicit RPC framing, not a forwarded user header.
    /// Only `establish_host` dispatches here; ordinary relays cannot opt in on the wire.
    fn control(
        &self,
        stream: russh::ChannelStream<russh::client::Msg>,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            drop(stream);
            Err(Error::access_denied("host control channels are not supported by this handler"))
        }
    }
    fn shutdown(&self) -> impl Future<Output = Result<()>> + Send;
}

struct ForwardedClient<H> {
    verifier: Arc<dyn ClientCertVerifier>,
    proxy_expiry: SystemTime,
    handler: Arc<H>,
    tasks: Arc<Mutex<JoinSet<Result<()>>>>,
    host_control: bool,
}

impl<H: ForwardedHandler> russh::client::Handler for ForwardedClient<H> {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // mTLS authenticates the proxy; SSH certificates are not independently trusted here.
        Ok(matches!(
            key,
            russh::keys::PublicKeyOrCertificate::PublicKey { .. }
        ))
    }

    async fn server_channel_open_session(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.accept().await;
        let verifier = self.verifier.clone();
        let handler = self.handler.clone();
        let proxy_expiry = self.proxy_expiry;
        let host_control = self.host_control;
        let mut tasks = self.tasks.lock().map_err(|_| {
            russh::Error::from(std::io::Error::other("forwarded task registry poisoned"))
        })?;
        while let Some(result) = tasks.try_join_next() {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%error, "forwarded channel stopped"),
                Err(error) => tracing::warn!(%error, "forwarded channel owner exited"),
            }
        }
        tasks.spawn(async move {
            let mut stream = channel.into_stream();
            if host_control {
                return handler.control(stream).await;
            }
            let der = tokio::time::timeout(CONTINUITY_DEADLINE, read_cert_header(&mut stream))
                .await
                .map_err(|_| {
                    Error::unavailable("forwarded certificate header deadline exceeded")
                })??;
            verifier
                .verify_client_cert(&CertificateDer::from(der.as_slice()), &[], UnixTime::now())
                .map_err(|error| {
                    Error::unauthenticated(format!("forwarded client certificate: {error}"))
                })?;
            let mut identity = parse_cert_der(&der)?;
            identity.not_after = identity.not_after.min(proxy_expiry);
            if identity.not_after <= SystemTime::now() {
                return Err(Error::unauthenticated("forwarded source authority expired"));
            }
            let context = AuthContext::from_certificate(
                identity,
                &der,
                None,
                transport_source_binding(Some(&der), None),
            );
            handler.handle(ForwardedChannel { context, stream }).await
        });
        Ok(())
    }
}

/// Decode framing only; this function does not authenticate a certificate or create a context.
pub async fn read_cert_header<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>> {
    let length = stream.read_u32().await.map_err(Error::bad_parameter)? as usize;
    if length == 0 || length > MAX_CERT_LEN {
        return Err(Error::bad_parameter(
            "invalid forwarded certificate header length",
        ));
    }
    let mut der = vec![0u8; length];
    stream
        .read_exact(&mut der)
        .await
        .map_err(Error::bad_parameter)?;
    Ok(der)
}

fn roots_from_pem(ca_pems: &[String]) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in ca_pems {
        for cert in rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes())) {
            roots
                .add(cert.map_err(Error::bad_parameter)?)
                .map_err(Error::bad_parameter)?;
        }
    }
    if roots.is_empty() {
        return Err(Error::bad_parameter("cluster CA bundle is empty"));
    }
    Ok(roots)
}

/// An authenticated reverse-tunnel connection with owned dispatch and cleanup.
pub struct ForwardedSession<H: ForwardedHandler> {
    connection: Option<russh::client::Handle<ForwardedClient<H>>>,
    tasks: Arc<Mutex<JoinSet<Result<()>>>>,
    handler: Arc<H>,
    cancel: CancellationToken,
    verifier: Arc<dyn ClientCertVerifier>,
    proxy_expiry: SystemTime,
}
impl<H: ForwardedHandler> ForwardedSession<H> {
    pub async fn wait_closed(&mut self) -> Result<()> {
        let result = if let Some(connection) = self.connection.as_mut() {
            connection.await.map_err(Error::unavailable)
        } else {
            Ok(())
        };
        self.connection.take();
        let mut tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .map_err(|_| Error::internal("forwarded task registry poisoned"))?,
        );
        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                if !error.is_cancelled() {
                    tracing::warn!(%error, "forwarded channel owner exited");
                }
            }
        }
        self.handler.shutdown().await?;
        if self.cancel.is_cancelled() {
            Ok(())
        } else {
            result
        }
    }

    pub async fn close(mut self) -> Result<()> {
        self.cancel.cancel();
        tokio::time::timeout(CONTINUITY_DEADLINE * 3, self.wait_closed())
            .await
            .map_err(|_| {
                Error::unavailable("forwarded relay cleanup did not stop; fencing unproven")
            })?
    }

    /// Auxiliary control/recording traffic has no forwarded user identity.
    pub async fn auxiliary_channel(&self) -> Result<russh::ChannelStream<russh::client::Msg>> {
        let connection = self
            .connection
            .as_ref()
            .ok_or_else(|| Error::unavailable("forwarded relay is closed"))?;
        Ok(connection
            .channel_open_session()
            .await
            .map_err(Error::unavailable)?
            .into_stream())
    }
    /// Open a host-initiated authority channel. The request bytes are bounded and
    /// the returned context is created only after the CP's DER is verified against
    /// the CAs selected by this authenticated proxy session.
    /// The returned owned admission future permits concurrent verification without
    /// borrowing the SSH driver or exposing a raw stream/context constructor.
    pub async fn authority_channel(
        &self,
        request: &[u8],
    ) -> Result<impl Future<Output = Result<ForwardedChannel>> + Send + 'static> {
        const MAX_AUTHORITY_REQUEST: usize = 64 * 1024;
        if request.is_empty() || request.len() > MAX_AUTHORITY_REQUEST {
            return Err(Error::bad_parameter("invalid authority request size"));
        }
        let connection = self
            .connection
            .as_ref()
            .ok_or_else(|| Error::unavailable("forwarded relay is closed"))?;
        let channel = connection
            .channel_open_session()
            .await
            .map_err(Error::unavailable)?;
        let mut stream = channel.into_stream();
        stream
            .write_all(&[3u8])
            .await
            .map_err(Error::unavailable)?;
        stream
            .write_u32(request.len() as u32)
            .await
            .map_err(Error::unavailable)?;
        stream.write_all(request).await.map_err(Error::unavailable)?;
        stream.flush().await.map_err(Error::unavailable)?;
        let verifier = self.verifier.clone();
        let proxy_expiry = self.proxy_expiry;
        Ok(async move {
        let der = tokio::time::timeout(CONTINUITY_DEADLINE, read_cert_header(&mut stream))
            .await
            .map_err(|_| Error::unavailable("authority certificate deadline exceeded"))??;
        verifier
            .verify_client_cert(&CertificateDer::from(der.as_slice()), &[], UnixTime::now())
            .map_err(|error| Error::unauthenticated(format!("authority certificate: {error}")))?;
        let mut identity = parse_cert_der(&der)?;
        identity.not_after = identity.not_after.min(proxy_expiry);
        if identity.not_after <= SystemTime::now() {
            return Err(Error::unauthenticated("authority certificate expired"));
        }
        let context = AuthContext::from_certificate(
            identity,
            &der,
            None,
            transport_source_binding(Some(&der), None),
        );
        Ok(ForwardedChannel { context, stream })
        })
    }
}

impl<H: ForwardedHandler> Drop for ForwardedSession<H> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Authenticate the inner SSH CLIENT on an already completed, consumed proxy TLS connection.
/// The configured TLS verifier/SNI and the cluster CA bundle are the serving application's trust
/// configuration. Only this private client handler may construct forwarded channel contexts.
pub async fn establish<R, H>(
    tls: TlsStream<R>,
    ssh_key: russh::keys::PrivateKey,
    ca_pems: &[String],
    handler: Arc<H>,
) -> Result<ForwardedSession<H>>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: ForwardedHandler,
{
    establish_inner(tls, ssh_key, ca_pems, handler, false).await
}

/// Consume the same verified proxy TLS transport while preserving explicitly framed
/// host lifecycle RPC. Host-initiated authority replies still use `authority_channel`,
/// whose user provenance cannot be substituted with control-channel bytes.
pub async fn establish_host<R, H>(
    tls: TlsStream<R>,
    ssh_key: russh::keys::PrivateKey,
    ca_pems: &[String],
    handler: Arc<H>,
) -> Result<ForwardedSession<H>>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: ForwardedHandler,
{
    establish_inner(tls, ssh_key, ca_pems, handler, true).await
}

async fn establish_inner<R, H>(
    tls: TlsStream<R>,
    ssh_key: russh::keys::PrivateKey,
    ca_pems: &[String],
    handler: Arc<H>,
    host_control: bool,
) -> Result<ForwardedSession<H>>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: ForwardedHandler,
{
    let (_, connection) = tls.get_ref();
    if connection.is_handshaking() {
        return Err(Error::unauthenticated("proxy TLS handshake is incomplete"));
    }
    let der = connection
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| Error::unauthenticated("proxy TLS peer certificate missing"))?;
    let proxy = parse_cert_der(der.as_ref())?;
    if !proxy.identity.roles.iter().any(|role| role == "proxy") {
        return Err(Error::access_denied("TLS peer is not a proxy"));
    }
    if proxy.not_after <= SystemTime::now() {
        return Err(Error::unauthenticated("proxy TLS peer certificate expired"));
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(
        roots_from_pem(ca_pems)?.into(),
        pw_tls::crypto_provider(),
    )
        .build()
        .map_err(Error::bad_parameter)?;
    let tasks = Arc::new(Mutex::new(JoinSet::new()));
    let cancel = CancellationToken::new();
    let setup_owner = cancel.clone().drop_guard();
    let mut connection = russh::client::connect_stream(
        Arc::new(russh::client::Config::default()),
        RevocableIo::new(tls, cancel.clone()),
        ForwardedClient {
            verifier: verifier.clone(),
            proxy_expiry: proxy.not_after,
            handler: handler.clone(),
            tasks: tasks.clone(),
            host_control,
        },
    )
    .await
    .map_err(Error::unavailable)?;
    let accepted = connection
        .authenticate_publickey(
            "relay",
            russh::keys::key::PrivateKeyWithHashAlg::new(Arc::new(ssh_key), None),
        )
        .await
        .map_err(Error::unavailable)?;
    if !accepted.success() {
        return Err(Error::access_denied(
            "relay inner SSH authentication rejected",
        ));
    }
    setup_owner.disarm();
    Ok(ForwardedSession {
        connection: Some(connection),
        tasks,
        handler,
        cancel,
        verifier,
        proxy_expiry: proxy.not_after,
    })
}

#[cfg(test)]
mod tests;

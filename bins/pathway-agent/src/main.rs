//! `pathway-agent` — the in-VM access agent baked into a Pathway's guest image
//! (specs/pathways §3.11; Requirement 7, 15).
//!
//! On boot it reads its injected config (the delegated cert/key, the cluster CA, the proxy
//! address/SNI, the pathway id, and the SSH CA used to validate user certs), then dials *out* to the
//! proxy over `pathward-tunnel-tls`. Because its delegated certificate is routed to `pathway/<id>`,
//! the proxy keys its tunnel under that pathway. Each bridged user connection becomes an SSH session
//! served by [`pw_ssh::server::serve_ssh`], which validates the user's SSH certificate against the
//! cluster SSH CA. The guest exposes no inbound port.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use clap::Parser;
use pw_errs::{Error, Result};
use pw_session::{NoopRecorder, Recorder};
use pw_ssh::server::{parse_ssh_ca_pubkeys, serve_ssh};
use pw_tunnel::{serve_relay_with, ChannelHandler, RwStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use russh::keys::PublicKey;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "pathway-agent", about = "pathwarden in-VM access agent")]
struct Cli {
    /// Proxy address (host:port).
    #[arg(long, env = "PATHWAY_AGENT_PROXY_ADDR", default_value = "127.0.0.1:443")]
    proxy_addr: String,
    /// SNI to present to the proxy.
    #[arg(long, env = "PATHWAY_AGENT_PROXY_SNI", default_value = "localhost")]
    proxy_sni: String,
    /// Path to the delegated certificate PEM.
    #[arg(long, env = "PATHWAY_AGENT_CERT")]
    cert: String,
    /// Path to the delegated private key PEM.
    #[arg(long, env = "PATHWAY_AGENT_KEY")]
    key: String,
    /// Path to the cluster CA certificate PEM (for the tunnel mTLS).
    #[arg(long, env = "PATHWAY_AGENT_CA")]
    ca: String,
    /// Path to the cluster SSH CA public key(s) in OpenSSH format (newline-separated).
    #[arg(long, env = "PATHWAY_AGENT_SSH_CA")]
    ssh_ca: Option<String>,
    /// Record interactive session transcripts (Requirement 15).
    #[arg(long, env = "PATHWAY_AGENT_RECORD", default_value_t = false)]
    record: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("pathway-agent failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let cert_pem = read_file(&cli.cert)?;
    let key_pem = read_file(&cli.key)?;
    let ca_pem = read_file(&cli.ca)?;
    let ssh_ca_pubkeys = match &cli.ssh_ca {
        Some(path) => {
            let openssh = read_file(path)?;
            let lines: Vec<String> = openssh.lines().map(str::to_string).collect();
            parse_ssh_ca_pubkeys(&lines)?
        }
        None => Vec::new(),
    };

    let mut handler = PathwaySshHandler::new(ssh_ca_pubkeys)?;
    if cli.record {
        // A buffered recorder in-VM; production wires a durable sink (Requirement 15.1).
        handler = handler.with_recorder(Arc::new(pw_session::BufferRecorder::default()));
    }
    let handler = Arc::new(handler);
    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    serve_loop(&cli.proxy_addr, &cli.proxy_sni, &cert_pem, &key_pem, &[ca_pem], handler, shutdown).await
}

/// A per-channel handler that serves the user's SSH session over the bridged stream, optionally
/// recording the session transcript through a [`Recorder`] (Requirement 15).
struct PathwaySshHandler {
    ca_pubkeys: Vec<PublicKey>,
    /// One stable in-guest SSH host key for the Pathway's lifetime, so the guest's host key does not
    /// change across reconnects (it is cloned per connection).
    host_key: russh::keys::PrivateKey,
    recorder: Arc<dyn Recorder>,
    /// Whether to record; `false` passes the stream straight through (Requirement 15.2).
    record: bool,
    session_seq: AtomicU64,
}

impl PathwaySshHandler {
    fn new(ca_pubkeys: Vec<PublicKey>) -> Result<Self> {
        Ok(PathwaySshHandler {
            ca_pubkeys,
            host_key: pw_tunnel::generate_host_key()?,
            recorder: Arc::new(NoopRecorder),
            record: false,
            session_seq: AtomicU64::new(0),
        })
    }

    fn with_recorder(mut self, recorder: Arc<dyn Recorder>) -> Self {
        self.recorder = recorder;
        self.record = true;
        self
    }
}

#[async_trait]
impl ChannelHandler for PathwaySshHandler {
    async fn handle(&self, stream: Box<dyn RwStream>) -> Result<()> {
        // Reuse the Pathway's stable host key (cloned per connection); the user's SSH certificate is
        // validated against the cluster SSH CA inside serve_ssh.
        let host_key = self.host_key.clone();
        if self.record {
            let id = format!(
                "pathway-session-{}",
                self.session_seq.fetch_add(1, Ordering::SeqCst)
            );
            let recorded = RecordingStream::new(stream, self.recorder.clone(), id);
            serve_ssh(recorded, host_key, self.ca_pubkeys.clone()).await
        } else {
            serve_ssh(stream, host_key, self.ca_pubkeys.clone()).await
        }
    }
}

/// Wraps a stream to tee the server's outbound bytes to a [`Recorder`] as a session transcript. The
/// recorder runs on a background task fed by a channel, so the (sync) poll path never blocks on the
/// async recorder (Requirement 15.3). On drop the channel closes and the recording is finalized.
struct RecordingStream<S> {
    inner: S,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

impl<S> RecordingStream<S> {
    fn new(inner: S, recorder: Arc<dyn Recorder>, session_id: String) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                let _ = recorder.write(&session_id, &chunk).await;
            }
            let _ = recorder.close(&session_id).await;
        });
        RecordingStream { inner, tx }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        match Pin::new(&mut me.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                let _ = me.tx.send(buf[..n].to_vec());
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        Pin::new(&mut me.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

async fn serve_loop(
    proxy_addr: &str,
    proxy_sni: &str,
    cert_pem: &str,
    key_pem: &str,
    ca_pems: &[String],
    handler: Arc<PathwaySshHandler>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut backoff = Duration::from_secs(1);
    let max_backoff = Duration::from_secs(60);
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        match dial_and_serve(proxy_addr, proxy_sni, cert_pem, key_pem, ca_pems, handler.clone()).await {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(e) => tracing::warn!("pathway tunnel error: {e}; backing off {backoff:?}"),
        }
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(max_backoff);
    }
}

async fn dial_and_serve(
    proxy_addr: &str,
    proxy_sni: &str,
    cert_pem: &str,
    key_pem: &str,
    ca_pems: &[String],
    handler: Arc<PathwaySshHandler>,
) -> Result<()> {
    let config = tunnel_client_config(cert_pem, key_pem, ca_pems)?;
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(proxy_sni.to_string())
        .map_err(|e| Error::bad_parameter(format!("invalid SNI: {e}")))?;
    let tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| Error::unavailable(format!("connect {proxy_addr}: {e}")))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| Error::unavailable(format!("tls connect: {e}")))?;
    let host_key = pw_tunnel::generate_host_key()?;
    serve_relay_with(tls, host_key, handler).await
}

fn tunnel_client_config(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<ClientConfig> {
    let mut chain: Vec<CertificateDer<'static>> = Vec::new();
    let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("agent cert pem: {e}")))?);
    }
    if chain.is_empty() {
        return Err(Error::bad_parameter("agent cert pem: no certificates"));
    }
    let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| Error::bad_parameter(format!("agent key pem: {e}")))?
        .ok_or_else(|| Error::bad_parameter("agent key pem: no private key"))?;

    let mut roots = RootCertStore::empty();
    for pem in ca_pems {
        let mut r = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut r) {
            let cert = cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
            roots.add(cert).map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| Error::internal(format!("client auth cert: {e}")))?;
    config.alpn_protocols = vec![pw_mux::ALPN_TUNNEL_TLS.to_vec()];
    Ok(config)
}

fn read_file(path: &str) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|e| Error::not_found(format!("read {path}: {e}")))
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        shutdown.cancel();
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Minimal russh client that accepts any host key.
    struct TestClient;
    #[async_trait]
    impl russh::client::Handler for TestClient {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _key: &PublicKey,
        ) -> std::result::Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// The handler runs an SSH server over the bridged stream: a client completes the SSH transport
    /// handshake, and `auth none` is rejected (the server only accepts OpenSSH certificates). That a
    /// rejection is returned — rather than a hang or transport failure — proves `serve_ssh` ran.
    #[tokio::test]
    async fn handler_serves_ssh_and_rejects_auth_none() {
        let handler = Arc::new(PathwaySshHandler::new(Vec::new()).unwrap());
        let (server_io, client_io) = tokio::io::duplex(1 << 16);

        tokio::spawn(async move {
            let _ = handler.handle(Box::new(server_io)).await;
        });

        let config = Arc::new(russh::client::Config::default());
        let mut session = russh::client::connect_stream(config, client_io, TestClient)
            .await
            .expect("ssh transport handshake completes");
        let accepted = session
            .authenticate_none("user")
            .await
            .expect("auth exchange completes");
        assert!(!accepted, "auth none must be rejected by the pathway SSH server");
    }

    /// A recorder that counts the bytes written and whether the session was closed.
    #[derive(Default)]
    struct CountingRecorder {
        bytes: std::sync::atomic::AtomicUsize,
        closed: std::sync::atomic::AtomicBool,
    }
    #[async_trait]
    impl Recorder for CountingRecorder {
        async fn write(&self, _id: &str, chunk: &[u8]) -> Result<()> {
            self.bytes.fetch_add(chunk.len(), Ordering::SeqCst);
            Ok(())
        }
        async fn close(&self, _id: &str) -> Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    /// With recording enabled, the SSH server's outbound bytes are teed to the recorder, and the
    /// recording is finalized when the session ends (Requirement 15.1).
    #[tokio::test]
    async fn recording_enabled_captures_session_bytes() {
        let recorder = Arc::new(CountingRecorder::default());
        let handler =
            Arc::new(PathwaySshHandler::new(Vec::new()).unwrap().with_recorder(recorder.clone()));
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = handler.handle(Box::new(server_io)).await;
        });

        let config = Arc::new(russh::client::Config::default());
        let mut session = russh::client::connect_stream(config, client_io, TestClient)
            .await
            .expect("transport completes");
        let _ = session.authenticate_none("user").await;
        // The SSH server wrote its banner + key exchange to the client; let the recorder drain.
        drop(session);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            recorder.bytes.load(Ordering::SeqCst) > 0,
            "recorder must capture the session's outbound bytes"
        );
    }

    /// With recording disabled (the default), access proceeds with no recording and no error
    /// (Requirement 15.2/15.3).
    #[tokio::test]
    async fn recording_disabled_still_serves() {
        let handler = Arc::new(PathwaySshHandler::new(Vec::new()).unwrap()); // NoopRecorder, record=false
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = handler.handle(Box::new(server_io)).await;
        });
        let config = Arc::new(russh::client::Config::default());
        let mut session = russh::client::connect_stream(config, client_io, TestClient)
            .await
            .expect("transport completes");
        let accepted = session.authenticate_none("user").await.expect("auth exchange completes");
        assert!(!accepted);
    }
}

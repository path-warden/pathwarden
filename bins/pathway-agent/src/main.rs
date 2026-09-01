//! `pathway-agent` — the in-VM access agent baked into a Pathway's guest image
//! (specs/pathways §3.11; Requirement 7, 15; specs/session-recording §3.4).
//!
//! On boot it reads its injected config (the delegated cert/key, the cluster CA, the proxy
//! address/SNI, the pathway id, and the SSH CA used to validate user certs), then dials *out* to the
//! proxy over `pathward-tunnel-tls`. Because its delegated certificate is routed to `pathway/<id>`,
//! the proxy keys its tunnel under that pathway. Each bridged user connection becomes an SSH session
//! served by [`pw_ssh::server::serve_ssh`], which validates the user's SSH certificate against the
//! cluster SSH CA. The guest exposes no inbound port.
//!
//! When recording is enabled, the agent captures each session **at the SSH handler level** (plaintext
//! output, not the encrypted transport) via [`pw_ssh::server::serve_ssh_recording`], forwarding the
//! frames to the proxy over a dedicated recording channel it opens on the same outbound tunnel; the
//! proxy terminates that channel into the cluster's durable recorder.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use clap::Parser;
use pw_errs::{Error, Result};
use pw_recording::ForwardingRecorder;
use pw_session::Recorder;
use pw_ssh::server::{parse_ssh_ca_pubkeys, serve_ssh, serve_ssh_recording};
use pw_tunnel::{serve_relay_with_aux, AuxChannelCb, ChannelHandler, RwStream};
use russh::keys::PublicKey;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "pathway-agent", about = "pathwarden in-VM access agent")]
struct Cli {
    /// Proxy address (host:port).
    #[arg(
        long,
        env = "PATHWAY_AGENT_PROXY_ADDR",
        default_value = "127.0.0.1:443"
    )]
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
    /// This pathway's identifier, recorded as the recording target.
    #[arg(long, env = "PATHWAY_AGENT_ID", default_value = "pathway")]
    id: String,
    /// Record interactive session transcripts, forwarding them to the proxy (Requirement 15).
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

    let handler = Arc::new(PathwaySshHandler::new(
        ssh_ca_pubkeys,
        cli.record,
        cli.id.clone(),
    )?);
    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    serve_loop(
        &cli.proxy_addr,
        &cli.proxy_sni,
        &cert_pem,
        &key_pem,
        &[ca_pem],
        handler,
        shutdown,
    )
    .await
}

/// A per-channel handler that serves the user's SSH session over the bridged stream, optionally
/// recording the session transcript at the SSH-handler level and forwarding frames to the proxy
/// through a [`ForwardingRecorder`] set once the recording channel is established (Requirement 15).
struct PathwaySshHandler {
    ca_pubkeys: Vec<PublicKey>,
    /// One stable in-guest SSH host key for the Pathway's lifetime, so the guest's host key does not
    /// change across reconnects (it is cloned per connection).
    host_key: russh::keys::PrivateKey,
    /// Whether recording is desired; when set, sessions use `serve_ssh_recording` once a recorder is
    /// available (Requirement 15.2).
    record: bool,
    /// This pathway's identifier, tagged onto recordings as the target.
    target: String,
    /// The forwarding recorder, installed when the recording channel is opened (per tunnel
    /// connection). `None` until then; sessions fall back to unrecorded serving.
    recorder: std::sync::Mutex<Option<Arc<dyn Recorder>>>,
}

impl PathwaySshHandler {
    fn new(ca_pubkeys: Vec<PublicKey>, record: bool, target: String) -> Result<Self> {
        Ok(PathwaySshHandler {
            ca_pubkeys,
            host_key: pw_tunnel::generate_host_key()?,
            record,
            target,
            recorder: std::sync::Mutex::new(None),
        })
    }

    /// Install the forwarding recorder over the recording channel `sink` (called once per tunnel
    /// connection when the aux channel opens).
    fn install_recorder(&self, sink: Box<dyn RwStream>) {
        let recorder: Arc<dyn Recorder> = Arc::new(ForwardingRecorder::new(sink));
        if let Ok(mut guard) = self.recorder.lock() {
            *guard = Some(recorder);
        }
    }

    /// The currently-installed recorder, if any.
    fn current_recorder(&self) -> Option<Arc<dyn Recorder>> {
        self.recorder.lock().ok().and_then(|g| g.clone())
    }
}

#[async_trait]
impl ChannelHandler for PathwaySshHandler {
    async fn handle(&self, stream: Box<dyn RwStream>) -> Result<()> {
        // Reuse the Pathway's stable host key (cloned per connection); the user's SSH certificate is
        // validated against the cluster SSH CA inside serve_ssh.
        let host_key = self.host_key.clone();
        match (self.record, self.current_recorder()) {
            (true, Some(recorder)) => {
                serve_ssh_recording(
                    stream,
                    host_key,
                    self.ca_pubkeys.clone(),
                    recorder,
                    self.target.clone(),
                )
                .await
            }
            // Recording desired but the channel is not up yet (or not desired): serve unrecorded.
            _ => serve_ssh(stream, host_key, self.ca_pubkeys.clone()).await,
        }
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
    // The shared reconnect primitive drives dial+backoff+shutdown (the `&str`s are borrowed for this
    // call; only the handler `Arc` is cloned per attempt).
    pw_tunnel::run_reconnecting(shutdown, pw_tunnel::Backoff::default(), || {
        dial_and_serve(
            proxy_addr,
            proxy_sni,
            cert_pem,
            key_pem,
            ca_pems,
            handler.clone(),
        )
    })
    .await;
    Ok(())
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
    // When recording, open one channel toward the proxy after auth and install the forwarding
    // recorder onto the handler so every subsequent bridged session records over it.
    let on_aux: Option<AuxChannelCb> = if handler.record {
        let h = handler.clone();
        Some(Box::new(move |sink: Box<dyn RwStream>| {
            h.install_recorder(sink)
        }))
    } else {
        None
    };
    serve_relay_with_aux(tls, host_key, handler, on_aux).await
}

fn tunnel_client_config(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<ClientConfig> {
    // The shared client-config builder (fail-closed on empty roots / missing key).
    pw_tls::client_config(
        ca_pems,
        Some((cert_pem, key_pem)),
        &[pw_mux::ALPN_TUNNEL_TLS],
    )
}

fn read_file(path: &str) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| Error::not_found(format!("read {path}: {e}")))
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
        let handler =
            Arc::new(PathwaySshHandler::new(Vec::new(), false, "pathway".into()).unwrap());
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
        assert!(
            !accepted.success(),
            "auth none must be rejected by the pathway SSH server"
        );
    }

    /// With recording desired but no recorder installed yet, the handler still serves the session
    /// (falls back to unrecorded), so a not-yet-established recording channel never blocks access.
    #[tokio::test]
    async fn record_without_installed_recorder_still_serves() {
        let handler = Arc::new(PathwaySshHandler::new(Vec::new(), true, "pathway".into()).unwrap());
        assert!(handler.current_recorder().is_none());
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = handler.handle(Box::new(server_io)).await;
        });
        let config = Arc::new(russh::client::Config::default());
        let mut session = russh::client::connect_stream(config, client_io, TestClient)
            .await
            .expect("transport completes");
        let accepted = session
            .authenticate_none("user")
            .await
            .expect("auth exchange completes");
        assert!(!accepted.success());
    }

    /// Installing a recorder over a sink makes it available to sessions.
    #[tokio::test]
    async fn install_recorder_makes_it_available() {
        let handler = PathwaySshHandler::new(Vec::new(), true, "pathway".into()).unwrap();
        assert!(handler.current_recorder().is_none());
        let (sink, _peer) = tokio::io::duplex(1 << 16);
        handler.install_recorder(Box::new(sink));
        assert!(handler.current_recorder().is_some());
    }
}

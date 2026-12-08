//! `pathway-agent` — the in-VM access agent baked into a Pathway's guest image.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]
mod bootstrap;


use clap::Parser;
use pw_authclient::TrustEnrollment;
use pw_ca::{CaType, TrustView};
use pw_errs::{Error, Result};
use pw_identity::forwarded::{ForwardedChannel, ForwardedHandler};
use pw_recording::ForwardingRecorder;
use pw_session::guard::SessionRuntime;
use pw_session::Recorder;
use pw_ssh::server::serve_ssh_session_with_parent;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "pathway-agent", about = "pathwarden in-VM access agent")]
struct Cli {
    #[arg(long, env = "PATHWAY_AGENT_RECORD", default_value_t = false)]
    record: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = pw_tls::install_crypto_provider() {
        eprintln!("pathway-agent failed: {error}");
        return ExitCode::FAILURE;
    }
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
    let loaded = bootstrap::load().await?;
    let identity = loaded.document.identity;
    let cert_pem = identity.cert_pem;
    let key_pem = zeroize::Zeroizing::new(identity.key_pem);
    let source = source_identity(&cert_pem)?;
    let state = Arc::new(Mutex::new(TrustState {
        enrollment: identity.trust,
        ssh_view: None,
        cluster: source.cluster.clone(),
    }));
    let config = Arc::new(AgentConfig {
        trust: state,
        record: cli.record,
        target: identity.pathway_id,
        host_key: pw_tunnel::generate_host_key()?,
        source_expires: source.not_after,
    });
    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());
    serve_loop(
        &identity.proxy_addr,
        &identity.proxy_sni,
        &cert_pem,
        &key_pem,
        config,
        shutdown,
    )
    .await
}

struct TrustState {
    enrollment: TrustEnrollment,
    ssh_view: Option<TrustView>,
    cluster: String,
}

#[derive(Clone)]
struct AgentConfig {
    trust: Arc<Mutex<TrustState>>,
    host_key: russh::keys::PrivateKey,
    record: bool,
    target: String,
    source_expires: SystemTime,
}

struct PathwaySshHandler {
    trust: Arc<Mutex<TrustState>>,
    host_key: russh::keys::PrivateKey,
    record: bool,
    target: String,
    runtime: Arc<SessionRuntime>,
    recorder: Mutex<Option<Arc<dyn Recorder>>>,
}

impl PathwaySshHandler {
    fn from_config(config: &AgentConfig) -> Self {
        Self {
            trust: config.trust.clone(),
            host_key: config.host_key.clone(),
            record: config.record,
            target: config.target.clone(),
            runtime: Arc::new(SessionRuntime::forwarded()),
            recorder: Mutex::new(None),
        }
    }
    async fn install_recorder(
        &self,
        stream: russh::ChannelStream<russh::client::Msg>,
    ) -> Result<()> {
        let recorder: Arc<dyn Recorder> = Arc::new(ForwardingRecorder::new(stream).await?);
        *self
            .recorder
            .lock()
            .map_err(|_| Error::internal("recording state poisoned"))? = Some(recorder);
        Ok(())
    }
    fn recorder(&self) -> Result<Arc<dyn Recorder>> {
        self.recorder
            .lock()
            .map_err(|_| Error::internal("recording state poisoned"))?
            .clone()
            .ok_or_else(|| Error::unavailable("recording channel unavailable"))
    }
}

impl ForwardedHandler for PathwaySshHandler {
    async fn handle(&self, channel: ForwardedChannel) -> Result<()> {
        let trust = {
            let guard = self
                .trust
                .lock()
                .map_err(|_| Error::internal("trust state poisoned"))?;
            guard
                .ssh_view
                .clone()
                .ok_or_else(|| Error::unavailable("SSH trust view unavailable"))?
        };
        trust.check(SystemTime::now())?;
        let runtime = self.runtime.clone();
        let host_key = self.host_key.clone();
        let target = self.target.clone();
        let recorder = if self.record {
            self.recorder()?
        } else {
            Arc::new(pw_session::NoopRecorder) as Arc<dyn Recorder>
        };
        pw_session::forwarded::serve(
            &self.runtime,
            channel,
            move |parent, stream, request| async move {
                if request.protocol != pw_session::forwarded::Protocol::Ssh
                    || request.app_assertion.is_some()
                {
                    return Err(Error::access_denied(
                        "SSH channel requires its protocol without an app assertion",
                    ));
                }
                serve_ssh_session_with_parent(
                    stream,
                    host_key,
                    &trust,
                    pw_ssh::server::SshSessionConfig::new(recorder, target, runtime.clone()),
                    parent,
                    pw_ssh::OsIdentityResolver::isolated_guest(),
                )
                .await
            },
        )
        .await
    }
    async fn shutdown(&self) -> Result<()> {
        self.runtime.shutdown().await
    }
}

async fn serve_loop(
    proxy_addr: &str,
    proxy_sni: &str,
    cert_pem: &str,
    key_pem: &str,
    config: Arc<AgentConfig>,
    shutdown: CancellationToken,
) -> Result<()> {
    pw_tunnel::run_reconnecting(shutdown.clone(), pw_lifecycle::RetryPolicy::relay(), || {
        dial_and_serve(
            proxy_addr,
            proxy_sni,
            cert_pem,
            key_pem,
            config.clone(),
            shutdown.clone(),
        )
    })
    .await
}

async fn dial_and_serve(
    proxy_addr: &str,
    proxy_sni: &str,
    cert_pem: &str,
    key_pem: &str,
    config: Arc<AgentConfig>,
    shutdown: CancellationToken,
) -> Result<()> {
    let (tls_view, ssh_view) = tokio::select! {
        _ = shutdown.cancelled() => return Ok(()),
        result = refresh_trust(&config.trust, proxy_addr, proxy_sni) => result?,
    };
    tls_view.check(SystemTime::now())?;
    ssh_view.check(SystemTime::now())?;
    let cutoff = tls_view
        .valid_until()
        .min(ssh_view.valid_until())
        .min(config.source_expires);
    let remaining = cutoff
        .duration_since(SystemTime::now())
        .map_err(|_| Error::unauthenticated("agent source or trust expired"))?;
    let deadline = tokio::time::Instant::now()
        .checked_add(remaining)
        .ok_or_else(|| Error::unauthenticated("agent deadline exceeds clock range"))?;
    let lifetime = async {
        let expired = tokio::time::sleep_until(deadline);
        tokio::pin!(expired);
        let mut clock = tokio::time::interval(std::time::Duration::from_millis(100));
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = &mut expired => return Ok(()),
                _ = clock.tick() => {
                    let now = SystemTime::now();
                    tls_view.check(now)?;
                    ssh_view.check(now)?;
                    if now >= config.source_expires {
                        return Err(Error::unauthenticated("agent source expired"));
                    }
                }
            }
        }
    };
    tokio::pin!(lifetime);
    let roots = tls_view.public_keys();
    let connector = TlsConnector::from(Arc::new(tunnel_client_config(cert_pem, key_pem, roots)?));
    let server_name = ServerName::try_from(proxy_sni.to_string())
        .map_err(|e| Error::bad_parameter(format!("invalid SNI: {e}")))?;
    let handler = Arc::new(PathwaySshHandler::from_config(&config));
    let establish = async {
        let tcp = TcpStream::connect(proxy_addr)
            .await
            .map_err(|e| Error::unavailable(format!("connect {proxy_addr}: {e}")))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(pw_tls::transport_error)?;
        pw_identity::forwarded::establish(
            tls,
            pw_tunnel::generate_host_key()?,
            roots,
            handler.clone(),
        )
        .await
    };
    let mut session = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return Ok(()),
        result = &mut lifetime => return result,
        result = establish => result?,
    };
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(60));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    refresh.tick().await;
    if handler.record {
        let auxiliary = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(None),
            result = &mut lifetime => result.map(|()| None),
            result = session.auxiliary_channel() => result.map(Some),
        };
        match auxiliary {
            Ok(Some(aux)) => {
                let installed = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return session.close().await,
                    result = &mut lifetime => return result.and(session.close().await),
                    result = handler.install_recorder(aux) => result,
                };
                if let Err(error) = installed {
                    return Err::<(), Error>(error).and(session.close().await);
                }
            }
            Ok(None) => return session.close().await,
            Err(error) => return Err::<(), Error>(error).and(session.close().await),
        }
    }
    let result = {
        let closed = session.wait_closed();
        tokio::pin!(closed);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break Ok(()),
                result = &mut lifetime => break result,
                result = &mut closed => break result,
                _ = refresh.tick() => {
                    let refreshed = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break Ok(()),
                        result = &mut lifetime => break result,
                        result = &mut closed => break result,
                        result = refresh_trust(&config.trust, proxy_addr, proxy_sni) => result,
                    };
                    if let Err(error) = refreshed {
                        break Err(error);
                    }
                }
            }
        }
    };
    let closed = session.close().await;
    result.and(closed)
}

async fn refresh_trust(
    state: &Arc<Mutex<TrustState>>,
    proxy_addr: &str,
    proxy_sni: &str,
) -> Result<(TrustView, TrustView)> {
    let (mut enrollment, cluster) = {
        let guard = state
            .lock()
            .map_err(|_| Error::internal("trust state poisoned"))?;
        (guard.enrollment.clone(), guard.cluster.clone())
    };
    let recovery = enrollment.recovery_client(proxy_addr, &cluster)?
        .with_server_name(proxy_sni)?;
    let tls = recovery.trust_view(CaType::Tls).await?;
    let ssh = recovery.trust_view(CaType::Ssh).await?;
    enrollment.install_view(tls)?;
    let tls = enrollment.live_view(&cluster, SystemTime::now())?;
    {
        let mut guard = state
            .lock()
            .map_err(|_| Error::internal("trust state poisoned"))?;
        guard.enrollment = enrollment;
        guard.ssh_view = Some(ssh.clone());
    }
    recovery.acknowledge(&tls).await?;
    recovery.acknowledge(&ssh).await?;
    Ok((tls, ssh))
}

fn tunnel_client_config(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<ClientConfig> {
    pw_tls::client_config(
        ca_pems,
        Some((cert_pem, key_pem)),
        &[pw_mux::ALPN_TUNNEL_TLS],
    )
}

fn source_identity(cert_pem: &str) -> Result<pw_identity::CertIdentity> {
    let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
    let mut certs = rustls_pemfile::certs(&mut reader);
    let cert = certs
        .next()
        .ok_or_else(|| Error::bad_parameter("source certificate is empty"))?
        .map_err(|e| Error::bad_parameter(format!("source certificate: {e}")))?;
    pw_identity::parse_cert_der(cert.as_ref())
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        shutdown.cancel();
    });
}

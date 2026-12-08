//! `connector` — the pathwarden machine/workload identity agent (Requirement 7).
//!
//! Joins once (or restores persisted credentials), then renews the existing bot identity and
//! publishes scoped application credentials. Signed finite trust is refreshed through independently
//! enrolled recovery transport; expired authority never falls back to static roots or token rejoin.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_connector::applications::ApplicationTarget;
use pw_connector::identity::IdentityClient;
use pw_connector::supervisor::{
    validate_initial_bot_credentials, CredentialPublisher, CredentialSupervisor,
    CredentialSupervisorConfig, ForwardBinding, HealthPublisher, RenewalPolicy, SupervisorExit,
};
use pw_connector::{CredentialStore, StartupAction};
use pw_errs::{Error, Result};
use pw_lifecycle::{ConnectionState, CredentialState, LifecycleStatus, ReadinessReason};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;

mod config;
use config::{load_connector_config, resolve_connector, ConnectorConfig, ConnectorOverrides};

#[derive(Parser)]
#[command(name = "connector", about = "pathwarden machine identity agent")]
struct Cli {
    /// Path to a YAML config file (the source of truth; CLI flags below override individual fields).
    #[arg(long)]
    config: Option<String>,
    /// Proxy address (host:port). Overrides config `proxy_addr`.
    #[arg(long)]
    proxy_addr: Option<String>,
    /// Root CA PEM file used to verify the proxy before enrollment.
    #[arg(long, env = "PATHWARD_ROOT_CA")]
    ca: Option<String>,
    /// Join token (secret — never read from the config file).
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: String,
    /// Bot identity to join as. Overrides config `bot_name`.
    #[arg(long)]
    bot_name: Option<String>,
    /// Directory to write credentials into. Overrides config `destination_dir`.
    #[arg(long)]
    dest_dir: Option<String>,
    /// App to serve, as `name:role1,role2` (repeatable). Any given replace config `apps`.
    #[arg(long = "app")]
    apps: Vec<String>,
    /// Renewal interval in seconds. Overrides config `renew_secs`.
    #[arg(long)]
    renew_secs: Option<u64>,
    /// Keep unaffected application sessions available while another application retries.
    #[arg(long, action = clap::ArgAction::Set)]
    resilient_sessions: Option<bool>,
    /// Local forward as `app=host:port` (repeatable). Binds a local plain-TCP listener and bridges
    /// each connection through the cluster (proxy-app) using that app's issued certificate, so a
    /// service in front of the connector reaches the relay-hosted resource with no TLS awareness.
    /// Any given replace config `forwards`.
    #[arg(long = "forward")]
    forwards: Vec<String>,
    /// SNI to present to the proxy on the forward path. Overrides config `proxy_sni`.
    #[arg(long)]
    proxy_sni: Option<String>,
    /// Run a single join+save then exit (for testing).
    #[arg(long, default_value_t = false)]
    once: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = pw_tls::install_crypto_provider() {
        eprintln!("error: {error}");
        return ExitCode::FAILURE;
    }
    if let Err(error) = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init()
    {
        eprintln!("connector logging initialization failed: {error}");
        return ExitCode::FAILURE;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("connector failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let file = match &cli.config {
        Some(path) => load_connector_config(path)?,
        None => ConnectorConfig::default(),
    };
    let cfg = resolve_connector(
        file,
        ConnectorOverrides {
            proxy_addr: cli.proxy_addr,
            proxy_sni: cli.proxy_sni,
            ca_pem: cli.ca,
            bot_name: cli.bot_name,
            dest_dir: cli.dest_dir,
            renew_secs: cli.renew_secs,
            resilient_sessions: cli.resilient_sessions,
            apps: cli.apps,
            forwards: cli.forwards,
        },
    )?;

    let ca_pem = std::fs::read_to_string(&cfg.ca_pem)
        .map_err(|e| Error::not_found(format!("read CA {}: {e}", cfg.ca_pem)))?;
    let identity = IdentityClient::new(&cfg.proxy_addr, ca_pem);
    let store = CredentialStore::new(&cfg.dest_dir);
    let token_hash = hex_sha256(&cli.token);
    let credentials = match store.startup_action(&token_hash, SystemTime::now())? {
        StartupAction::Join => {
            tracing::info!(bot = %cfg.bot_name, "joining");
            let joined = identity.join(&cli.token, &cfg.bot_name).await?;
            validate_initial_bot_credentials(&joined, &cfg.bot_name, SystemTime::now())?;
            store.save(&joined)?;
            joined
        }
        StartupAction::Renew(existing) => {
            tracing::info!(bot = %cfg.bot_name, "loaded existing credentials");
            *existing
        }
    };

    let applications = cfg
        .apps
        .iter()
        .map(|(name, roles)| ApplicationTarget {
            name: name.clone(),
            roles: roles.clone(),
            output_dir: PathBuf::from(&cfg.dest_dir).join(name),
        })
        .collect();
    let forwards = cfg
        .forwards
        .iter()
        .map(|(application, listen_addr)| ForwardBinding {
            application: application.clone(),
            listen_addr: listen_addr.clone(),
            proxy_addr: cfg.proxy_addr.clone(),
            proxy_sni: cfg.proxy_sni.clone(),
        })
        .collect();
    let supervisor_config = CredentialSupervisorConfig {
        bot_name: cfg.bot_name,
        applications,
        forwards,
        renewal: RenewalPolicy::new(
            Duration::from_secs(cfg.renew_secs),
            Duration::from_secs(300),
        )?,
        resilient_sessions: cfg.resilient_sessions,
        exit_after_initialization: cli.once,
    };
    let initial_status = LifecycleStatus::new(
        ConnectionState::Starting,
        CredentialState::Valid,
        ReadinessReason::Starting,
    );
    let (health, mut status) = HealthPublisher::channel(initial_status);

    let shutdown = CancellationToken::new();
    let signal_shutdown = shutdown.clone();
    let signal = async move {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(
                    |error| Error::internal(format!("failed to install SIGTERM handler: {error}")),
                )?;
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| Error::internal(format!("failed to monitor shutdown signal: {error}")))?;
                }
                result = term.recv() => {
                    result.ok_or_else(|| Error::internal("SIGTERM handler stopped unexpectedly"))?;
                }
                _ = signal_shutdown.cancelled() => return Ok(()),
            }
            signal_shutdown.cancel();
            Ok(())
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| Error::internal(format!("failed to monitor shutdown signal: {error}")))?;
                    signal_shutdown.cancel();
                    Ok(())
                }
                _ = signal_shutdown.cancelled() => Ok(()),
            }
        }
    };

    let supervisor = CredentialSupervisor::new(
        supervisor_config,
        store,
        CredentialPublisher::new(credentials),
        health,
    );
    let running = supervisor.run(identity, shutdown.clone());
    tokio::pin!(running, signal);
    let mut status_open = true;
    let mut signal_result = Ok(());
    let supervisor_result = loop {
        tokio::select! {
            biased;
            result = &mut running => break result,
            result = &mut signal => {
                signal_result = result;
                shutdown.cancel();
                break (&mut running).await;
            }
            changed = status.changed(), if status_open => {
                status_open = changed.is_ok();
                if status_open {
                    let snapshot = *status.borrow_and_update();
                    tracing::info!(
                        connection = snapshot.connection_state().as_label(),
                        credential = snapshot.credential_state().as_label(),
                        readiness = snapshot.readiness_reason().as_label(),
                        "connector lifecycle changed"
                    );
                }
            }
        }
    };
    shutdown.cancel();
    signal_result?;
    match supervisor_result? {
        SupervisorExit::Shutdown => Ok(()),
        SupervisorExit::RetryExhausted {
            operation,
            attempts,
        } => Err(Error::unavailable(format!(
            "{operation:?} exhausted after {attempts} attempts"
        ))),
        SupervisorExit::PermanentFailure { operation, failure } => Err(Error::access_denied(
            format!("{operation:?} terminated: {failure:?}"),
        )),
    }
}

fn hex_sha256(s: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    hex::encode(digest.as_ref())
}

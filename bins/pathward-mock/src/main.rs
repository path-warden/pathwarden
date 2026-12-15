//! `pathward-mock` CLI — runs the mock in one of two roles. See [`pw_mock`] for the model.
//!
//!   pathward-mock respond  --bind 0.0.0.0:9000 --bind 0.0.0.0:9001 [--health 0.0.0.0:8080]
//!   pathward-mock initiate --target echo=connector:9100 [--interval-ms 1000] [--payload ...]
//!
//! Either subcommand may instead (or additionally) take `--config <file.yaml>`; explicit CLI flags
//! override values from the file.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use pw_errs::{Error, Result};
use pw_mock::{
    bind_all, bind_http_control, bind_http_responder, execute_http_initiator, load_file_config,
    parse_target, run_initiate, serve_echo, serve_health, serve_http_responder,
    serve_initiator_control, serve_responder_control, FileConfig, HttpInitiatorConfig,
    InitiateConfig, InitiatorResultStore, Metrics, ObservationStore, Target,
};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "pathward-mock",
    about = "pathwarden mock traffic service (responder / initiator)"
)]
struct Cli {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Relay side: bind host:ports and echo all received bytes.
    Respond {
        /// Address to bind and echo on (repeatable). Overrides config `binds`.
        #[arg(long = "bind")]
        binds: Vec<String>,
        /// Optional HTTP health+metrics endpoint address.
        #[arg(long)]
        health: Option<String>,
        /// YAML config file (CLI flags override its values).
        #[arg(long)]
        config: Option<String>,
    },
    /// Relay side: accept one correlated HTTP request per correlation identifier.
    HttpRespond {
        /// Loopback address for tunneled target traffic.
        #[arg(long, default_value = "127.0.0.1:9000")]
        bind: String,
        /// Loopback health and observation API address.
        #[arg(long, default_value = "127.0.0.1:8080")]
        control: String,
    },
    /// Connector side: send exactly one correlated HTTP request.
    HttpInitiate {
        /// Connector loopback forward address.
        #[arg(long, default_value = "127.0.0.1:9100")]
        target: String,
        /// Unique request and response correlation identifier.
        #[arg(long)]
        correlation: String,
        /// Request body whose SHA-256 digest must be returned.
        #[arg(long, default_value = "pathwarden-integration")]
        body: String,
        /// Maximum connector readiness wait.
        #[arg(long, default_value_t = 60_000)]
        connect_timeout_ms: u64,
        /// Maximum wait for the response after writing once.
        #[arg(long, default_value_t = 30_000)]
        response_timeout_ms: u64,
        /// Loopback health and terminal-result API address.
        #[arg(long, default_value = "127.0.0.1:8080")]
        control: String,
    },
    /// Connector side: open plain-TCP connections to targets and sustain echo round trips.
    Initiate {
        /// Target as `name=host:port` (repeatable). Overrides config `targets`.
        #[arg(long = "target")]
        targets: Vec<String>,
        /// Delay between round trips on a connection, milliseconds.
        #[arg(long)]
        interval_ms: Option<u64>,
        /// Reply read timeout, milliseconds.
        #[arg(long)]
        read_timeout_ms: Option<u64>,
        /// Payload to send each cycle.
        #[arg(long)]
        payload: Option<String>,
        /// Optional HTTP health+metrics endpoint address.
        #[arg(long)]
        health: Option<String>,
        /// YAML config file (CLI flags override its values).
        #[arg(long)]
        config: Option<String>,
    },
}

const DEFAULT_INTERVAL_MS: u64 = 1000;
const DEFAULT_READ_TIMEOUT_MS: u64 = 5000;
const DEFAULT_PAYLOAD: &str = "pathwarden-mock-traffic";

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init()
    {
        eprintln!("pathward-mock logging initialization failed: {error}");
        return ExitCode::FAILURE;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("pathward-mock failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());
    let metrics = Arc::new(Metrics::default());

    match cli.role {
        Role::Respond {
            binds,
            health,
            config,
        } => {
            let file = load_optional(config.as_deref())?;
            let binds = if binds.is_empty() {
                file.binds.clone()
            } else {
                binds
            };
            let health = health.or(file.health_addr);
            maybe_health(health, "respond", &metrics, &shutdown);
            let listeners = bind_all(&binds).await?;
            for l in &listeners {
                match l.local_addr() {
                    Ok(addr) => tracing::info!(%addr, "responder echoing"),
                    Err(error) => tracing::warn!("unable to inspect responder address: {error}"),
                }
            }
            serve_echo(listeners, metrics.clone(), shutdown.clone()).await
        }
        Role::HttpRespond { bind, control } => {
            let listener = bind_http_responder(&bind).await?;
            let control_listener = bind_http_control(&control).await?;
            let local_addr = listener
                .local_addr()
                .map_err(|error| Error::unavailable(format!("inspect HTTP responder: {error}")))?;
            tracing::info!(%local_addr, %control, "correlated HTTP responder listening");
            let observations = Arc::new(ObservationStore::default());
            let control_observations = observations.clone();
            let control_shutdown = shutdown.clone();
            tokio::spawn(async move {
                if let Err(error) = serve_responder_control(
                    control_listener,
                    control_observations,
                    control_shutdown,
                )
                .await
                {
                    tracing::error!("HTTP responder control endpoint failed: {error}");
                }
            });
            serve_http_responder(listener, observations, shutdown.clone()).await
        }
        Role::HttpInitiate {
            target,
            correlation,
            body,
            connect_timeout_ms,
            response_timeout_ms,
            control,
        } => {
            let control_listener = bind_http_control(&control).await?;
            let results = Arc::new(InitiatorResultStore::default());
            let control_results = results.clone();
            let control_shutdown = shutdown.clone();
            tokio::spawn(async move {
                if let Err(error) =
                    serve_initiator_control(control_listener, control_results, control_shutdown)
                        .await
                {
                    tracing::error!("HTTP initiator control endpoint failed: {error}");
                }
            });
            let result = execute_http_initiator(&HttpInitiatorConfig {
                target_addr: target,
                correlation_id: correlation,
                body: body.into_bytes(),
                connect_timeout: Duration::from_millis(connect_timeout_ms),
                response_timeout: Duration::from_millis(response_timeout_ms),
            })
            .await?;
            let encoded = serde_json::to_string(&result)
                .map_err(|error| Error::unavailable(format!("encode HTTP result: {error}")))?;
            tracing::info!(result = %encoded, "HTTP initiator reached terminal state");
            results.set_terminal(result).await?;
            shutdown.cancelled().await;
            Ok(())
        }
        Role::Initiate {
            targets,
            interval_ms,
            read_timeout_ms,
            payload,
            health,
            config,
        } => {
            let file = load_optional(config.as_deref())?;
            let targets = resolve_targets(targets, &file)?;
            let payload = payload
                .or(file.payload)
                .unwrap_or_else(|| DEFAULT_PAYLOAD.to_string());
            let interval = Duration::from_millis(
                interval_ms
                    .or(file.interval_ms)
                    .unwrap_or(DEFAULT_INTERVAL_MS),
            );
            let read_timeout = Duration::from_millis(
                read_timeout_ms
                    .or(file.read_timeout_ms)
                    .unwrap_or(DEFAULT_READ_TIMEOUT_MS),
            );
            let health = health.or(file.health_addr);
            maybe_health(health, "initiate", &metrics, &shutdown);
            tracing::info!(targets = targets.len(), "initiator starting");
            run_initiate(
                InitiateConfig {
                    targets,
                    payload: payload.into_bytes(),
                    interval,
                    read_timeout,
                },
                metrics.clone(),
                shutdown.clone(),
            )
            .await
        }
    }
}

/// Load a config file if a path was given, else an empty config.
fn load_optional(path: Option<&str>) -> Result<FileConfig> {
    match path {
        Some(p) => load_file_config(p),
        None => Ok(FileConfig::default()),
    }
}

/// CLI `--target` specs take precedence; otherwise use the config file's `targets`.
fn resolve_targets(cli_targets: Vec<String>, file: &FileConfig) -> Result<Vec<Target>> {
    if !cli_targets.is_empty() {
        return cli_targets.iter().map(|s| parse_target(s)).collect();
    }
    if file.targets.is_empty() {
        return Err(Error::bad_parameter(
            "initiator requires at least one --target or config targets entry",
        ));
    }
    Ok(file
        .targets
        .iter()
        .map(|t| Target {
            name: t.name.clone(),
            addr: t.addr.clone(),
        })
        .collect())
}

/// Spawn the health endpoint when an address is configured.
fn maybe_health(
    addr: Option<String>,
    role: &str,
    metrics: &Arc<Metrics>,
    shutdown: &CancellationToken,
) {
    if let Some(addr) = addr {
        let (role, metrics, shutdown) = (role.to_string(), metrics.clone(), shutdown.clone());
        tokio::spawn(async move {
            if let Err(e) = serve_health(addr, role, metrics, shutdown).await {
                tracing::warn!("health endpoint failed: {e}");
            }
        });
    }
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        // Kubernetes terminates pods with SIGTERM; handle it so the mock drains cleanly on shutdown.
        #[cfg(unix)]
        {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!("failed to install SIGTERM handler: {e}");
                        if let Err(error) = ctrl_c.await {
                            tracing::error!("failed to monitor Ctrl-C signal: {error}");
                        }
                        shutdown.cancel();
                        return;
                    }
                };
            tokio::select! {
                result = ctrl_c => {
                    if let Err(error) = result {
                        tracing::error!("failed to monitor Ctrl-C signal: {error}");
                    }
                }
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            if let Err(error) = ctrl_c.await {
                tracing::error!("failed to monitor Ctrl-C signal: {error}");
            }
        }
        tracing::info!("shutdown signal received");
        shutdown.cancel();
    });
}

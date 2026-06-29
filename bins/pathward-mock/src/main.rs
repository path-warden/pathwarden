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
    bind_all, load_file_config, parse_target, run_initiate, serve_echo, serve_health, FileConfig,
    InitiateConfig, Metrics, Target,
};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "pathward-mock", about = "pathwarden mock traffic service (responder / initiator)")]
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
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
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
        Role::Respond { binds, health, config } => {
            let file = load_optional(config.as_deref())?;
            let binds = if binds.is_empty() { file.binds.clone() } else { binds };
            let health = health.or(file.health_addr);
            maybe_health(health, "respond", &metrics, &shutdown);
            let listeners = bind_all(&binds).await?;
            for l in &listeners {
                if let Ok(a) = l.local_addr() {
                    tracing::info!(addr = %a, "responder echoing");
                }
            }
            serve_echo(listeners, metrics.clone(), shutdown.clone()).await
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
                interval_ms.or(file.interval_ms).unwrap_or(DEFAULT_INTERVAL_MS),
            );
            let read_timeout = Duration::from_millis(
                read_timeout_ms.or(file.read_timeout_ms).unwrap_or(DEFAULT_READ_TIMEOUT_MS),
            );
            let health = health.or(file.health_addr);
            maybe_health(health, "initiate", &metrics, &shutdown);
            tracing::info!(targets = targets.len(), "initiator starting");
            run_initiate(
                InitiateConfig { targets, payload: payload.into_bytes(), interval, read_timeout },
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
        .map(|t| Target { name: t.name.clone(), addr: t.addr.clone() })
        .collect())
}

/// Spawn the health endpoint when an address is configured.
fn maybe_health(addr: Option<String>, role: &str, metrics: &Arc<Metrics>, shutdown: &CancellationToken) {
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
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        // Kubernetes terminates pods with SIGTERM; handle it so the mock drains cleanly on shutdown.
        #[cfg(unix)]
        {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!("failed to install SIGTERM handler: {e}");
                        ctrl_c.await;
                        shutdown.cancel();
                        return;
                    }
                };
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            ctrl_c.await;
        }
        tracing::info!("shutdown signal received");
        shutdown.cancel();
    });
}

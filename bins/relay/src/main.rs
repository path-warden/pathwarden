//! `relay` — the pathwarden reverse-tunnel relay agent (Requirement 10, 13).
//!
//! Joins the cluster through the proxy's `pathward-auth` path to obtain a relay certificate, then
//! runs the reverse SSH tunnel ([`pw_app::relay::run_relay`]), advertising the configured app and
//! bridging proxied connections to its upstream.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_app::relay::run_relay;
use pw_app::{AppSpec, TcpPort};
use pw_authclient::Client;
use pw_errs::{Error, Result};
use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

mod config;
use config::{load_relay_config, resolve_relay, RelayConfig, RelayOverrides};

#[derive(Parser)]
#[command(name = "relay", about = "pathwarden reverse-tunnel relay")]
struct Cli {
    /// Path to a YAML config file (the source of truth; CLI flags below override individual fields).
    #[arg(long)]
    config: Option<String>,
    /// Proxy address (host:port) — the single connection point. Overrides config `proxy_addr`.
    #[arg(long)]
    proxy_addr: Option<String>,
    /// SNI / hostname to present to the proxy (must match its server cert). Overrides `proxy_sni`.
    #[arg(long)]
    proxy_sni: Option<String>,
    /// Join token (secret — never read from the config file).
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: String,
    /// Node name to register as. Overrides config `node_name`.
    #[arg(long)]
    node_name: Option<String>,
    /// Single application name to serve (with --app-uri, replaces config `apps`).
    #[arg(long)]
    app_name: Option<String>,
    /// Upstream URI for --app-name, e.g. tcp://127.0.0.1:8080.
    #[arg(long)]
    app_uri: Option<String>,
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
            tracing::error!("relay failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    // Resolve effective settings: CLI flags override the config file, which overrides defaults.
    let file = match &cli.config {
        Some(p) => load_relay_config(p)?,
        None => RelayConfig::default(),
    };
    let cfg = resolve_relay(
        file,
        RelayOverrides {
            proxy_addr: cli.proxy_addr,
            proxy_sni: cli.proxy_sni,
            node_name: cli.node_name,
            app_name: cli.app_name,
            app_uri: cli.app_uri,
        },
    )?;

    // Bootstrap: fetch the cluster CA, then join to obtain the relay certificate.
    let client = Arc::new(Client::new(&cfg.proxy_addr, None, None)?);
    let ca_resp = client
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await?
        .into_result()?;
    let ca_json: serde_json::Value = serde_json::from_slice(&ca_resp)
        .map_err(|e| Error::internal(format!("ca certs decode: {e}")))?;
    let ca_pems = string_array(&ca_json, "certs")?;
    // Pin ALL currently-active CA certs, not just the first, so the client still trusts a proxy
    // presenting a cert signed by any active key during a CA-rotation grace period (Requirement 10.2).
    if !ca_pems.is_empty() {
        client.set_ca(ca_pems.join("\n").as_bytes())?;
    }

    let join_body = serde_json::to_vec(&serde_json::json!({
        "token": cli.token,
        "node_name": cfg.node_name,
    }))
    .map_err(|e| Error::internal(format!("join body: {e}")))?;
    let join_resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/join",
            &join_body,
            &[("content-type", "application/json")],
        )
        .await?
        .into_result()?;
    let join: serde_json::Value = serde_json::from_slice(&join_resp)
        .map_err(|e| Error::internal(format!("join decode: {e}")))?;
    let cert_pem = string_field(&join, "cert_pem")?;
    let key_pem = string_field(&join, "key_pem")?;
    let ca_cert_pem = string_field(&join, "ca_cert_pem")?;

    tracing::info!(node = %cfg.node_name, apps = cfg.apps.len(), "relay joined; opening tunnel");

    let mut apps = BTreeMap::new();
    for a in &cfg.apps {
        apps.insert(
            a.name.clone(),
            AppSpec {
                uri: a.uri.clone(),
                // A relay config lists single ports; each maps to a single-port TcpPort.
                tcp_ports: a
                    .tcp_ports
                    .iter()
                    .map(|p| TcpPort { port: *p, end_port: 0 })
                    .collect(),
            },
        );
    }

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    // Register every app in inventory and heartbeat at half the TTL.
    let heartbeat_apps: Vec<(String, String)> =
        cfg.apps.iter().map(|a| (a.name.clone(), a.uri.clone())).collect();
    spawn_heartbeat(client.clone(), heartbeat_apps, shutdown.clone());

    // Maintain one reverse tunnel per configured proxy instance (connect-to-every-instance,
    // Requirement 7.5): a user connection landing on any instance can then reach this relay locally.
    // Each tunnel runs its own reconnect loop; all share the shutdown token.
    tracing::info!(instances = cfg.proxy_addrs.len(), "opening a tunnel to each proxy instance");
    let mut handles = Vec::with_capacity(cfg.proxy_addrs.len());
    for addr in cfg.proxy_addrs {
        let sni = cfg.proxy_sni.clone();
        let (cert, key, ca) = (cert_pem.clone(), key_pem.clone(), vec![ca_cert_pem.clone()]);
        let apps = apps.clone();
        let sd = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = run_relay(addr.clone(), sni, cert, key, ca, apps, sd).await {
                tracing::warn!(proxy = %addr, "relay tunnel ended: {e}");
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    Ok(())
}

fn string_field(v: &serde_json::Value, key: &str) -> Result<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::internal(format!("missing field: {key}")))
}

fn string_array(v: &serde_json::Value, key: &str) -> Result<Vec<String>> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .ok_or_else(|| Error::internal(format!("missing array: {key}")))
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        shutdown.cancel();
    });
}

const INVENTORY_TTL_SECS: u64 = 600;

/// Register every app in inventory and re-register all of them at half the TTL until shutdown.
fn spawn_heartbeat(
    client: Arc<Client>,
    apps: Vec<(String, String)>,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            for (app_name, app_uri) in &apps {
                let path = format!("/auth/v1/resources/app/default/{app_name}");
                let body = serde_json::to_vec(&serde_json::json!({
                    "addr": app_uri,
                    "ttl_secs": INVENTORY_TTL_SECS,
                }))
                .unwrap_or_default();
                match client
                    .do_with_headers(
                        http::Method::PUT,
                        &path,
                        &body,
                        &[("content-type", "application/json")],
                    )
                    .await
                {
                    Ok(_) => tracing::debug!(app = %app_name, "inventory heartbeat"),
                    Err(e) => tracing::warn!(app = %app_name, "inventory heartbeat failed: {e}"),
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(INVENTORY_TTL_SECS / 2)) => {}
            }
        }
    });
}

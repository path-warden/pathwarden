//! `connector` — the pathwarden machine/workload identity agent (Requirement 7).
//!
//! Joins (or loads existing credentials), writes short-lived credentials to a destination directory,
//! and refreshes them on an interval by **re-joining** (so the cluster's bot record / last-seen state
//! stays current), falling back to a plain credential renewal if a re-join momentarily fails. Composes
//! the tested credential store ([`pw_connector`]) with the auth API over the proxy's `pathward-auth`
//! path.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_authclient::Client;
use pw_connector::{forward, CredentialStore, Credentials, StartupAction};
use pw_errs::{Error, Result};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

mod config;
use config::{
    load_connector_config, resolve_connector, ConnectorConfig, ConnectorOverrides,
    ResolvedConnector,
};

#[derive(Parser)]
#[command(name = "connector", about = "pathwarden machine identity agent")]
struct Cli {
    /// Path to a YAML config file (the source of truth; CLI flags below override individual fields).
    #[arg(long)]
    config: Option<String>,
    /// Proxy address (host:port). Overrides config `proxy_addr`.
    #[arg(long)]
    proxy_addr: Option<String>,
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

    // Resolve effective settings: CLI flags override the config file, which overrides defaults.
    let file = match &cli.config {
        Some(p) => load_connector_config(p)?,
        None => ConnectorConfig::default(),
    };
    let cfg = resolve_connector(
        file,
        ConnectorOverrides {
            proxy_addr: cli.proxy_addr,
            proxy_sni: cli.proxy_sni,
            bot_name: cli.bot_name,
            dest_dir: cli.dest_dir,
            renew_secs: cli.renew_secs,
            apps: cli.apps,
            forwards: cli.forwards,
        },
    )?;

    let client = bootstrap(&cfg.proxy_addr).await?;
    let store = CredentialStore::new(&cfg.dest_dir);
    let token_hash = hex_sha256(&cli.token);

    let mut creds = match store.startup_action(&token_hash, SystemTime::now())? {
        StartupAction::Join => {
            tracing::info!(bot = %cfg.bot_name, "joining");
            join(&client, &cli.token, &cfg.bot_name).await?
        }
        StartupAction::Renew(existing) => {
            tracing::info!(bot = %cfg.bot_name, "renewing existing credentials");
            match renew(&cfg.proxy_addr, &existing).await {
                Ok(renewed) => renewed,
                Err(error) => {
                    tracing::warn!("initial credential renewal failed; retaining current credentials: {error}");
                    existing
                }
            }
        }
    };
    store.save(&creds)?;
    tracing::info!(dir = %cfg.dest_dir, "credentials written");

    // Issue per-app impersonated + app certificates (multi-app output).
    issue_app_credentials(&cfg.proxy_addr, &creds, &cfg).await;

    if cli.once {
        return Ok(());
    }

    let shutdown = CancellationToken::new();
    {
        let sd = shutdown.clone();
        tokio::spawn(async move {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!("failed to monitor shutdown signal: {error}");
            }
            sd.cancel();
        });
    }

    // Bring up any configured local-forward listeners. They reload the (renewing) app credentials
    // per connection, so they keep working across renewals without being restarted.
    spawn_forwards(&cfg, shutdown.clone());

    let interval = Duration::from_secs(cfg.renew_secs);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(interval) => {}
        }
        // Renew-first (cert-based) so the bot's generation counter advances on every interval and a
        // cloned credential renewed elsewhere is detectable (teleport-parity-hardening Req 1.5).
        // Re-join is the fallback for bootstrap or an unrecoverable renewal error (it also refreshes
        // the bot's last-seen state). A lock — a generation mismatch or an explicit revocation —
        // means this credential is compromised: exit fatally rather than loop on stale creds
        // (matches tbot's fatal-failure posture). The forward listeners reload creds per connection,
        // so a refreshed credential is picked up without restarting them.
        let refreshed = match renew(&cfg.proxy_addr, &creds).await {
            Ok(new) => Some(("renewed", new)),
            Err(e) if is_bot_locked(&e) => {
                tracing::error!(
                    "renewal denied — bot is locked (credential generation mismatch or revoked); exiting"
                );
                return Err(e);
            }
            Err(e) => {
                tracing::warn!("renew failed ({e}); falling back to re-join");
                match join(&client, &cli.token, &cfg.bot_name).await {
                    Ok(new) => Some(("re-joined", new)),
                    Err(e2) => {
                        tracing::warn!("re-join failed: {e2}");
                        None
                    }
                }
            }
        };
        if let Some((how, new)) = refreshed {
            creds = new;
            if let Err(e) = store.save(&creds) {
                tracing::error!("save after {how} failed: {e}");
            } else {
                tracing::info!("credentials {how}");
            }
            // Re-issue per-app certs after the bot cert refreshes (ordering matters).
            issue_app_credentials(&cfg.proxy_addr, &creds, &cfg).await;
        }
    }
}

/// For each resolved app, issue an impersonated cert (with the app's roles) then an app cert, and
/// write them under `<dest_dir>/<app>/`. In non-`once` mode a per-app failure is logged and skipped
/// (resilient isolation) rather than aborting the whole connector. App names were validated during
/// config resolution, so they cannot escape `dest_dir`.
async fn issue_app_credentials(proxy_addr: &str, bot: &Credentials, cfg: &ResolvedConnector) {
    for (app_name, roles) in &cfg.apps {
        match issue_one_app(proxy_addr, bot, app_name, roles).await {
            Ok((cert, key)) => {
                let dir = format!("{}/{app_name}", cfg.dest_dir);
                if let Err(e) = pw_connector::write_app_creds(&dir, &cert, &key) {
                    tracing::error!(app = %app_name, "write app creds failed: {e}");
                } else {
                    tracing::info!(app = %app_name, "app credentials written");
                }
            }
            Err(e) => tracing::warn!(app = %app_name, "app credential issuance failed: {e}"),
        }
    }
}

/// Impersonate the app's roles, then issue an app cert for `app_name`. Each hop authenticates by
/// presenting the appropriate certificate via mTLS (bot cert → impersonate; impersonated cert → app),
/// so the proxy vouches for a CA-verified identity with real proof of possession — no Bearer header.
async fn issue_one_app(
    proxy_addr: &str,
    bot: &Credentials,
    app_name: &str,
    roles: &[String],
) -> Result<(String, String)> {
    // Step 1: impersonate, authenticating as the bot (renewable bot cert) via mTLS.
    let bot_client = Client::with_identity(
        proxy_addr,
        &bot.cert_pem,
        &bot.key_pem,
        bot.ca_cert_pem.as_bytes(),
    )?;
    let imp_body = serde_json::to_vec(&serde_json::json!({"roles": roles}))
        .map_err(|e| Error::internal(format!("impersonate body: {e}")))?;
    let imp: serde_json::Value = serde_json::from_slice(
        &bot_client
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/tls/impersonate",
                &imp_body,
                &[("content-type", "application/json")],
            )
            .await?
            .into_result()?,
    )
    .map_err(|e| Error::internal(format!("impersonate decode: {e}")))?;
    let imp_cert = field(&imp, "cert_pem")?;
    let imp_key = field(&imp, "key_pem")?;

    // Step 2: issue the app cert, authenticating as the impersonated identity via mTLS (proof of
    // possession requires the impersonated cert's own private key, returned above).
    let imp_client =
        Client::with_identity(proxy_addr, &imp_cert, &imp_key, bot.ca_cert_pem.as_bytes())?;
    let app_body = serde_json::to_vec(&serde_json::json!({"app_name": app_name}))
        .map_err(|e| Error::internal(format!("app body: {e}")))?;
    let app: serde_json::Value = serde_json::from_slice(
        &imp_client
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/tls/app",
                &app_body,
                &[("content-type", "application/json")],
            )
            .await?
            .into_result()?,
    )
    .map_err(|e| Error::internal(format!("app decode: {e}")))?;
    Ok((field(&app, "cert_pem")?, field(&app, "key_pem")?))
}

/// Spawn a local-forward listener per resolved forward. Forwards were parsed and validated during
/// config resolution (`config::parse_forward` / `valid_app_name`), so each `(app, listen_addr)` is
/// already safe here.
fn spawn_forwards(cfg: &ResolvedConnector, shutdown: CancellationToken) {
    for (app, listen_addr) in &cfg.forwards {
        let app = app.clone();
        let listen_addr = listen_addr.clone();
        let dest_dir = cfg.dest_dir.clone();
        let proxy_addr = cfg.proxy_addr.clone();
        let proxy_sni = cfg.proxy_sni.clone();
        let sd = shutdown.clone();
        tokio::spawn(async move {
            if let Err(e) =
                run_forward_listener(&dest_dir, &app, &listen_addr, &proxy_addr, &proxy_sni, sd)
                    .await
            {
                tracing::error!(app = %app, listen = %listen_addr, "forward listener failed: {e}");
            }
        });
    }
}

/// Bind `listen_addr` and bridge each accepted plain-TCP connection through the cluster as a
/// proxy-app client for `app`. Credentials are reloaded per connection so renewals are picked up.
async fn run_forward_listener(
    dest_dir: &str,
    app: &str,
    listen_addr: &str,
    proxy_addr: &str,
    proxy_sni: &str,
    shutdown: CancellationToken,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| Error::unavailable(format!("forward bind {listen_addr}: {e}")))?;
    tracing::info!(app = %app, listen = %listen_addr, "forward listener up");
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (local, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => { tracing::warn!("forward accept error: {e}"); continue; }
                };
                let (dest_dir, app) = (dest_dir.to_string(), app.to_string());
                let (proxy_addr, proxy_sni) = (proxy_addr.to_string(), proxy_sni.to_string());
                tokio::spawn(async move {
                    let (ca, cert, key) = match read_app_creds(&dest_dir, &app) {
                        Ok(v) => v,
                        Err(e) => { tracing::error!(app = %app, "forward creds load failed: {e}"); return; }
                    };
                    let config = match forward::proxy_app_client_config(&ca, &cert, &key) {
                        Ok(c) => Arc::new(c),
                        Err(e) => { tracing::error!(app = %app, "forward config build failed: {e}"); return; }
                    };
                    if let Err(e) = forward::bridge(local, &proxy_addr, &proxy_sni, config).await {
                        tracing::debug!(app = %app, %peer, "forward bridge ended: {e}");
                    }
                });
            }
        }
    }
}

/// Read the cluster CA and the app's issued cert/key from the connector's destination directory.
/// Synchronous `std::fs` reads are acceptable here: this runs in the per-connection spawned task
/// (never the accept loop), the files are small local PEMs, and reloading per connection picks up
/// credential renewals. `app` is validated by `parse_forward`, so it cannot escape `dest_dir`.
fn read_app_creds(dest_dir: &str, app: &str) -> Result<(String, String, String)> {
    let read = |path: String| {
        std::fs::read_to_string(&path).map_err(|e| Error::unavailable(format!("read {path}: {e}")))
    };
    let ca = read(format!("{dest_dir}/tls-ca-cert.pem"))?;
    let cert = read(format!("{dest_dir}/{app}/tls-cert.pem"))?;
    let key = read(format!("{dest_dir}/{app}/tls-key.pem"))?;
    Ok((ca, cert, key))
}

async fn bootstrap(proxy_addr: &str) -> Result<Client> {
    let client = Client::new(proxy_addr, None, None)?;
    let ca_resp = client
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await?
        .into_result()?;
    let v: serde_json::Value =
        serde_json::from_slice(&ca_resp).map_err(|e| Error::internal(format!("ca decode: {e}")))?;
    // Pin ALL currently-active CA certs (rotation-safe), not just the first (Requirement 10.2).
    let certs: Vec<String> = v
        .get("certs")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if !certs.is_empty() {
        client.set_ca(certs.join("\n").as_bytes())?;
    }
    Ok(client)
}

async fn join(client: &Client, token: &str, bot_name: &str) -> Result<Credentials> {
    let body = serde_json::to_vec(&serde_json::json!({
        "token": token, "bot_name": bot_name,
    }))
    .map_err(|e| Error::internal(format!("join body: {e}")))?;
    let resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/join",
            &body,
            &[("content-type", "application/json")],
        )
        .await?
        .into_result()?;
    let v: serde_json::Value =
        serde_json::from_slice(&resp).map_err(|e| Error::internal(format!("join decode: {e}")))?;
    Ok(Credentials {
        cert_pem: field(&v, "cert_pem")?,
        key_pem: field(&v, "key_pem")?,
        ca_cert_pem: field(&v, "ca_cert_pem")?,
        token_hash: field(&v, "token_hash")?,
    })
}

/// Whether a renewal error means the bot has been locked — a credential-generation mismatch
/// (suspected theft) or an explicit revocation. Both are `403 AccessDenied` whose body contains
/// "locked" (teleport-parity-hardening Req 1.5). The connector treats this as fatal.
fn is_bot_locked(e: &Error) -> bool {
    matches!(e, Error::AccessDenied(msg) if msg.contains("locked"))
}

async fn renew(proxy_addr: &str, current: &Credentials) -> Result<Credentials> {
    // Present the current (renewable) certificate via mTLS; the proxy vouches for the verified
    // identity, so no Bearer credential is sent.
    let client = Client::with_identity(
        proxy_addr,
        &current.cert_pem,
        &current.key_pem,
        current.ca_cert_pem.as_bytes(),
    )?;
    let body = serde_json::to_vec(&serde_json::json!({"renew": true}))
        .map_err(|e| Error::internal(format!("renew body: {e}")))?;
    let resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/issue/tls",
            &body,
            &[("content-type", "application/json")],
        )
        .await?
        .into_result()?;
    let v: serde_json::Value =
        serde_json::from_slice(&resp).map_err(|e| Error::internal(format!("renew decode: {e}")))?;
    Ok(Credentials {
        cert_pem: field(&v, "cert_pem")?,
        key_pem: field(&v, "key_pem")?,
        ca_cert_pem: current.ca_cert_pem.clone(),
        token_hash: current.token_hash.clone(),
    })
}

fn field(v: &serde_json::Value, key: &str) -> Result<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(String::from)
        .ok_or_else(|| Error::internal(format!("missing field: {key}")))
}

fn hex_sha256(s: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    hex::encode(digest.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_bot_locked_detects_generation_mismatch_and_revocation() {
        // Generation-mismatch denial (suspected theft) and an explicit lock both terminate the loop.
        assert!(is_bot_locked(&Error::access_denied(
            "credential generation mismatch; bot locked"
        )));
        assert!(is_bot_locked(&Error::access_denied("locked")));
        // A non-lock denial (e.g. not renewable) or a transient error must NOT be treated as fatal.
        assert!(!is_bot_locked(&Error::access_denied(
            "certificate is not renewable"
        )));
        assert!(!is_bot_locked(&Error::unavailable("connection refused")));
    }
}

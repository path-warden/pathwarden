//! `connector` — the pathwarden machine/workload identity agent (Requirement 7).
//!
//! Joins (or loads existing credentials), writes short-lived credentials to a destination directory,
//! and renews them on an interval. Composes the tested credential store ([`pw_connector`]) with the
//! auth API over the proxy's `pathward-auth` path.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use base64::Engine;
use clap::Parser;
use pw_authclient::Client;
use pw_connector::{forward, CredentialStore, Credentials, StartupAction};
use pw_errs::{Error, Result};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "connector", about = "pathwarden machine identity agent")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:443")]
    proxy_addr: String,
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: String,
    #[arg(long)]
    bot_name: String,
    #[arg(long, default_value = "/var/run/pathwarden")]
    dest_dir: String,
    /// App to serve, as `name:role1,role2` (repeatable). Each gets an impersonated + app cert.
    #[arg(long = "app")]
    apps: Vec<String>,
    /// Renewal interval in seconds.
    #[arg(long, default_value_t = 1800)]
    renew_secs: u64,
    /// Local forward as `app=host:port` (repeatable). Binds a local plain-TCP listener and bridges
    /// each connection through the cluster (proxy-app) using that app's issued certificate, so a
    /// service in front of the connector reaches the relay-hosted resource with no TLS awareness.
    #[arg(long = "forward")]
    forwards: Vec<String>,
    /// SNI to present to the proxy on the forward path (must match its server cert).
    #[arg(long, default_value = "localhost")]
    proxy_sni: String,
    /// Run a single join+save then exit (for testing).
    #[arg(long, default_value_t = false)]
    once: bool,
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
            tracing::error!("connector failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let client = bootstrap(&cli.proxy_addr).await?;
    let store = CredentialStore::new(&cli.dest_dir);
    let token_hash = hex_sha256(&cli.token);

    let mut creds = match store.startup_action(&token_hash, SystemTime::now())? {
        StartupAction::Join => {
            tracing::info!(bot = %cli.bot_name, "joining");
            join(&client, &cli).await?
        }
        StartupAction::Renew(existing) => {
            tracing::info!(bot = %cli.bot_name, "renewing existing credentials");
            renew(&client, &existing).await.unwrap_or(existing)
        }
    };
    store.save(&creds)?;
    tracing::info!(dir = %cli.dest_dir, "credentials written");

    // Issue per-app impersonated + app certificates (multi-app output).
    issue_app_credentials(&client, &creds, &cli).await;

    if cli.once {
        return Ok(());
    }

    let shutdown = CancellationToken::new();
    {
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            sd.cancel();
        });
    }

    // Bring up any configured local-forward listeners. They reload the (renewing) app credentials
    // per connection, so they keep working across renewals without being restarted.
    spawn_forwards(&cli, shutdown.clone());

    let interval = Duration::from_secs(cli.renew_secs);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(interval) => {}
        }
        match renew(&client, &creds).await {
            Ok(new) => {
                creds = new;
                if let Err(e) = store.save(&creds) {
                    tracing::error!("save after renew failed: {e}");
                } else {
                    tracing::info!("credentials renewed");
                }
                // Re-issue per-app certs after the bot cert renews (ordering matters).
                issue_app_credentials(&client, &creds, &cli).await;
            }
            Err(e) => tracing::warn!("renewal failed: {e}"),
        }
    }
}

/// For each configured app, issue an impersonated cert (with the app's roles) then an app cert, and
/// write them under `<dest_dir>/<app>/`. In non-`once` mode a per-app failure is logged and skipped
/// (resilient isolation) rather than aborting the whole connector.
async fn issue_app_credentials(client: &Client, bot: &Credentials, cli: &Cli) {
    for spec in &cli.apps {
        let (app_name, roles) = match spec.split_once(':') {
            Some((n, r)) => (
                n.to_string(),
                r.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
            ),
            None => (spec.clone(), Vec::new()),
        };
        match issue_one_app(client, bot, &app_name, &roles).await {
            Ok((cert, key)) => {
                let dir = format!("{}/{app_name}", cli.dest_dir);
                if let Err(e) = write_app_creds(&dir, &cert, &key) {
                    tracing::error!(app = %app_name, "write app creds failed: {e}");
                } else {
                    tracing::info!(app = %app_name, "app credentials written");
                }
            }
            Err(e) => tracing::warn!(app = %app_name, "app credential issuance failed: {e}"),
        }
    }
}

/// Impersonate the app's roles, then issue an app cert for `app_name`.
async fn issue_one_app(
    client: &Client,
    bot: &Credentials,
    app_name: &str,
    roles: &[String],
) -> Result<(String, String)> {
    let bot_bearer = bearer_of(&bot.cert_pem)?;
    // Step 1: impersonate.
    let imp_body = serde_json::to_vec(&serde_json::json!({"roles": roles}))
        .map_err(|e| Error::internal(format!("impersonate body: {e}")))?;
    let imp: serde_json::Value = serde_json::from_slice(
        &client
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/tls/impersonate",
                &imp_body,
                &[("content-type", "application/json"), ("authorization", &bot_bearer)],
            )
            .await?
            .into_result()?,
    )
    .map_err(|e| Error::internal(format!("impersonate decode: {e}")))?;
    let imp_cert = field(&imp, "cert_pem")?;
    let imp_bearer = bearer_of(&imp_cert)?;

    // Step 2: issue the app cert with the impersonated cert.
    let app_body = serde_json::to_vec(&serde_json::json!({"app_name": app_name}))
        .map_err(|e| Error::internal(format!("app body: {e}")))?;
    let app: serde_json::Value = serde_json::from_slice(
        &client
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/tls/app",
                &app_body,
                &[("content-type", "application/json"), ("authorization", &imp_bearer)],
            )
            .await?
            .into_result()?,
    )
    .map_err(|e| Error::internal(format!("app decode: {e}")))?;
    Ok((field(&app, "cert_pem")?, field(&app, "key_pem")?))
}

/// Parse an `app=host:port` forward spec.
fn parse_forward(spec: &str) -> Result<(String, String)> {
    match spec.split_once('=') {
        Some((app, addr)) => {
            let (app, addr) = (app.trim(), addr.trim());
            if app.is_empty() || addr.is_empty() {
                return Err(Error::bad_parameter(format!(
                    "forward '{spec}' must be 'app=host:port'"
                )));
            }
            // The app name is interpolated into a filesystem path (<dest>/<app>/tls-cert.pem) when
            // loading credentials, so constrain it to a safe set (no '/', '..', etc.) — the same
            // allowlist the RBAC crate applies to role names.
            if !app.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err(Error::bad_parameter(format!(
                    "forward app '{app}' has invalid characters (allowed: A-Z a-z 0-9 - _)"
                )));
            }
            Ok((app.to_string(), addr.to_string()))
        }
        None => Err(Error::bad_parameter(format!(
            "forward '{spec}' must be 'app=host:port'"
        ))),
    }
}

/// Spawn a local-forward listener per `--forward` spec. A bad entry is logged and skipped so the
/// remaining forwards still come up.
fn spawn_forwards(cli: &Cli, shutdown: CancellationToken) {
    for spec in &cli.forwards {
        let (app, listen_addr) = match parse_forward(spec) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("invalid --forward '{spec}': {e}");
                continue;
            }
        };
        let dest_dir = cli.dest_dir.clone();
        let proxy_addr = cli.proxy_addr.clone();
        let proxy_sni = cli.proxy_sni.clone();
        let sd = shutdown.clone();
        tokio::spawn(async move {
            if let Err(e) =
                run_forward_listener(&dest_dir, &app, &listen_addr, &proxy_addr, &proxy_sni, sd).await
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

fn bearer_of(cert_pem: &str) -> Result<String> {
    let der = pw_ca::pem_to_der(cert_pem)?;
    Ok(format!(
        "Bearer {}",
        base64::engine::general_purpose::STANDARD.encode(der)
    ))
}

fn write_app_creds(dir: &str, cert: &str, key: &str) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| Error::internal(format!("create {dir}: {e}")))?;
    std::fs::write(format!("{dir}/tls-cert.pem"), cert)
        .map_err(|e| Error::internal(format!("write app cert: {e}")))?;
    let key_path = format!("{dir}/tls-key.pem");
    std::fs::write(&key_path, key).map_err(|e| Error::internal(format!("write app key: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

async fn bootstrap(proxy_addr: &str) -> Result<Client> {
    let client = Client::new(proxy_addr, None, None)?;
    let ca_resp = client
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await?
        .into_result()?;
    let v: serde_json::Value =
        serde_json::from_slice(&ca_resp).map_err(|e| Error::internal(format!("ca decode: {e}")))?;
    if let Some(first) = v
        .get("certs")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|x| x.as_str())
    {
        client.set_ca(first.as_bytes())?;
    }
    Ok(client)
}

async fn join(client: &Client, cli: &Cli) -> Result<Credentials> {
    let body = serde_json::to_vec(&serde_json::json!({
        "token": cli.token, "bot_name": cli.bot_name,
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

async fn renew(client: &Client, current: &Credentials) -> Result<Credentials> {
    let der = pw_ca::pem_to_der(&current.cert_pem)?;
    let bearer = format!(
        "Bearer {}",
        base64::engine::general_purpose::STANDARD.encode(der)
    );
    let body = serde_json::to_vec(&serde_json::json!({"renew": true}))
        .map_err(|e| Error::internal(format!("renew body: {e}")))?;
    let resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/issue/tls",
            &body,
            &[("content-type", "application/json"), ("authorization", &bearer)],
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_forward_valid_and_invalid() {
        assert_eq!(
            parse_forward("echo=0.0.0.0:9100").unwrap(),
            ("echo".to_string(), "0.0.0.0:9100".to_string())
        );
        assert_eq!(parse_forward(" db = host:5432 ").unwrap().0, "db");
        assert!(parse_forward("no-equals").is_err());
        assert!(parse_forward("=host:9100").is_err());
        assert!(parse_forward("app=").is_err());
        // App names that could escape the credential directory are rejected.
        assert!(parse_forward("../etc=host:9100").is_err());
        assert!(parse_forward("a/b=host:9100").is_err());
    }
}

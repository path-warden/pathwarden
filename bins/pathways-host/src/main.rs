//! `pathways-host` — the deployable Pathways host agent (specs/pathways §3.10; Requirement 5).
//!
//! Runs on a VM host (a laptop, a customer fleet box, or an AWS EC2 bare-metal instance). It joins
//! the cluster through the proxy's `pathward-auth` path to obtain a `pathways-host` certificate, then
//! dials *out* to the proxy over `pathward-tunnel-tls` (mTLS) and serves the host-agent RPC,
//! driving a *local* [`pw_pathways::VmBackend`] to manage real VMs. It exposes no inbound port.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_authclient::Client;
use pw_errs::{Error, Result};
use pw_pathways::{MockBackend, VmBackend};
use pw_pathways_remote::HostAgentServer;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "pathways-host", about = "pathwarden Pathways host agent")]
struct Cli {
    /// Proxy address (host:port) — the single connection point.
    #[arg(long, default_value = "127.0.0.1:443")]
    proxy_addr: String,
    /// SNI / hostname to present to the proxy.
    #[arg(long, default_value = "localhost")]
    proxy_sni: String,
    /// Join token (must grant the `pathways-host` role).
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: String,
    /// Host name to register as.
    #[arg(long, default_value = "pathways-host-1")]
    node_name: String,
    /// Local VM backend to drive: `mock` (default) or `firecracker`.
    #[arg(long, default_value = "mock")]
    backend: String,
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
            tracing::error!("pathways-host failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Build the local VM backend named on the command line.
fn build_backend(name: &str) -> Result<Arc<dyn VmBackend>> {
    match name {
        "mock" => Ok(Arc::new(MockBackend::new("mock"))),
        "firecracker" => Ok(Arc::new(pw_pathways_firecracker::FirecrackerBackend::new(
            pw_pathways_firecracker::FirecrackerConfig::default(),
        ))),
        other => Err(Error::bad_parameter(format!("unknown backend: {other}"))),
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let backend = build_backend(&cli.backend)?;

    // Bootstrap: fetch the cluster CA, then join to obtain the host certificate.
    let client = Arc::new(Client::new(&cli.proxy_addr, None, None)?);
    let ca_resp = client
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await?
        .into_result()?;
    let ca_json: serde_json::Value = serde_json::from_slice(&ca_resp)
        .map_err(|e| Error::internal(format!("ca certs decode: {e}")))?;
    let ca_pems = string_array(&ca_json, "certs")?;
    // Pin ALL currently-active CA certs (rotation-safe), not just the first (Requirement 10.2).
    if !ca_pems.is_empty() {
        client.set_ca(ca_pems.join("\n").as_bytes())?;
    }

    let join_body = serde_json::to_vec(&serde_json::json!({
        "token": cli.token,
        "node_name": cli.node_name,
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

    tracing::info!(host = %cli.node_name, backend = %cli.backend, "host agent joined; opening tunnel");

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    serve_loop(
        &cli.proxy_addr,
        &cli.proxy_sni,
        &cert_pem,
        &key_pem,
        &[ca_cert_pem],
        backend,
        shutdown,
    )
    .await
}

/// Dial the proxy and serve the host-agent RPC, reconnecting with backoff until shutdown.
async fn serve_loop(
    proxy_addr: &str,
    proxy_sni: &str,
    cert_pem: &str,
    key_pem: &str,
    ca_pems: &[String],
    backend: Arc<dyn VmBackend>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut backoff = Duration::from_secs(1);
    let max_backoff = Duration::from_secs(60);
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        match dial_and_serve(proxy_addr, proxy_sni, cert_pem, key_pem, ca_pems, backend.clone()).await {
            Ok(()) => {
                tracing::info!("host tunnel closed; reconnecting");
                backoff = Duration::from_secs(1);
            }
            Err(e) => tracing::warn!("host tunnel error: {e}; backing off {backoff:?}"),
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
    backend: Arc<dyn VmBackend>,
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
    HostAgentServer::serve(tls, host_key, backend).await
}

/// Build the mTLS client config that authenticates the host agent to the proxy's tunnel listener.
fn tunnel_client_config(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<ClientConfig> {
    let mut chain = Vec::new();
    let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("host cert pem: {e}")))?);
    }
    if chain.is_empty() {
        return Err(Error::bad_parameter("host cert pem: no certificates"));
    }
    let chain: Vec<CertificateDer<'static>> = chain;

    let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| Error::bad_parameter(format!("host key pem: {e}")))?
        .ok_or_else(|| Error::bad_parameter("host key pem: no private key"))?;

    let mut roots = RootCertStore::empty();
    for pem in ca_pems {
        let mut r = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut r) {
            let cert = cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection() {
        assert!(build_backend("mock").is_ok());
        assert!(build_backend("firecracker").is_ok());
        assert!(build_backend("nonsense").is_err());
    }
}

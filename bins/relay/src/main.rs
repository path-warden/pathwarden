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
use config::{
    load_relay_config, resolve_relay, resolve_relay_opts, RelayConfig, RelayOverrides,
    ResolvedRelay,
};

use pw_kube::relay::{run_kube_relay, KubeRelayConfig};
use pw_kube::verify::KubeCertVerifier;
use pw_rbac::{Action, KubeCluster, LabelSelector, ResourceKind, Role, RoleChecker, Rule};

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
    /// Upstream Kubernetes API server (host:port). When set, the relay runs as a KUBE relay instead
    /// of an app relay: it forwards proxied kube connections here with identity impersonation
    /// (Requirement 12; the pathward-proxy-kube path). Requires joining with the `kube-relay` role.
    #[arg(long)]
    kube_upstream: Option<String>,
    /// Kube cluster name this relay serves (impersonation identity + audit). Only with --kube-upstream.
    #[arg(long, default_value = "pathwarden")]
    kube_cluster: String,
    /// Role that grants kube access; its bearer's certificate may reach this cluster. Only with
    /// --kube-upstream.
    #[arg(long, default_value = "kube-user")]
    kube_role: String,
    /// Role→group impersonation map, e.g. "kube-user=viewers;admin=system:masters". Only with
    /// --kube-upstream.
    #[arg(long, default_value = "")]
    kube_role_groups: String,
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
        eprintln!("relay logging initialization failed: {error}");
        return ExitCode::FAILURE;
    }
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

    // Capture kube settings before `cli.app_*` are moved into the overrides below.
    let kube = cli.kube_upstream.clone().map(|upstream| KubeSettings {
        upstream,
        cluster: cli.kube_cluster.clone(),
        role: cli.kube_role.clone(),
        role_groups: cli.kube_role_groups.clone(),
    });

    // Resolve effective settings: CLI flags override the config file, which overrides defaults.
    let file = match &cli.config {
        Some(p) => load_relay_config(p)?,
        None => RelayConfig::default(),
    };
    let overrides = RelayOverrides {
        proxy_addr: cli.proxy_addr,
        proxy_sni: cli.proxy_sni,
        node_name: cli.node_name,
        app_name: cli.app_name,
        app_uri: cli.app_uri,
    };
    // A kube relay serves an upstream API server, not advertised apps, so it needs no `apps` entry.
    let cfg = if kube.is_some() {
        resolve_relay_opts(file, overrides, false)?
    } else {
        resolve_relay(file, overrides)?
    };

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

    // Kube relay mode: forward proxied kube connections to the upstream API server with impersonation
    // instead of advertising apps (Requirement 12; the pathward-proxy-kube path).
    if let Some(kube) = kube {
        return run_kube_relay_mode(&kube, &cfg, &cert_pem, &key_pem, &ca_cert_pem).await;
    }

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
                    .map(|p| TcpPort {
                        port: *p,
                        end_port: 0,
                    })
                    .collect(),
            },
        );
    }

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    // Register every app in inventory and heartbeat at half the TTL.
    let heartbeat_apps: Vec<(String, String)> = cfg
        .apps
        .iter()
        .map(|a| (a.name.clone(), a.uri.clone()))
        .collect();
    spawn_heartbeat(client.clone(), heartbeat_apps, shutdown.clone());

    // Maintain one reverse tunnel per configured proxy instance (connect-to-every-instance,
    // Requirement 7.5): a user connection landing on any instance can then reach this relay locally.
    // Each tunnel runs its own reconnect loop; all share the shutdown token.
    tracing::info!(
        instances = cfg.proxy_addrs.len(),
        "opening a tunnel to each proxy instance"
    );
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
        h.await
            .map_err(|error| Error::internal(format!("relay tunnel task failed: {error}")))?;
    }
    Ok(())
}

/// Resolved kube-relay settings (captured from CLI before the app overrides consume `cli`).
struct KubeSettings {
    upstream: String,
    cluster: String,
    role: String,
    role_groups: String,
}

/// A [`pw_audit::Log`] that ships each event to the cluster auth store over the relay's authenticated
/// client (`POST /auth/v1/audit`), so exec/port-forward events from the REMOTE kube path land in the
/// same durable audit log as co-located access (Requirement 12.4). Emission is fire-and-forget so an
/// audit round-trip never adds latency to (or blocks) an interactive session; failures are logged.
/// `search` is unsupported here — the auth store is the system of record.
struct RelayAuditShipper {
    client: Arc<Client>,
}

#[async_trait::async_trait]
impl pw_audit::Log for RelayAuditShipper {
    async fn emit(&self, event: pw_audit::AuditEvent) -> Result<()> {
        let client = self.client.clone();
        tokio::spawn(async move {
            let body = match serde_json::to_vec(&event) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("audit ship encode failed: {e}");
                    return;
                }
            };
            match client
                .do_with_headers(
                    http::Method::POST,
                    "/auth/v1/audit",
                    &body,
                    &[("content-type", "application/json")],
                )
                .await
            {
                Ok(resp) if resp.status < 400 => {}
                Ok(resp) => tracing::warn!(status = resp.status, "audit ship rejected"),
                Err(e) => tracing::warn!("audit ship failed: {e}"),
            }
        });
        Ok(())
    }

    async fn search(
        &self,
        _kind: Option<String>,
        _limit: usize,
    ) -> Result<Vec<pw_audit::AuditEvent>> {
        Ok(Vec::new())
    }
}

/// Run the relay as a kube relay: build the impersonating forwarder config and maintain one kube
/// reverse tunnel per proxy instance until shutdown (Requirement 12).
async fn run_kube_relay_mode(
    kube: &KubeSettings,
    cfg: &ResolvedRelay,
    cert_pem: &str,
    key_pem: &str,
    ca_cert_pem: &str,
) -> Result<()> {
    // An authenticated client presenting the relay's issued certificate, so the audit-ship POST
    // reaches the auth store with a proxy-verified identity (the `ingest_audit` endpoint requires the
    // `kube-relay` role; the certless bootstrap client used for join/heartbeat would be rejected).
    let audit_client = Arc::new(Client::with_identity(
        &cfg.proxy_addr,
        cert_pem,
        key_pem,
        ca_cert_pem.as_bytes(),
    )?);
    // A relay-local policy: the configured role grants read/list on this cluster. Identity (and thus
    // the role set) is derived from the user's certificate the proxy forwards, never a header.
    let kube_role_def = Role {
        name: kube.role.clone(),
        allow: vec![Rule {
            resources: vec![ResourceKind::KubeCluster],
            actions: vec![Action::Read, Action::List],
            labels: LabelSelector::default(),
        }],
        deny: Vec::new(),
        session_ttl: None,
        require_mfa: false,
    };
    let cfg_kube = Arc::new(KubeRelayConfig {
        verifier: Arc::new(KubeCertVerifier::from_pem(&[ca_cert_pem.to_string()])?),
        checker: Arc::new(RoleChecker::new(vec![kube_role_def])),
        cluster: KubeCluster {
            name: kube.cluster.clone(),
            labels: Default::default(),
        },
        role_kube_groups: parse_role_kube_groups(&kube.role_groups),
        upstream_addr: kube.upstream.clone(),
        // Ship exec/port-forward audit events from the remote path back to the durable cluster audit
        // log over the relay's authenticated client (Requirement 12.4).
        audit: Some(Arc::new(RelayAuditShipper {
            client: audit_client,
        })),
    });

    tracing::info!(
        node = %cfg.node_name,
        cluster = %kube.cluster,
        upstream = %kube.upstream,
        instances = cfg.proxy_addrs.len(),
        "kube relay joined; opening a tunnel to each proxy instance"
    );

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    let mut handles = Vec::with_capacity(cfg.proxy_addrs.len());
    for addr in cfg.proxy_addrs.clone() {
        let sni = cfg.proxy_sni.clone();
        let (cert, key, ca) = (
            cert_pem.to_string(),
            key_pem.to_string(),
            vec![ca_cert_pem.to_string()],
        );
        let cfgk = cfg_kube.clone();
        let sd = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = run_kube_relay(addr.clone(), sni, cert, key, ca, cfgk, sd).await {
                tracing::warn!(proxy = %addr, "kube relay tunnel ended: {e}");
            }
        }));
    }
    for h in handles {
        h.await
            .map_err(|error| Error::internal(format!("kube relay task failed: {error}")))?;
    }
    Ok(())
}

/// Parse a `role=g1,g2;role2=g3` role→groups impersonation map (empty entries ignored).
fn parse_role_kube_groups(s: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    for entry in s.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        if let Some((role, groups)) = entry.split_once('=') {
            let gs: Vec<String> = groups
                .split(',')
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(String::from)
                .collect();
            map.insert(role.trim().to_string(), gs);
        }
    }
    map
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
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .ok_or_else(|| Error::internal(format!("missing array: {key}")))
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!("failed to monitor shutdown signal: {error}");
        }
        shutdown.cancel();
    });
}

const INVENTORY_TTL_SECS: u64 = 600;

/// Register every app in inventory and re-register all of them at half the TTL until shutdown.
fn spawn_heartbeat(client: Arc<Client>, apps: Vec<(String, String)>, shutdown: CancellationToken) {
    tokio::spawn(async move {
        loop {
            for (app_name, app_uri) in &apps {
                let path = format!("/auth/v1/resources/app/default/{app_name}");
                let body = match serde_json::to_vec(&serde_json::json!({
                    "addr": app_uri,
                    "ttl_secs": INVENTORY_TTL_SECS,
                })) {
                    Ok(body) => body,
                    Err(error) => {
                        tracing::error!(app = %app_name, "inventory heartbeat encoding failed: {error}");
                        continue;
                    }
                };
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

#[cfg(test)]
mod tests {
    use super::{parse_role_kube_groups, Error, Result};

    #[test]
    fn parses_multiple_roles_and_groups() -> Result<()> {
        let m = parse_role_kube_groups("kube-user=viewers,devs;admin=system:masters");
        assert_eq!(
            m.get("kube-user")
                .ok_or_else(|| Error::internal("missing kube-user mapping"))?,
            &vec!["viewers".to_string(), "devs".to_string()]
        );
        assert_eq!(
            m.get("admin")
                .ok_or_else(|| Error::internal("missing admin mapping"))?,
            &vec!["system:masters".to_string()]
        );
        assert_eq!(m.len(), 2);
        Ok(())
    }

    #[test]
    fn empty_and_malformed_entries_are_ignored() -> Result<()> {
        assert!(parse_role_kube_groups("").is_empty());
        assert!(parse_role_kube_groups(";;").is_empty());
        // An entry with no '=' is skipped; a trailing ';' and empty group tokens are dropped.
        let m = parse_role_kube_groups("noequals;kube-user=a,,b;");
        assert_eq!(m.len(), 1);
        assert_eq!(
            m.get("kube-user")
                .ok_or_else(|| Error::internal("missing kube-user mapping"))?,
            &vec!["a".to_string(), "b".to_string()]
        );
        Ok(())
    }
}

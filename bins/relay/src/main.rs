//! `relay` — the pathwarden reverse-tunnel relay agent (Requirement 10, 13).
//!
//! Joins the cluster through the proxy's `pathward-auth` path to obtain a relay certificate, then
//! runs the reverse SSH tunnel ([`pw_app::relay::run_relay`]), advertising the configured app and
//! bridging proxied connections to its upstream.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_app::relay::AppRelayDialer;
use pw_app::{AppSpec, TcpPort};
use pw_authclient::{Client, ClientTimeouts};
use pw_errs::{Error, Result};
use pw_tunnel::connection::{RelayDialDeadlines, RelayEndpointDialer, SystemEndpointResolver};
use pw_tunnel::health::{InventoryHeartbeat, RelayHealthAdapter};
use pw_tunnel::identity::{RelayIdentity, RelayIdentityClient, RelayIdentityStore};
use pw_tunnel::supervisor::{RelaySupervisor, RelaySupervisorConfig, RelaySupervisorExit};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use pw_config::relay::{
    load_relay_config, resolve_relay, resolve_relay_opts, RelayConfig, RelayOverrides,
};

use pw_kube::relay::{KubeRelayConfig, KubeRelayDialer};
use pw_rbac::{Action, KubeCluster, LabelSelector, ResourceKind, Role, Rule};

#[derive(Parser)]
#[command(name = "relay", about = "pathwarden reverse-tunnel relay", subcommand_negates_reqs = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Require the operator document to name this single proxy; never override its address.
    #[arg(long, conflicts_with_all = ["proxy_addr", "proxy_sni", "node_name", "app_name", "app_uri", "kube_upstream"])]
    expected_proxy_addr: Option<String>,
    /// Expose only read-only GET /readyz, derived from authenticated supervisor health.
    #[arg(long)]
    readiness_addr: Option<std::net::SocketAddr>,
    /// Request authenticated renewal after restoring a durable identity. No effect on initial join.
    #[arg(long, env = "PATHWARD_RENEW_ON_START")]
    renew_on_start: bool,
    /// Path to a YAML config file (the source of truth; CLI flags below override individual fields).
    #[arg(long)]
    config: Option<String>,
    /// Proxy address (host:port) — the single connection point. Overrides config `proxy_addr`.
    #[arg(long)]
    proxy_addr: Option<String>,
    /// SNI / hostname to present to the proxy (must match its server cert). Overrides `proxy_sni`.
    #[arg(long)]
    proxy_sni: Option<String>,
    /// Root CA PEM file used to verify the proxy before enrollment.
    #[arg(long, env = "PATHWARD_ROOT_CA")]
    ca: Option<PathBuf>,
    /// Join token (secret — never read from the config file).
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: Option<String>,
    /// Projected Kubernetes ServiceAccount JWT file, read only during initial bootstrap.
    #[arg(long, env = "PATHWARD_JOIN_K8S_TOKEN_FILE", conflicts_with = "token")]
    k8s_token_file: Option<PathBuf>,
    /// Node name to register as. Overrides config `node_name`.
    #[arg(long)]
    node_name: Option<String>,
    /// Single application name to serve (with --app-uri, replaces config `apps`).
    #[arg(long)]
    app_name: Option<String>,
    /// Upstream URI for --app-name, e.g. tcp://127.0.0.1:8080.
    #[arg(long)]
    app_uri: Option<String>,
    /// Durable relay identity directory. The join token is never persisted.
    #[arg(
        long,
        global = true, env = "PATHWARD_IDENTITY_DIR",
        default_value = "/var/lib/pathwarden/relay"
    )]
    identity_dir: PathBuf,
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

#[derive(clap::Subcommand)]
enum Command {
    /// Print only the current public relay leaf PEM; never starts enrollment.
    IdentityCert,
}

fn require_agent_document(file: &RelayConfig, expected: &str) -> Result<()> {
    if !file.versioned || file.proxy_addr.as_deref() != Some(expected) {
        return Err(Error::bad_parameter("pathwarden.proxy_server must match the chart proxyAddr in a v2 agent document"));
    }
    let authority: http::uri::Authority = expected.parse()
        .map_err(|_| Error::bad_parameter("proxyAddr must be host:port"))?;
    if authority.port_u16().is_none_or(|port| port == 0)
        || file.proxy_sni.as_deref() != Some(authority.host())
        || file.node_name.as_deref().is_none_or(|name| name.trim().is_empty())
    {
        return Err(Error::bad_parameter("the agent document requires a nodename and proxy_sni matching the proxyAddr hostname"));
    }
    Ok(())
}

async fn serve_readiness(
    addr: Option<std::net::SocketAddr>,
    health: Arc<RelayHealthAdapter>,
) -> Result<()> {
    let Some(addr) = addr else { return std::future::pending().await };
    let listener = tokio::net::TcpListener::bind(addr).await
        .map_err(|e| Error::unavailable(format!("relay readiness listener: {e}")))?;
    let router = axum::Router::new().route("/readyz", axum::routing::get(move || async move {
        match health.snapshot(std::time::Instant::now()) {
            Ok(snapshot) if snapshot.is_ready() => http::StatusCode::OK,
            _ => http::StatusCode::SERVICE_UNAVAILABLE,
        }
    }));
    axum::serve(listener, router).await
        .map_err(|e| Error::unavailable(format!("relay readiness service: {e}")))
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
    if let Some(Command::IdentityCert) = cli.command {
        use std::io::Write;
        let pem = RelayIdentityStore::new(cli.identity_dir).public_certificate()?;
        return std::io::stdout().lock().write_all(pem.as_bytes())
            .map_err(|e| Error::internal(format!("write public relay certificate: {e}")));
    }
    let token = cli.token.filter(|token| !token.trim().is_empty());
    let k8s_token_file = cli.k8s_token_file;
    if token.is_none() && k8s_token_file.is_none() {
        return Err(Error::bad_parameter(
            "a non-empty join token or --k8s-token-file is required",
        ));
    }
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
    if let Some(expected) = cli.expected_proxy_addr.as_deref() {
        require_agent_document(&file, expected)?;
    }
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
    let k8s_file = match k8s_token_file {
        Some(path) => {
            if token.is_some() {
                return Err(Error::bad_parameter(
                    "join token and projected Kubernetes token are mutually exclusive",
                ));
            }
            Some(path)
        }
        None => None,
    };


    let ca_pem = cli
        .ca
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--ca is required for verified enrollment"))
        .and_then(|p| {
            std::fs::read_to_string(p)
                .map_err(|e| Error::not_found(format!("read CA {}: {e}", p.display())))
        })?;
    let identity_client = RelayIdentityClient::new(cfg.proxy_addr.clone(), ca_pem);
    let resources = if let Some(kube) = &kube {
        vec![InventoryResource {
            kind: "kube_cluster",
            name: kube.cluster.clone(),
            addr: kube.upstream.clone(),
        }]
    } else {
        cfg.apps
            .iter()
            .map(|app| InventoryResource {
                kind: "app",
                name: app.name.clone(),
                addr: app.uri.clone(),
            })
            .collect()
    };
    let heartbeat: Arc<dyn InventoryHeartbeat> = Arc::new(RelayInventoryHeartbeat {
        proxy_addr: cfg.proxy_addr.clone(),
        resources,
    });
    let dialer: Arc<dyn RelayEndpointDialer> = if let Some(kube) = kube {
        let proxy_addr = cfg.proxy_addr.clone();
        let proxy_sni = cfg.proxy_sni.clone();
        let authorizer = build_kube_authorizer(&kube).await?;
        Arc::new(KubeRelayDialer::new_with_factory(
            proxy_sni,
            move |identity| {
                build_kube_relay_config(&kube, &proxy_addr, identity, authorizer.clone())
            },
        ))
    } else {
        let apps = cfg
            .apps
            .iter()
            .map(|app| {
                (
                    app.name.clone(),
                    AppSpec {
                        uri: app.uri.clone(),
                        tls_ca_pems: app.tls_ca_pems.clone(),
                        tcp_ports: app
                            .tcp_ports
                            .iter()
                            .map(|port| TcpPort {
                                port: *port,
                                end_port: 0,
                            })
                            .collect(),
                    },
                )
            })
            .collect();
        Arc::new(AppRelayDialer::new(cfg.proxy_sni.clone(), apps)?)
    };
    let heartbeat_lease = Duration::from_secs(INVENTORY_TTL_SECS);
    let health = Arc::new(RelayHealthAdapter::new(
        cfg.proxy_addrs.len(),
        heartbeat_lease,
    )?);
    let supervisor = RelaySupervisor::new(
        RelaySupervisorConfig {
            node_name: cfg.node_name.clone(),
            endpoints: cfg.proxy_addrs.clone(),
            bootstrap_timeouts: ClientTimeouts::default(),
            dial_deadlines: RelayDialDeadlines {
                dns: Duration::from_secs(10),
                tcp: Duration::from_secs(10),
                ssh: Duration::from_secs(10),
                tls: Duration::from_secs(10),
            },
            renewal_margin: Duration::from_secs(60 * 60),
            renew_on_restore: cli.renew_on_start,
            heartbeat_lease,
        },
        RelayIdentityStore::new(cli.identity_dir),
        identity_client,
        Arc::new(SystemEndpointResolver),
        dialer,
        heartbeat,
        health.clone(),
    )?;
    tracing::info!(
        node = %cfg.node_name,
        instances = cfg.proxy_addrs.len(),
        "starting relay supervisor"
    );
    let shutdown = CancellationToken::new();
    let running = async {
        if let Some(path) = k8s_file {
            supervisor.run_kubernetes_file(path, shutdown.clone()).await
        } else {
            supervisor
                .run(token.as_deref().unwrap_or_default(), shutdown.clone())
                .await
        }
    };
    tokio::pin!(running);
    let supervisor_result = tokio::select! {
        biased;
        result = &mut running => result,
        result = serve_readiness(cli.readiness_addr, health) => {
            shutdown.cancel();
            (&mut running).await?;
            result?;
            return Err(Error::unavailable("relay readiness service stopped"));
        }
        signal = shutdown_signal() => {
            shutdown.cancel();
            let result = (&mut running).await;
            signal?;
            result
        }
    };
    shutdown.cancel();
    match supervisor_result? {
        RelaySupervisorExit::Shutdown => Ok(()),
        RelaySupervisorExit::Terminal(class) => Err(Error::access_denied(format!(
            "relay supervisor terminated: {class:?}"
        ))),
    }
}

/// Resolved kube-relay settings (captured from CLI before the app overrides consume `cli`).
struct KubeSettings {
    upstream: String,
    cluster: String,
    role: String,
    role_groups: String,
}

/// A [`pw_audit::Log`] that ships each event to the cluster auth store over the relay's authenticated
/// client (`POST /auth/v1/audit`). The endpoint acknowledges only after the event is durably
/// accepted, so this adapter must await and validate that receipt before reporting success.
/// `search` is unsupported here — the auth store is the system of record.
///
/// The relay has no local state backend and therefore cannot implement transactional audit methods.
/// Those methods fail closed rather than manufacturing a receipt or release authorization.
struct RelayAuditShipper {
    proxy_addr: String,
    identity: Arc<RelayIdentity>,
}

#[async_trait::async_trait]
impl pw_audit::Log for RelayAuditShipper {
    async fn emit(&self, event: pw_audit::AuditEvent) -> Result<pw_audit::AuditReceipt> {
        let client = Client::with_trust_identity(
            &self.proxy_addr,
            &self.identity.cert_pem,
            &self.identity.key_pem,
            self.identity.live_trust(std::time::SystemTime::now())?,
        )?;
        let body = serde_json::to_vec(&event)
            .map_err(|error| Error::bad_parameter(format!("audit event encoding: {error}")))?;
        let response = client
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/audit",
                &body,
                &[("content-type", "application/json")],
            )
            .await?;
        let receipt = decode_audit_response(&event, response)?;
        Ok(receipt)
    }

    async fn stage(
        &self,
        _intent: pw_audit::AuditIntent,
        _batch: pw_backend::Batch,
    ) -> Result<pw_backend::BatchReceipt> {
        Err(Error::unavailable(
            "relay audit shipper cannot perform local state transactions",
        ))
    }

    async fn accept(&self, _release: &pw_audit::ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        Err(Error::unavailable(
            "relay audit shipper cannot perform local state transactions",
        ))
    }

    async fn commit(
        &self,
        _intent: pw_audit::AuditIntent,
        _batch: pw_backend::Batch,
    ) -> Result<pw_audit::AuditReceipt> {
        Err(Error::unavailable(
            "relay audit shipper cannot perform local state transactions",
        ))
    }

    async fn check_release(
        &self,
        _release: &pw_audit::ReleaseRef,
    ) -> Result<pw_audit::AuditReceipt> {
        Err(Error::unavailable(
            "relay audit shipper cannot perform local state transactions",
        ))
    }

    fn is_bound_to(&self, _backend: &dyn pw_backend::Backend) -> bool {
        false
    }

    async fn search(
        &self,
        _kind: Option<String>,
        _limit: usize,
    ) -> Result<Vec<pw_audit::AuditEvent>> {
        Err(Error::unavailable(
            "relay audit shipper does not support local audit search",
        ))
    }
}

fn decode_audit_receipt(
    event: &pw_audit::AuditEvent,
    body: &[u8],
) -> Result<pw_audit::AuditReceipt> {
    let receipt: pw_audit::AuditReceipt = serde_json::from_slice(body)
        .map_err(|error| Error::unavailable(format!("malformed audit receipt: {error}")))?;
    if uuid::Uuid::parse_str(&receipt.event_id).is_err()
        || receipt.operation_id != event.operation_id
        || receipt.phase != event.phase
        || receipt.committed_revision.is_empty()
        || receipt.audit_revision.is_empty()
    {
        return Err(Error::unavailable(
            "audit receipt identity does not match submitted event",
        ));
    }
    Ok(receipt)
}
fn decode_audit_response(
    event: &pw_audit::AuditEvent,
    response: pw_authclient::Response,
) -> Result<pw_audit::AuditReceipt> {
    let body = response.into_result()?;
    decode_audit_receipt(event, &body)
}

async fn build_kube_authorizer(kube: &KubeSettings) -> Result<Arc<pw_kube::KubeAuthorizer>> {
    let kube_role_def = Role {
        name: kube.role.clone(),
        allow: vec![Rule {
            resources: vec![ResourceKind::KubeCluster],
            actions: vec![Action::Read, Action::List],
            labels: LabelSelector::default(),
        }],
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    };
    // Immutable relay configuration is a secondary allowlist. The proxy performs mandatory
    // current central RBAC and lock admission before opening any Kubernetes channel.
    let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
    let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
    let roles = pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), vec![kube_role_def]).await?;
    let locks = Arc::new(pw_locks::BackendLockStore::new(backend.clone()).await?);
    Ok(Arc::new(pw_kube::KubeAuthorizer {
        backend,
        audit,
        roles,
        locks,
        cluster: KubeCluster {
            name: kube.cluster.clone(),
            labels: Default::default(),
        },
        role_kube_groups: parse_role_kube_groups(&kube.role_groups),
    }))
}

fn build_kube_relay_config(
    kube: &KubeSettings,
    proxy_addr: &str,
    identity: Arc<RelayIdentity>,
    authorizer: Arc<pw_kube::KubeAuthorizer>,
) -> Result<Arc<KubeRelayConfig>> {
    Ok(Arc::new(KubeRelayConfig {
        authorizer,
        upstream_addr: kube.upstream.clone(),
        audit: Some(Arc::new(RelayAuditShipper {
            proxy_addr: proxy_addr.to_string(),
            identity,
        })),
    }))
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

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|error| {
                Error::internal(format!("failed to install SIGTERM handler: {error}"))
            })?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.map_err(|error| Error::internal(format!("failed to monitor shutdown signal: {error}")))
            }
            result = term.recv() => {
                result.ok_or_else(|| Error::internal("SIGTERM handler stopped unexpectedly"))
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map_err(|error| Error::internal(format!("failed to monitor shutdown signal: {error}")))
    }
}

const INVENTORY_TTL_SECS: u64 = 600;

struct InventoryResource {
    kind: &'static str,
    name: String,
    addr: String,
}

struct RelayInventoryHeartbeat {
    proxy_addr: String,
    resources: Vec<InventoryResource>,
}

#[async_trait::async_trait]
impl InventoryHeartbeat for RelayInventoryHeartbeat {
    async fn heartbeat(&self, identity: Arc<RelayIdentity>) -> Result<()> {
        let client = Client::with_trust_identity(
            &self.proxy_addr,
            &identity.cert_pem,
            &identity.key_pem,
            identity.live_trust(std::time::SystemTime::now())?,
        )?;
        for resource in &self.resources {
            let path = format!(
                "/auth/v1/resources/{}/default/{}",
                resource.kind, resource.name
            );
            let body = serde_json::to_vec(&serde_json::json!({
                "addr": resource.addr,
                "ttl_secs": INVENTORY_TTL_SECS,
            }))
            .map_err(|error| Error::internal(format!("inventory heartbeat encode: {error}")))?;
            client
                .do_with_headers(
                    http::Method::PUT,
                    &path,
                    &body,
                    &[("content-type", "application/json")],
                )
                .await?
                .into_result()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_role_kube_groups, Error, Result};

    #[test]
    fn workload_profile_rejects_endpoint_overrides_and_incomplete_identity() -> Result<()> {
        use clap::Parser;
        let expected = "control.example:443";
        let mut file = super::RelayConfig {
            node_name: Some("workload-1".into()),
            proxy_sni: Some("control.example".into()),
            proxy_addr: Some(expected.into()),
            ..Default::default()
        };
        assert!(super::require_agent_document(&file, expected).is_err());
        file.versioned = true;
        super::require_agent_document(&file, expected)?;
        assert!(super::require_agent_document(&file, "elsewhere.example:443").is_err());
        assert!(super::Cli::try_parse_from(["relay", "--expected-proxy-addr", expected,
                                            "--proxy-addr", "elsewhere.example:443"]).is_err());
        file.proxy_sni = Some("elsewhere.example".into());
        assert!(super::require_agent_document(&file, expected).is_err());
        file.proxy_sni = Some("control.example".into());
        file.node_name = None;
        assert!(super::require_agent_document(&file, expected).is_err());
        Ok(())
    }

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
    #[test]
    fn audit_receipt_decoder_rejects_malformed_payload() {
        let event = pw_audit::AuditEvent::new("relay.test");
        let result = super::decode_audit_receipt(&event, b"not-json");
        assert!(matches!(result, Err(Error::Unavailable(_))));
    }

    #[test]
    fn audit_receipt_decoder_rejects_identity_mismatch() {
        let event = pw_audit::AuditEvent::new("relay.test").for_operation("op-1", "outcome");
        let receipt = pw_audit::AuditReceipt {
            event_id: event.event_id.clone(),
            operation_id: "op-2".into(),
            phase: event.phase.clone(),
            committed_revision: "r1".into(),
            audit_revision: "a1".into(),
            scope_hash: None,
        };
        let body = serde_json::json!({
            "event_id": receipt.event_id,
            "operation_id": receipt.operation_id,
            "phase": receipt.phase,
            "committed_revision": receipt.committed_revision,
            "audit_revision": receipt.audit_revision,
        })
        .to_string()
        .into_bytes();
        let result = super::decode_audit_receipt(&event, &body);
        assert!(matches!(result, Err(Error::Unavailable(_))));
    }
    #[test]
    fn audit_receipt_decoder_accepts_elected_prior_event_identity() -> Result<()> {
        let original = pw_audit::AuditEvent::new("relay.test").for_operation("retry", "outcome");
        let retry = pw_audit::AuditEvent::new("relay.test").for_operation("retry", "outcome");
        assert_ne!(original.event_id, retry.event_id);
        let mut receipt = pw_audit::AuditReceipt {
            event_id: original.event_id,
            operation_id: retry.operation_id.clone(),
            phase: retry.phase.clone(),
            committed_revision: "r1".into(),
            audit_revision: "a1".into(),
            scope_hash: None,
        };
        let body = serde_json::to_vec(&receipt).map_err(|e| Error::internal(e.to_string()))?;
        assert_eq!(super::decode_audit_receipt(&retry, &body)?, receipt);
        receipt.event_id = "invalid".into();
        let body = serde_json::to_vec(&receipt).map_err(|e| Error::internal(e.to_string()))?;
        assert!(super::decode_audit_receipt(&retry, &body).is_err());
        Ok(())
    }

    #[test]
    fn audit_response_decoder_propagates_transport_status_failure() {
        let event = pw_audit::AuditEvent::new("relay.test");
        let response = pw_authclient::Response {
            status: 503,
            body: b"unavailable".to_vec(),
        };
        let result = super::decode_audit_response(&event, response);
        assert!(matches!(result, Err(Error::Unavailable(_))));
    }
}

/// Generated command reference and the documented-command check (REQ-386, REQ-387, REQ-405).
#[cfg(test)]
mod docs {
    use super::Cli;
    use clap::{CommandFactory, Parser};
    use std::path::PathBuf;

    const BIN: &str = "relay";
    const PACKAGE: &str = "pw-relay-bin";

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn cli_reference_is_current() -> Result<(), String> {
        let rendered = pw_docs::render_cli_for_package(&Cli::command(), PACKAGE);
        pw_docs::check_reference(
            &repository_root(),
            BIN,
            PACKAGE,
            &rendered,
            pw_docs::bless_requested(),
        )
    }

    #[test]
    fn documented_commands_parse() -> Result<(), String> {
        let failures = pw_docs::command_failures(&repository_root(), BIN, |argv| {
            Cli::try_parse_from(argv).map(|_| ())
        })
        .map_err(|e| e.to_string())?;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} documented `{BIN}` command(s) do not parse:\n{}",
                failures.len(),
                failures.join("\n")
            ))
        }
    }
}

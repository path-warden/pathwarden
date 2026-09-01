//! `pathward-server` — runs the selected pathwarden services under the supervisor (Requirement 20.2).
//!
//! This entrypoint wires configuration → service dependencies → supervisor, and translates
//! SIGINT/SIGTERM into a shared shutdown signal. It currently composes the Auth and Debug services
//! (the first real assembly of the verified modules); additional service roles plug into the same
//! supervisor as their socket wiring lands.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod leaf_tunnel;

use async_trait::async_trait;
use pw_auth::{AuthState, TtlCaps};
use pw_backend::{Backend, MemoryBackend};
use pw_ca::{CertAuthority, Encryptor};
use pw_ca::{Issuer, TlsCertReq};
use pw_debug::DebugState;
use pw_errs::{Error, Result};
use pw_inventory::{BackendRegistry, Registry};
use pw_join::{AllowedToken, K8sJoinToken, RateLimiter, TokenValidator};
use pw_locks::BackendLockStore;
use pw_pathways_remote::HostRegistry;
use pw_pathways_svc::{
    CaDelegator, ImmediateReadiness, Orchestrator, OrchestratorDeps, PathwayPolicy, PathwayStore,
    PathwaysSvc, PoolReadiness, ReadinessProbe,
};
use pw_proxy::Ingress;
use pw_supervisor::{Service, Supervisor};
use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const BCRYPT_COST: u32 = 12;

/// Default directory for the durable store when `proxy.data_dir` is not configured.
const DEFAULT_DATA_DIR: &str = "/var/lib/pathwarden";

/// Which persistence backend the server runs on. Durable kinds survive a restart (required for a
/// persistent CA and therefore for trusted clusters, Requirement 14); `Memory` does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendKind {
    Memory,
    Sqlite,
    // Reserved for config-selected stores; not yet constructible from this binary.
    #[allow(dead_code)]
    Postgres,
    #[allow(dead_code)]
    Dynamo,
}

impl BackendKind {
    /// Whether state written to this backend survives a process restart.
    fn is_durable(self) -> bool {
        !matches!(self, BackendKind::Memory)
    }
}

/// Decide whether the CA is persistent and enforce the production safety gate (Requirement 14).
///
/// Out of dev mode the server must run on a durable backend with a stable (non-ephemeral) encryption
/// key, so it refuses to start otherwise. In dev mode an ephemeral CA / in-memory backend is allowed
/// but the returned `persistent_ca` is `false`, which the trust-establishment path uses to refuse
/// federation (Requirement 2.8, 14.3). Returns `Ok(persistent_ca)`.
fn resolve_storage(dev: bool, ephemeral: bool, kind: BackendKind) -> Result<bool> {
    if !dev {
        if !kind.is_durable() {
            return Err(Error::bad_parameter(
                "refusing to start: a non-durable backend was selected without dev mode. Use a \
                 durable store (SQLite is the default) or pass --dev / PATHWARD_DEV=true.",
            ));
        }
        if ephemeral {
            return Err(Error::bad_parameter(
                "refusing to start: PATHWARD_ENCRYPTION_KEY is not set, so the CA would be \
                 ephemeral. Set a persistent encryption key, or pass --dev / PATHWARD_DEV=true for \
                 a development server (trusted clusters will be disabled).",
            ));
        }
    }
    Ok(!ephemeral && kind.is_durable())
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
        eprintln!("pathward-server logging initialization failed: {error}");
        return ExitCode::FAILURE;
    }

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("pathward-server failed: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Settings {
    cluster: String,
    auth_listen: String,
    proxy_listen: String,
    proxy_hostname: String,
    debug_listen: String,
}

/// Load runtime settings and the effective configuration `Root`. The `Root` is returned so the admin
/// console's configuration view/handle reflects the *actual* loaded config (Requirement 10), not a
/// synthetic one.
fn load_settings() -> Result<(Settings, pw_config::Root)> {
    // Optional `--config <path>`.
    let mut args = std::env::args().skip(1);
    let mut config_path = None;
    while let Some(arg) = args.next() {
        if arg == "--config" {
            config_path = args.next();
        }
    }

    if let Some(path) = config_path {
        let cfg = pw_config::Root::load(std::path::Path::new(&path))?;
        let settings = Settings {
            cluster: cfg.cluster_name.clone(),
            auth_listen: cfg
                .auth
                .as_ref()
                .map(|a| a.listen_addr.clone())
                .unwrap_or_else(|| "0.0.0.0:3025".to_string()),
            proxy_listen: cfg
                .proxy
                .as_ref()
                .map(|p| p.listen_addr.clone())
                .unwrap_or_else(|| "0.0.0.0:443".to_string()),
            proxy_hostname: cfg
                .proxy
                .as_ref()
                .map(|p| host_of(&p.public_addr))
                .unwrap_or_else(|| "localhost".to_string()),
            debug_listen: cfg
                .debug
                .as_ref()
                .map(|d| d.listen_addr.clone())
                .unwrap_or_else(|| "127.0.0.1:3434".to_string()),
        };
        Ok((settings, cfg))
    } else {
        let settings = Settings {
            cluster: env_or("PATHWARD_CLUSTER_NAME", "pathwarden"),
            auth_listen: env_or("PATHWARD_AUTH_LISTEN_ADDR", "0.0.0.0:3025"),
            proxy_listen: env_or("PATHWARD_PROXY_LISTEN_ADDR", "0.0.0.0:443"),
            proxy_hostname: host_of(&env_or("PATHWARD_PROXY_PUBLIC_ADDR", "localhost")),
            debug_listen: env_or("PATHWARD_DEBUG_LISTEN_ADDR", "127.0.0.1:3434"),
        };
        let root = env_effective_root(&settings);
        Ok((settings, root))
    }
}

/// The default owner-scoped `pathway-user` role, seeded as an immutable config role in the shared
/// role store so it is present for Pathway authorization and cannot be edited away via the console.
fn pathway_user_role() -> pw_rbac::Role {
    pw_rbac::Role {
        name: "pathway-user".into(),
        allow: vec![pw_rbac::Rule {
            resources: vec![pw_rbac::ResourceKind::Pathway],
            actions: vec![
                pw_rbac::Action::Create,
                pw_rbac::Action::Read,
                pw_rbac::Action::Delete,
                pw_rbac::Action::List,
            ],
            labels: pw_rbac::LabelSelector({
                let mut m = BTreeMap::new();
                m.insert("owner".into(), "{{internal.username}}".into());
                m
            }),
        }],
        deny: Vec::new(),
        session_ttl: None,
        require_mfa: false,
    }
}

/// The default cluster-wide `kube-user` role, seeded as an immutable config role so a fresh cluster
/// with the kube access service enabled has a role that actually grants Kubernetes access (mirrors
/// [`pathway_user_role`]). The kube access check is a `Read` on the `KubeCluster`; `List` is granted
/// too so the resource can also be enumerated.
fn kube_user_role() -> pw_rbac::Role {
    pw_rbac::Role {
        name: "kube-user".into(),
        allow: vec![pw_rbac::Rule {
            resources: vec![pw_rbac::ResourceKind::KubeCluster],
            actions: vec![pw_rbac::Action::Read, pw_rbac::Action::List],
            labels: pw_rbac::LabelSelector::default(),
        }],
        deny: Vec::new(),
        session_ttl: None,
        require_mfa: false,
    }
}

/// Build the effective `Root` for an env-configured (no `--config`) deployment. The required fields
/// come from the env-derived `settings`; every other field is filled by applying the same
/// `PATHWARD_*` env overrides the loader uses, so the console's config view reflects *all*
/// env-derived fields, not a synthetic subset (Requirement 12). For `--config` deployments the real
/// parsed `Root` is used instead (see [`load_settings`]).
fn env_effective_root(settings: &Settings) -> pw_config::Root {
    let public_addr = format!(
        "{}:{}",
        settings.proxy_hostname,
        port_of(&settings.proxy_listen)
    );
    let auth_addr = dial_addr(&settings.auth_listen);
    let base = format!(
        "version: v1\n\
         cluster_name: {cluster}\n\
         auth:\n  listen_addr: \"{auth_listen}\"\n\
         proxy:\n  listen_addr: \"{proxy_listen}\"\n  public_addr: \"{public_addr}\"\n  auth_addr: \"{auth_addr}\"\n\
         debug:\n  listen_addr: \"{debug_listen}\"\n\
         pathways:\n  enabled: false\n",
        cluster = settings.cluster,
        auth_listen = settings.auth_listen,
        proxy_listen = settings.proxy_listen,
        debug_listen = settings.debug_listen,
    );
    // Apply env overrides through the real loader; fall back to the bare base if an override is
    // malformed (the console still shows the required fields).
    pw_config::Root::load_str_with_env(&base, std::env::vars()).unwrap_or_else(|_| {
        pw_config::Root {
            version: "v1".to_string(),
            cluster_name: settings.cluster.clone(),
            auth: Some(pw_config::AuthConfig {
                listen_addr: settings.auth_listen.clone(),
                max_join_attempts_per_ip: None,
                cert_ttl: None,
            }),
            proxy: Some(pw_config::ProxyConfig {
                listen_addr: settings.proxy_listen.clone(),
                public_addr,
                auth_addr,
                join_token: None,
                data_dir: None,
                admin_ui_enabled: env_or("PATHWARD_PROXY_ADMIN_UI_ENABLED", "false") == "true",
            }),
            ssh: None,
            kube: None,
            app: None,
            connector: None,
            debug: Some(pw_config::DebugConfig {
                listen_addr: settings.debug_listen.clone(),
            }),
            pathways: Some(pw_config::PathwaysConfig::default()),
            sso: None,
            recording: None,
        }
    })
}

/// Strip any `:port` from an address, returning the host.
fn host_of(addr: &str) -> String {
    match addr.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => h.to_string(),
        _ => addr.to_string(),
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn optional_env(key: &str) -> Result<Option<String>> {
    match std::env::var(key) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::bad_parameter(format!(
            "environment variable {key} is not valid Unicode"
        ))),
    }
}

/// Construct the Kubernetes ServiceAccount delegated-join token from the environment, or `None` when
/// `PATHWARD_JOIN_K8S_JWKS` is unset (the method is simply not offered — a request that declares it is
/// then denied). The JWKS value is treated as inline JSON when it begins with `{`, otherwise as a path
/// to read. A malformed or unreadable JWKS is a fatal startup error, never a silent disable
/// (specs/kubernetes-serviceaccount-join; REQ-153/162). These variables use the `JOIN` first token, so
/// they stay out of the `PATHWARD_<SECTION>_<KEY>` config-override namespace and are read directly.
fn build_k8s_join() -> pw_errs::Result<Option<Arc<K8sJoinToken>>> {
    let jwks_src = env_or("PATHWARD_JOIN_K8S_JWKS", "");
    let jwks_src = jwks_src.trim();
    if jwks_src.is_empty() {
        return Ok(None);
    }
    let jwks_json = if jwks_src.starts_with('{') {
        jwks_src.to_string()
    } else {
        std::fs::read_to_string(jwks_src)
            .map_err(|e| Error::bad_parameter(format!("read k8s join JWKS file {jwks_src}: {e}")))?
    };
    let list = |key: &str, default: &str| -> Vec<String> {
        env_or(key, default)
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let issuer = env_or("PATHWARD_JOIN_K8S_ISSUER", "https://kubernetes.default.svc");
    let audiences = list("PATHWARD_JOIN_K8S_AUDIENCES", "");
    let subjects = list("PATHWARD_JOIN_K8S_SUBJECTS", "");
    let roles = list("PATHWARD_JOIN_K8S_ROLES", "node");
    if subjects.is_empty() {
        tracing::warn!(
            "PATHWARD_JOIN_K8S_JWKS is set but PATHWARD_JOIN_K8S_SUBJECTS is empty: every Kubernetes \
             join will be denied (fail-closed)"
        );
    }
    let subject_count = subjects.len();
    let token = K8sJoinToken::from_jwks_json(issuer, audiences, &jwks_json, subjects, roles)?;
    tracing::info!(
        "Kubernetes ServiceAccount join enabled ({subject_count} subject(s) allowlisted)"
    );
    Ok(Some(Arc::new(token)))
}

fn port_of(addr: &str) -> String {
    addr.rsplit_once(':')
        .map(|(_, p)| p.to_string())
        .unwrap_or_else(|| "443".to_string())
}

/// Build the Pathways orchestrator when `PATHWARD_PATHWAYS_ENABLED=true`, else `None`.
///
/// Registers the mock + firecracker + remote backends and a permissive default resource policy.
/// Shares `locks`/`audit`/`pool`/`hosts`/`rbac` with the rest of the server so revocation, audit,
/// readiness, host registration, and authorization are coherent.
// Each parameter is a distinct shared handle wired from `run()`; bundling them into a one-off struct
// would not improve clarity.
#[allow(clippy::too_many_arguments)]
fn build_orchestrator(
    settings: &Settings,
    backend: Arc<dyn Backend>,
    ca: Arc<CertAuthority>,
    locks: Arc<BackendLockStore>,
    audit: Arc<dyn pw_audit::Log>,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Arc<HostRegistry>,
    // The shared cluster checker (a DynamicChecker backed by the role store), so console role edits
    // affect Pathway authorization without a restart (Requirement 8.4).
    rbac: Arc<dyn pw_rbac::Checker>,
) -> Result<Option<Arc<Orchestrator>>> {
    if env_or("PATHWARD_PATHWAYS_ENABLED", "false") != "true" {
        return Ok(None);
    }
    use pw_pathways::{Capabilities, ImageKind, NetworkMode};

    let default_backend = env_or("PATHWARD_PATHWAYS_DEFAULT_BACKEND", "mock");

    // VM backend registry: local mock + local firecracker + remote (host-agent) backend.
    let mut reg = pw_pathways::BackendRegistry::new();
    reg.register(Arc::new(pw_pathways::MockBackend::new("mock")));
    reg.register(Arc::new(pw_pathways_firecracker::FirecrackerBackend::new(
        Default::default(),
    )));
    // Should-tier backends drop in via the same registry with no core change (Requirement 14.5).
    reg.register(Arc::new(
        pw_pathways_cloud_hypervisor::CloudHypervisorBackend::new(Default::default()),
    ));
    reg.register(Arc::new(pw_pathways_qemu::QemuBackend::new(
        Default::default(),
    )));
    reg.register(Arc::new(pw_pathways_kata::KataBackend::new(
        Default::default(),
    )));
    let remote_caps = Capabilities {
        image_kinds: vec![ImageKind::KernelRootfs, ImageKind::Oci],
        network_modes: vec![NetworkMode::Tap, NetworkMode::InMemory],
        max_vcpus: 0,
        max_mem_mib: 0,
        max_disk_mib: 0,
        supports_restricted_egress: true,
        supports_snapshot: false,
    };
    reg.register(Arc::new(pw_pathways_remote::RemoteBackend::new(
        "remote",
        hosts,
        remote_caps,
        BTreeMap::new(),
    )));

    // Default resource policy for the `pathway-user` role.
    let mut role_limits = BTreeMap::new();
    role_limits.insert(
        "pathway-user".to_string(),
        pw_config::PathwayLimitsConfig {
            backends: vec![
                "mock".into(),
                "firecracker".into(),
                "cloud-hypervisor".into(),
                "qemu".into(),
                "kata".into(),
                "remote".into(),
            ],
            max_vcpus: 8,
            max_mem_mib: 8192,
            max_disk_mib: 0,
            max_per_owner: 5,
            egress_modes: vec!["restricted".into(), "unrestricted".into()],
            delegatable_roles: Vec::new(),
        },
    );
    let cfg = pw_config::PathwaysConfig {
        enabled: true,
        default_backend: Some(default_backend.clone()),
        max_total: Some(100),
        role_limits,
        ..Default::default()
    };
    let policy = PathwayPolicy::from_config(&cfg)?;

    let readiness_timeout = Duration::from_secs(
        env_or("PATHWARD_PATHWAYS_READINESS_TIMEOUT_SECS", "60")
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .unwrap_or(60),
    );
    let proxy_addr = format!(
        "{}:{}",
        settings.proxy_hostname,
        port_of(&settings.proxy_listen)
    );

    // Readiness composition: production waits for the in-VM agent to register its tunnel; a mock/dev
    // deployment (no real guest agent) can opt out so `create` returns as soon as the backend boots.
    let readiness: Arc<dyn ReadinessProbe> =
        if env_or("PATHWARD_PATHWAYS_REQUIRE_TUNNEL", "true") == "false" {
            Arc::new(ImmediateReadiness)
        } else {
            Arc::new(PoolReadiness::new(pool))
        };

    let orch = Orchestrator::new(OrchestratorDeps {
        backends: reg,
        store: PathwayStore::new(backend),
        rbac,
        locks: locks.clone(),
        audit,
        delegator: Arc::new(CaDelegator::new(ca, locks, settings.cluster.clone())),
        readiness,
        policy,
        proxy_addr,
        proxy_sni: settings.proxy_hostname.clone(),
        readiness_timeout,
        default_backend: Some(default_backend),
        // Wired to the live config handle when the admin console is assembled (Task 15).
        config: None,
    });
    Ok(Some(Arc::new(orch)))
}

async fn run() -> Result<()> {
    let (settings, config_root) = load_settings()?;
    tracing::info!(cluster = %settings.cluster, "starting pathward-server");

    // Dev mode (default off) permits an ephemeral in-memory deployment; production defaults to a
    // durable SQLite store (Requirement 14.5). Recognized via `--dev` or `PATHWARD_DEV=true`.
    let dev = env_or("PATHWARD_DEV", "false") == "true" || std::env::args().any(|a| a == "--dev");
    // Postgres is selected by providing its URL; it is the only multi-instance-capable backend.
    let pg_url = optional_env("PATHWARD_PG_URL")?.filter(|value| !value.is_empty());
    let kind = if dev {
        BackendKind::Memory
    } else if pg_url.is_some() {
        BackendKind::Postgres
    } else {
        BackendKind::Sqlite
    };

    // Instance-count contract (Requirement 7.6-7.7): only Postgres provides the cross-instance
    // coordination (LISTEN/NOTIFY watch fan-out, sequence-unique CAS, leader-elected sweep). Refuse a
    // horizontally-scaled deployment on a single-node backend rather than silently violating it.
    if env_or("PATHWARD_MULTI_INSTANCE", "false") == "true"
        && !matches!(kind, BackendKind::Postgres)
    {
        return Err(Error::bad_parameter(
            "PATHWARD_MULTI_INSTANCE requires the Postgres backend (set PATHWARD_PG_URL); \
             SQLite and in-memory are single-node only",
        ));
    }

    // Select the backend. SQLite lives under the configured `data_dir` (created if missing).
    let backend: Arc<dyn Backend> = match kind {
        BackendKind::Memory => MemoryBackend::new(),
        BackendKind::Sqlite => {
            let data_dir = config_root
                .proxy
                .as_ref()
                .and_then(|p| p.data_dir.clone())
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| DEFAULT_DATA_DIR.to_string());
            std::fs::create_dir_all(&data_dir)
                .map_err(|e| Error::internal(format!("create data_dir {data_dir}: {e}")))?;
            let path = format!("{data_dir}/pathwarden.db");
            tracing::info!(%path, "opening durable SQLite store");
            pw_backend_sqlite::SqliteBackend::open(&path).await?
        }
        BackendKind::Postgres => {
            let url = pg_url.clone().ok_or_else(|| {
                Error::bad_parameter("PATHWARD_PG_URL required for the Postgres backend")
            })?;
            tracing::info!("connecting to Postgres store (cross-instance coordination active)");
            pw_backend_pg::PgBackend::connect(&url).await?
        }
        BackendKind::Dynamo => {
            return Err(Error::bad_parameter(
                "the DynamoDB backend is workspace-excluded; use Postgres (PATHWARD_PG_URL) or SQLite",
            ));
        }
    };

    // Fail closed on a missing encryption key unless dev mode explicitly opts into an ephemeral key
    // (teleport-parity-hardening Req 4.1-4.4); `dev` is the single explicit insecure opt-in.
    let enc = Encryptor::from_env_strict(dev)?;
    // Enforce the production safety gate and learn whether the CA is durable (Requirement 14).
    let persistent_ca = resolve_storage(dev, enc.ephemeral, kind)?;
    if !persistent_ca {
        tracing::warn!(
            "running with an EPHEMERAL CA (dev mode): cluster state will not survive a restart and \
             trusted clusters are disabled"
        );
    }
    // Load-or-init the CA from the backend so the same CA keys are restored across restarts
    // (Requirement 14). On a durable backend with a stable encryption key this is persistent.
    let ca = Arc::new(
        CertAuthority::load_or_init(settings.cluster.clone(), enc, backend.clone()).await?,
    );

    // Optional bootstrap: write an admin certificate for pathwardctl to a directory.
    if let Some(dir) = optional_env("PATHWARD_BOOTSTRAP_ADMIN_DIR")? {
        let admin = ca
            .issue_tls(TlsCertReq {
                username: "admin".to_string(),
                roles: vec!["admin".to_string()],
                traits: Default::default(),
                cluster: settings.cluster.clone(),
                ttl: Duration::from_secs(24 * 3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
            })
            .await?;
        std::fs::create_dir_all(&dir)
            .map_err(|e| Error::internal(format!("bootstrap dir: {e}")))?;
        std::fs::write(format!("{dir}/admin-cert.pem"), &admin.cert_pem)
            .map_err(|e| Error::internal(format!("write admin cert: {e}")))?;
        std::fs::write(format!("{dir}/admin-key.pem"), &admin.key_pem)
            .map_err(|e| Error::internal(format!("write admin key: {e}")))?;
        tracing::warn!("bootstrap admin certificate written to {dir} (dev only)");
    }

    // Dev join token (configure real tokens via the auth config in production).
    let token = env_or("PATHWARD_JOIN_TOKEN", "dev-token");
    let roles = env_or("PATHWARD_JOIN_ROLES", "node,app,proxy,bot")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    // Roles a bot joining with this token may impersonate (the authority for app-cert issuance). Empty
    // by default; set PATHWARD_JOIN_IMPERSONATE_ROLES (e.g. "app") to let a connector mint app certs.
    let impersonate_roles = env_or("PATHWARD_JOIN_IMPERSONATE_ROLES", "")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if !impersonate_roles.is_empty() {
        tracing::warn!(
            "PATHWARD_JOIN_IMPERSONATE_ROLES is set ({}): every bot joining with this token may \
             impersonate these roles — intended for dev/test, not production",
            impersonate_roles.join(",")
        );
    }
    let allowed = AllowedToken::from_plaintext(&token, roles, BCRYPT_COST)?
        .with_impersonate(impersonate_roles);
    // Enable the dynamic node-token path so admin-minted, per-relay join tokens (specs/resources-
    // console; Requirement 4) are accepted at join in addition to the static configured token.
    let validator =
        Arc::new(TokenValidator::new(vec![allowed], backend.clone()).with_dynamic(true));
    // Kubernetes ServiceAccount delegated join (specs/kubernetes-serviceaccount-join); `None` unless a
    // JWKS is configured. A malformed JWKS fails startup here rather than silently disabling the method.
    let k8s_join = build_k8s_join()?;

    let (jwt_priv, jwt_pubs) = ca.jwt_signing_material()?;
    let jwt_pub_vecs: Vec<Vec<u8>> = jwt_pubs.iter().map(|p| p.as_bytes().to_vec()).collect();
    let web_sessions = Arc::new(pw_websession::Manager::new(
        backend.clone(),
        jwt_priv.as_bytes(),
        &jwt_pub_vecs,
        settings.cluster.clone(),
    )?);
    let webauthn = Arc::new(pw_webauthn::BackendManager::new(
        backend.clone(),
        settings.proxy_hostname.clone(),
    ));

    // Shared dependencies between the auth handlers, the proxy dispatch, and the Pathways
    // orchestrator (so locks, audit, the relay pool, and the host registry are one instance each).
    let locks = Arc::new(BackendLockStore::new(backend.clone()));
    // Durable, append-only audit log: every event is persisted to the backend and survives restarts
    // (Requirement 6.1-6.3). `MetricsLog` wraps it so cumulative counters (cert-issued / auth-failure
    // / pathway-created) increment as a side effect of emission with no handler changes, and `search`
    // delegates to the durable store so the admin console reads persisted history.
    let audit_store = Arc::new(pw_audit::BackendLog::new(backend.clone()));
    let metrics = Arc::new(pw_metrics::Metrics::new());
    let audit: Arc<dyn pw_audit::Log> =
        Arc::new(pw_audit::MetricsLog::new(audit_store, metrics.clone()));
    let pool = Arc::new(pw_tunnel::RelayPool::new());
    let hosts = Arc::new(HostRegistry::new());

    // Session recording (specs/session-recording). Build the recorder + retention from config; when
    // disabled this is inert and no sweep runs (REQ-037). The recorder is consumed by the SSH access
    // service once its listener is wired (pathwarden-rust-port task 11.4); it is constructed and its
    // crash-recovery pass run here so recording is validated and recovered at startup regardless.
    let recording_cfg = config_root.recording.clone().unwrap_or_default();
    let (session_recorder, retention_period): (
        Option<Arc<dyn pw_session::Recorder>>,
        Option<Duration>,
    ) =
        if recording_cfg.enabled {
            match pw_recording::recover_interrupted(&backend).await {
                Ok(n) if n > 0 => {
                    tracing::warn!("recovered {n} interrupted recording(s) from a prior run")
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("recording recovery failed: {e}"),
            }
            let policy = match recording_cfg.failure_policy {
                pw_config::FailurePolicy::BestEffort => pw_recording::FailurePolicy::BestEffort,
                pw_config::FailurePolicy::Strict => pw_recording::FailurePolicy::Strict,
            };
            let backend_rec = pw_recording::BackendRecorder::new(
                backend.clone(),
                audit.clone(),
                recording_cfg.max_recording_bytes,
            );
            let recorder: Arc<dyn pw_session::Recorder> = Arc::new(
                pw_recording::PolicyRecorder::new(Arc::new(backend_rec), audit.clone(), policy),
            );
            tracing::info!(
                "session recording enabled (policy {:?})",
                recording_cfg.failure_policy
            );
            (Some(recorder), recording_cfg.retention_duration()?)
        } else {
            (None, None)
        };
    // Terminator for the Pathway reverse recording channel: decodes agent frames into the shared
    // durable recorder (specs/session-recording §3.4). Wired into the proxy `Enforcement` below.
    let recording_terminator: Option<Arc<dyn pw_tunnel::ChannelHandler>> =
        session_recorder.as_ref().map(|r| {
            Arc::new(RecordingTerminator {
                recorder: r.clone(),
            }) as Arc<dyn pw_tunnel::ChannelHandler>
        });

    // One role store backs both the orchestrator's authorization and the admin console, so role
    // edits made through the console take effect on Pathway decisions without a restart
    // (Requirement 8.4). Built-in + the `pathway-user` config role are immutable; the console manages
    // additional editable roles. Its `DynamicChecker` is the cluster's authoritative checker.
    let role_store = pw_rbac::BackendRoleStore::new(
        backend.clone(),
        vec![pathway_user_role(), kube_user_role()],
    )
    .await?;

    // Trusted-cluster (federation) trust store + single-use join tokens, shared with the auth
    // handlers (and, later, the leaf tunnel dialer and the dynamic tunnel verifier).
    let trust = Arc::new(pw_federation::TrustStore::new(backend.clone()));
    let fed_tokens = Arc::new(pw_federation::FederationTokens::new(backend.clone()));

    let pathways = build_orchestrator(
        &settings,
        backend.clone(),
        ca.clone(),
        locks.clone(),
        audit.clone(),
        pool.clone(),
        hosts.clone(),
        role_store.checker(),
    )?;
    if pathways.is_some() {
        tracing::info!("Pathways orchestrator enabled");
    }

    // Proxy public coordinates baked into generated relay YAML / federation leaf config. Same shape
    // as the orchestrator's injected proxy_addr and the config's proxy.public_addr.
    let proxy_public_addr = format!(
        "{}:{}",
        settings.proxy_hostname,
        port_of(&settings.proxy_listen)
    );
    let proxy_sni = settings.proxy_hostname.clone();

    // The public address a kubectl client reaches the kube access listener at, for kubeconfigs issued
    // by `POST /kube/v1/kubeconfig` (Requirement 12.3). `Some` only when the kube access service will
    // actually run (both listen + upstream set), so a kubeconfig never points at a dead port.
    let kube_public_addr = {
        let listen = env_or("PATHWARD_KUBEACCESS_LISTEN", "");
        let upstream = env_or("PATHWARD_KUBEACCESS_UPSTREAM", "");
        if listen.is_empty() || upstream.is_empty() {
            None
        } else {
            Some(format!("{}:{}", settings.proxy_hostname, port_of(&listen)))
        }
    };

    let auth_state = Arc::new(AuthState {
        ca: ca.clone(),
        validator,
        rate: Arc::new(RateLimiter::default_limits()),
        locks: locks.clone(),
        registry: Arc::new(BackendRegistry::new(backend.clone())),
        backend: backend.clone(),
        audit: audit.clone(),
        web_sessions: web_sessions.clone(),
        webauthn,
        // SCIM provisioning token from the environment; absent → SCIM disabled (deny-all, Req 3.1).
        scim_token: optional_env("PATHWARD_SCIM_TOKEN")?.filter(|value| !value.is_empty()),
        group_role_bindings: Default::default(),
        cluster: settings.cluster.clone(),
        caps: TtlCaps::default(),
        join_cert_ttl: Duration::from_secs(12 * 3600),
        pathways: pathways.clone(),
        // The same shared dynamic checker the orchestrator uses, so console role edits affect auth
        // decisions live (Requirement 11). App RBAC enforcement is opt-in.
        checker: role_store.checker(),
        roles: role_store.clone(),
        enforce_app_rbac: env_or("PATHWARD_RBAC_ENFORCE_APP", "false") == "true",
        trust: trust.clone(),
        fed_tokens: fed_tokens.clone(),
        persistent_ca,
        proxy_public_addr: proxy_public_addr.clone(),
        proxy_sni: proxy_sni.clone(),
        kube_public_addr,
        k8s_join,
    });

    // Provision the proxy's TLS server cert in-process from the CA (combined auth+proxy deployment).
    let proxy_cert = ca
        .issue_tls(TlsCertReq {
            username: settings.proxy_hostname.clone(),
            roles: vec!["proxy".to_string()],
            traits: Default::default(),
            cluster: settings.cluster.clone(),
            ttl: Duration::from_secs(12 * 3600),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
        })
        .await?;
    let ca_pems = ca.ca_certs(pw_ca::CaType::Tls).await?;
    let ingress = Arc::new(Ingress::from_pem(
        &proxy_cert.cert_pem,
        &proxy_cert.key_pem,
        &ca_pems,
    )?);

    // Trust the host CAs of every currently-enabled remote cluster on the tunnel listener, and keep
    // that set live by watching the `/remote_clusters/` keyspace: enabling/disabling/deleting a leaf
    // (via the auth API) reloads the verifier, so a revoked leaf's tunnels stop being accepted with
    // no restart (specs/trusted-clusters; Requirement 3.2, 6.2, 7.2).
    reload_remote_ca_anchors(&ingress, &trust, &pool).await;

    let mut debug_state = DebugState::new();

    // Local web-user store + bootstrap (specs/admin-console-completion Req 1-3). Ensures a fresh
    // cluster is loginable from a browser: an env-provided admin, else a generated one logged once.
    let web_users = Arc::new(pw_webuser::WebUserStore::new(backend.clone(), BCRYPT_COST));
    let env_admin = match (
        std::env::var("PATHWARD_WEB_ADMIN_USER"),
        std::env::var("PATHWARD_WEB_ADMIN_PASSWORD"),
    ) {
        (Ok(u), Ok(p)) if !u.is_empty() && !p.is_empty() => Some((u, p)),
        _ => None,
    };
    if let Some(password) = web_users.ensure_admin_bootstrap(env_admin).await? {
        tracing::warn!(
            "no web admin configured; created web user 'admin' with generated password: {password} \
             — log in and change it immediately (set PATHWARD_WEB_ADMIN_USER/PASSWORD to avoid this)"
        );
    }

    // Optional OIDC SSO connectors (Requirement 14). Resolved from config (explicit endpoints or
    // discovery); shared by the login flow and the connectors view. Empty when no SSO is configured.
    let sso_cfg = config_root.sso.clone().unwrap_or_default();
    let (oidc_connectors, connector_infos) = pw_webadmin::build_connectors(&sso_cfg).await;
    let oidc = Arc::new(oidc_connectors);
    let connectors = Arc::new(connector_infos);
    if !connectors.is_empty() {
        tracing::info!("loaded {} SSO connector(s)", connectors.len());
    }

    // Assemble the admin console when enabled. All handles are shared with the running services so
    // the console reflects live state. Login always works (below) regardless of this flag.
    let admin_ui_enabled = env_or("PATHWARD_PROXY_ADMIN_UI_ENABLED", "false") == "true";
    let console = if admin_ui_enabled {
        // Inspect/stage against the real effective config (Requirement 12), merging any previously
        // staged pending-restart patches over it.
        let config_handle =
            Arc::new(pw_config::ConfigHandle::restore(config_root.clone(), backend.clone()).await?);
        let admin_state = Arc::new(pw_webadmin::AdminState {
            sessions: web_sessions.clone(),
            // The same checker/store the orchestrator authorizes against, so edits are live.
            checker: role_store.checker(),
            roles: role_store.clone(),
            relays: pool.clone(),
            hosts: hosts.clone(),
            pathways: pathways.clone(),
            connectors: connectors.clone(),
            config: config_handle,
            metrics: metrics.clone(),
            audit: audit.clone(),
            backend: backend.clone(),
            recordings: Arc::new(pw_recording::RecordingStore::new(backend.clone())),
            locks: locks.clone(),
            web_users: web_users.clone(),
            health: Arc::new(pw_webadmin::BackendHealth {
                backend: backend.clone(),
            }),
            cluster: settings.cluster.clone(),
            persistent_ca,
            proxy_public_addr: proxy_public_addr.clone(),
            proxy_sni: proxy_sni.clone(),
        });
        // The debug `/metrics` endpoint serves the same snapshot the console does.
        debug_state.set_metrics(Arc::new(pw_webadmin::AdminMetricsSource {
            state: admin_state.clone(),
        }));
        tracing::info!("admin web console enabled on the proxy ingress (/web/admin)");
        Some(pw_webadmin::console_app(admin_state))
    } else {
        None
    };
    let debug_state = Arc::new(debug_state);

    // The unified browser web app: login/portal always, console merged when enabled.
    let web_state = Arc::new(pw_webadmin::WebState {
        sessions: web_sessions.clone(),
        web_users: web_users.clone(),
        connectors: connectors.clone(),
        oidc,
        login_state: Arc::new(pw_webadmin::LoginStateStore::new(
            backend.clone(),
            Duration::from_secs(600),
        )),
        // Throttle failed local logins: 10 attempts per 60s per username.
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(12 * 3600),
        cluster: settings.cluster.clone(),
    });
    let web = Some(pw_webadmin::web_app(web_state, console));

    let mut supervisor = Supervisor::new();
    supervisor.register(Box::new(AuthSvc {
        state: auth_state,
        listen: settings.auth_listen.clone(),
    }));
    supervisor.register(Box::new(ProxySvc {
        ingress: ingress.clone(),
        pool: pool.clone(),
        // Only register host agents into the registry when Pathways is enabled.
        hosts: pathways.as_ref().map(|_| hosts.clone()),
        listen: settings.proxy_listen.clone(),
        auth_addr: dial_addr(&settings.auth_listen),
        web,
        enforcement: pw_proxy::Enforcement {
            recording_terminator,
            resolver: Some(Arc::new(RelayDefResolver {
                backend: backend.clone(),
            })),
            locks: Some(locks.clone()),
            audit: Some(audit.clone()),
        },
    }));
    if let Some(orch) = &pathways {
        supervisor.register(Box::new(PathwaysSvc::new(orch.clone())));
    }
    supervisor.register(Box::new(DebugSvc {
        state: debug_state,
        listen: settings.debug_listen.clone(),
    }));

    // SSH access service on the configured listen addr (opt-in via PATHWARD_SSHACCESS_LISTEN, e.g.
    // "0.0.0.0:3022"). Serves cert-authenticated SSH to the local host with recording + live lock
    // kill (pathwarden-rust-port task 11.4), a CA-provisioned auto-renewed host certificate (task
    // 11.1), and inventory registration of the node. Off by default so existing deployments are
    // unchanged.
    let ssh_access_listen = env_or("PATHWARD_SSHACCESS_LISTEN", "");
    if !ssh_access_listen.is_empty() {
        let ssh_ca_pems = ca.ca_certs(pw_ca::CaType::Ssh).await?;
        let ssh_recorder: Arc<dyn pw_session::Recorder> = session_recorder
            .clone()
            .unwrap_or_else(|| Arc::new(pw_session::NoopRecorder));
        let node_name = env_or("PATHWARD_SSHACCESS_NODE", &settings.proxy_hostname);
        let host_issuer: Arc<dyn pw_ssh::host::HostCertIssuer> =
            Arc::new(CaHostIssuer { ca: ca.clone() });
        let registry: Arc<dyn Registry> = Arc::new(BackendRegistry::new(backend.clone()));
        tracing::info!("SSH access service enabled on {ssh_access_listen} (node {node_name})");
        supervisor.register(Box::new(SshAccessSvc {
            listen: ssh_access_listen,
            ssh_ca_pems,
            recorder: ssh_recorder,
            locks: locks.clone(),
            node_name,
            host_issuer,
            host_dir: ssh_host_dir(&config_root)?,
            registry,
        }));
    }

    // Kubernetes access service: a terminating mTLS listener (opt-in via PATHWARD_KUBEACCESS_LISTEN,
    // e.g. "0.0.0.0:3026"). Verifies the client certificate against the cluster CA, derives identity
    // from it, enforces the RBAC kube check, and forwards to the upstream API server
    // (PATHWARD_KUBEACCESS_UPSTREAM) with impersonation headers (Requirement 12). Off by default.
    // NOTE: the prefix is `KUBEACCESS` not `KUBE` on purpose — `PATHWARD_KUBE_*` would be routed into
    // the `kube` config section by the env-override path (which denies unknown fields), breaking the
    // whole config parse (the same collision the SSH access service avoids with `SSHACCESS`).
    let kube_listen = env_or("PATHWARD_KUBEACCESS_LISTEN", "");
    if !kube_listen.is_empty() {
        let kube_upstream = env_or("PATHWARD_KUBEACCESS_UPSTREAM", "");
        if kube_upstream.is_empty() {
            tracing::warn!(
                "PATHWARD_KUBEACCESS_LISTEN is set but PATHWARD_KUBEACCESS_UPSTREAM is empty; kube access disabled"
            );
        } else {
            let server_cfg = pw_tls::server_config(
                &proxy_cert.cert_pem,
                &proxy_cert.key_pem,
                &ca_pems,
                &[b"http/1.1"],
            )?;
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
            let verifier = Arc::new(pw_kube::verify::KubeCertVerifier::from_pem(&ca_pems)?);
            let cluster_name = env_or("PATHWARD_KUBEACCESS_CLUSTER", &settings.cluster);
            let role_kube_groups =
                parse_role_kube_groups(&env_or("PATHWARD_KUBEACCESS_ROLE_GROUPS", ""));
            let checker: Arc<dyn pw_rbac::Checker> = role_store.checker();
            let registry: Arc<dyn Registry> = Arc::new(BackendRegistry::new(backend.clone()));
            tracing::info!(
                "kube access service enabled on {kube_listen} (cluster {cluster_name}, upstream {kube_upstream})"
            );
            supervisor.register(Box::new(KubeAccessSvc {
                listen: kube_listen,
                acceptor,
                verifier,
                checker,
                cluster_name,
                role_kube_groups,
                upstream_addr: kube_upstream,
                registry,
                audit: audit.clone(),
            }));
        }
    }

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    // Retention sweep for recordings, when a retention period is configured (REQ-033/035).
    if let Some(period) = retention_period {
        spawn_retention_sweep(backend.clone(), audit.clone(), period, shutdown.clone());
        tracing::info!(
            "recording retention sweep enabled ({}s period)",
            period.as_secs()
        );
    }

    // Keep the tunnel verifier + relay pool live by watching the `/remote_clusters/` keyspace:
    // enabling/disabling/deleting a leaf reloads the verifier and evicts revoked tunnels with no
    // restart (specs/trusted-clusters; Requirement 3.2, 6.2, 7.2).
    spawn_remote_ca_watcher(
        ingress.clone(),
        trust.clone(),
        backend.clone(),
        pool.clone(),
        shutdown.clone(),
    );

    // Keep the proxy's client-cert verifiers current across CA rotation (Requirement 1.6): a cert
    // signed by a newly-active CA key must still verify, with no restart. The combined server shares
    // the CA, so poll its active TLS CA set and rebuild the ingress verifiers on change.
    {
        let ca_dyn: Arc<dyn pw_ca::Issuer> = ca.clone();
        spawn_ca_rotation_watcher(ingress.clone(), ca_dyn, ca_pems.clone(), shutdown.clone());
    }

    // When this server is a leaf (has enabled trusted clusters), maintain outbound reverse tunnels
    // to each root and serve cross-cluster channels into the local relay pool. Only enabled with a
    // persistent CA — federation cannot be established otherwise (Requirement 14.3).
    // Declarative startup join: if configured to trust a root via env (Helm/config), perform the
    // handshake once before bringing up the dialer (specs/trusted-clusters; Requirement 2).
    if persistent_ca {
        if let Some(token) = optional_env("PATHWARD_FEDERATION_TOKEN")? {
            if !token.is_empty() {
                let join = leaf_tunnel::BootstrapJoin {
                    name: env_or("PATHWARD_FEDERATION_NAME", "root"),
                    root_proxy_addr: env_or("PATHWARD_FEDERATION_ROOT_ADDR", ""),
                    tunnel_addr: env_or("PATHWARD_FEDERATION_TUNNEL_ADDR", ""),
                    token,
                    role_map: leaf_tunnel::parse_role_map(&env_or(
                        "PATHWARD_FEDERATION_ROLE_MAP",
                        "",
                    )),
                };
                let ca_dyn: Arc<dyn pw_ca::Issuer> = ca.clone();
                if let Err(e) =
                    leaf_tunnel::bootstrap_join(&ca_dyn, &trust, &settings.cluster, join).await
                {
                    tracing::warn!("federation: bootstrap join failed: {e}");
                }
            }
        }
    }

    if persistent_ca {
        Arc::new(leaf_tunnel::LeafTunnels {
            ca: ca.clone(),
            checker: role_store.checker(),
            trust: trust.clone(),
            pool: pool.clone(),
            backend: backend.clone(),
            cluster: settings.cluster.clone(),
        })
        .spawn(shutdown.clone());
    }

    tracing::info!(
        auth = %settings.auth_listen,
        proxy = %settings.proxy_listen,
        debug = %settings.debug_listen,
        "services starting"
    );
    supervisor.run(shutdown).await
}

/// Reconcile the proxy tunnel verifier and relay pool with the current remote (leaf) clusters:
/// trust the host CAs of every *enabled* remote on the tunnel listener, and evict any live leaf
/// tunnel whose remote is now disabled or deleted so the root both refuses new tunnels AND closes
/// existing ones and stops routing to it (Requirement 7.2).
async fn reload_remote_ca_anchors(
    ingress: &Arc<Ingress>,
    trust: &Arc<pw_federation::TrustStore>,
    pool: &Arc<pw_tunnel::RelayPool>,
) {
    let remotes = match trust.list_remote().await {
        Ok(remotes) => remotes,
        Err(e) => {
            tracing::warn!("federation: listing remote clusters failed: {e}");
            return;
        }
    };
    let enabled: std::collections::HashSet<String> = remotes
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.name.clone())
        .collect();
    let pems = remotes
        .into_iter()
        .filter(|r| r.enabled)
        .flat_map(|r| r.leaf_host_ca_pems)
        .collect::<Vec<_>>();
    if let Err(e) = ingress.reload_tunnel_root_pems(&pems) {
        tracing::warn!("federation: reloading tunnel CA anchors failed: {e}");
    }
    // Close any leaf tunnel whose remote record is no longer enabled (disabled or deleted).
    let ids: Vec<String> = pool.list().into_iter().map(|r| r.id).collect();
    for id in leaf_tunnels_to_evict(&ids, &enabled) {
        tracing::info!(relay = %id, "federation: closing tunnel for disabled/removed leaf");
        pool.remove(&id);
    }
}

/// Pure tear-down decision (Requirement 7.2): of the relay-pool ids, return the `leaf/<name>`
/// tunnels whose `<name>` is not in the currently-enabled remote-cluster set, so a disabled or
/// deleted leaf's existing tunnel is closed (not just refused on the next connect).
fn leaf_tunnels_to_evict(
    pool_ids: &[String],
    enabled: &std::collections::HashSet<String>,
) -> Vec<String> {
    pool_ids
        .iter()
        .filter(|id| {
            id.strip_prefix("leaf/")
                .map(|name| !enabled.contains(name))
                .unwrap_or(false)
        })
        .cloned()
        .collect()
}

/// Watch for CA rotation and rebuild the proxy's client-cert verifiers so a certificate signed by any
/// currently-active CA key still verifies with no restart (Requirement 1.6). The combined server
/// shares the CA, so this polls its active TLS CA set and reloads the ingress on change (rotation is
/// rare; the poll is cheap relative to a backend watch and needs no extra keyspace).
fn spawn_ca_rotation_watcher(
    ingress: Arc<Ingress>,
    ca: Arc<dyn pw_ca::Issuer>,
    initial: Vec<String>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    tokio::spawn(async move {
        let mut current = initial;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
            }
            match ca.ca_certs(pw_ca::CaType::Tls).await {
                Ok(pems) if pems != current => match ingress.reload_ca_root_pems(&pems) {
                    Ok(()) => {
                        tracing::info!("ca rotation: proxy client-cert verifiers reloaded");
                        current = pems;
                    }
                    Err(e) => tracing::warn!("ca rotation: reloading proxy verifiers failed: {e}"),
                },
                Ok(_) => {}
                Err(e) => tracing::warn!("ca rotation: fetching active CA set failed: {e}"),
            }
        }
    });
}

/// Watch the remote-cluster keyspace and reconcile on any change, so trust add/enable/disable/delete
/// take effect with no restart (Requirement 7.2). The watch is re-established with a short backoff if
/// the backend stream ends, so a transient backend blip does not permanently freeze reconciliation.
fn spawn_remote_ca_watcher(
    ingress: Arc<Ingress>,
    trust: Arc<pw_federation::TrustStore>,
    backend: Arc<dyn Backend>,
    pool: Arc<pw_tunnel::RelayPool>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            let mut watcher = match backend.watch(pw_federation::REMOTE_PREFIX).await {
                Ok(w) => w,
                Err(e) => {
                    tracing::warn!("federation: cannot watch remote clusters: {e}");
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => continue,
                    }
                }
            };
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    ev = watcher.next() => match ev {
                        Some(_) => reload_remote_ca_anchors(&ingress, &trust, &pool).await,
                        None => {
                            tracing::warn!("federation: remote-cluster watch ended; re-establishing");
                            break;
                        }
                    }
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
        }
    });
}

/// Turn a listen address into a dial address (replace a wildcard host with loopback).
fn dial_addr(listen: &str) -> String {
    if let Some((host, port)) = listen.rsplit_once(':') {
        if host.is_empty() || host == "0.0.0.0" || host == "::" {
            return format!("127.0.0.1:{port}");
        }
    }
    listen.to_string()
}

/// A [`pw_tunnel::ChannelHandler`] terminating the Pathway reverse recording channel: it decodes the
/// agent's recording frames into calls on the shared durable recorder (specs/session-recording §3.4).
struct RecordingTerminator {
    recorder: Arc<dyn pw_session::Recorder>,
}

#[async_trait]
impl pw_tunnel::ChannelHandler for RecordingTerminator {
    async fn handle(&self, stream: Box<dyn pw_tunnel::RwStream>) -> Result<()> {
        pw_recording::replay_frames(stream, self.recorder.clone()).await
    }
}

/// Periodically sweep recordings past their retention period (REQ-033, REQ-036). Cadence is the
/// retention period capped to [60s, 1h]; on the Postgres backend the sweep's CAS claim keeps
/// concurrent instances from double-deleting.
fn spawn_retention_sweep(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn pw_audit::Log>,
    period: Duration,
    shutdown: CancellationToken,
) {
    let interval = period
        .min(Duration::from_secs(3600))
        .max(Duration::from_secs(60));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tick.tick() => {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    match pw_recording::run_retention_sweep(&backend, &audit, period, now_ms).await {
                        Ok(n) if n > 0 => tracing::info!("retention: deleted {n} expired recording(s)"),
                        Ok(_) => {}
                        Err(e) => tracing::warn!("retention sweep failed: {e}"),
                    }
                }
            }
        }
    });
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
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

struct AuthSvc {
    state: Arc<AuthState>,
    listen: String,
}

#[async_trait]
impl Service for AuthSvc {
    fn name(&self) -> &str {
        "auth"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        pw_auth::serve(self.state.clone(), &self.listen, shutdown.cancelled_owned())
            .await
            .map_err(|e| Error::internal(format!("auth service: {e}")))
    }
}

struct ProxySvc {
    ingress: Arc<Ingress>,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Option<Arc<pw_pathways_remote::HostRegistry>>,
    listen: String,
    auth_addr: String,
    /// The unified browser web app (login/portal always; admin console merged when enabled), served
    /// on the public ingress (specs/admin-console-completion). `None` serves a 503 for `/web`.
    web: Option<axum::Router>,
    /// Control-plane enforcement (per-app RBAC + locks + audit) applied at the proxy bridge, plus the
    /// relay-target resolver used at tunnel registration (Requirements 8, 14, 4).
    enforcement: pw_proxy::Enforcement,
}

/// Resolves a relay's routing targets (its served app names + cluster hostnames) from the persisted
/// `/relay_defs` record, keyed by the relay's certificate CN (`<cluster>/<node>` or just `<node>`).
/// Any lookup/decode failure yields no targets, so an undefined relay is simply never selected —
/// fail-closed for access (Requirement 8.1-8.2).
struct RelayDefResolver {
    backend: Arc<dyn Backend>,
}

#[async_trait]
impl pw_proxy::TargetResolver for RelayDefResolver {
    async fn targets_for(&self, relay_cn: &str) -> Vec<String> {
        let node = relay_cn.rsplit('/').next().unwrap_or(relay_cn);
        let key = format!("{}{}", pw_adminops::relays::RELAY_DEF_PREFIX, node);
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(error) => {
                tracing::warn!(relay = %relay_cn, "relay definition lookup failed: {error}");
                return Vec::new();
            }
        };
        let def = match serde_json::from_slice::<pw_adminops::relays::RelayDef>(&item.value) {
            Ok(def) => def,
            Err(error) => {
                tracing::warn!(relay = %relay_cn, "relay definition decode failed: {error}");
                return Vec::new();
            }
        };
        let mut targets = Vec::new();
        for app in &def.apps {
            targets.push(app.name.clone());
            if let Some(host) = &app.cluster_hostname {
                targets.push(host.clone());
            }
        }
        targets
    }

    async fn required_roles_for(&self, target: &str) -> Option<Vec<String>> {
        // Scan the relay definitions for the app addressed by name or cluster hostname; `None` (an
        // unknown app or a backend error) makes the proxy deny (fail closed, Requirement 14.10).
        let defs = match pw_adminops::relays::list_relay_defs(&self.backend).await {
            Ok(defs) => defs,
            Err(error) => {
                tracing::error!(%target, "relay authorization lookup failed closed: {error}");
                return None;
            }
        };
        for def in defs {
            for app in def.apps {
                if app.name == target || app.cluster_hostname.as_deref() == Some(target) {
                    return Some(app.required_roles);
                }
            }
        }
        None
    }
}

#[async_trait]
impl Service for ProxySvc {
    fn name(&self) -> &str {
        "proxy"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        pw_proxy::serve(
            self.ingress.clone(),
            &self.listen,
            self.auth_addr.clone(),
            self.pool.clone(),
            self.hosts.clone(),
            self.web.clone(),
            self.enforcement.clone(),
            shutdown,
        )
        .await
        .map_err(|e| Error::internal(format!("proxy service: {e}")))
    }
}

/// Adapts the in-process cluster CA to [`pw_ssh::host::HostCertIssuer`], so the SSH access service
/// provisions its host key + certificate from `issue_ssh_host` without the SSH crate depending on the
/// full CA crate (pathwarden-rust-port task 11.1).
struct CaHostIssuer {
    ca: Arc<CertAuthority>,
}

#[async_trait]
impl pw_ssh::host::HostCertIssuer for CaHostIssuer {
    async fn issue_host(
        &self,
        node_name: &str,
        principals: &[String],
        ttl: Duration,
    ) -> Result<(String, String)> {
        let pair = self
            .ca
            .issue_ssh_host(pw_ca::SshHostReq {
                node_name: node_name.to_string(),
                principals: principals.to_vec(),
                ttl,
            })
            .await?;
        Ok((pair.key_pem, pair.cert_pem))
    }
}

/// Directory the SSH access service persists its host key + certificate into (mode 0600). Honors
/// `PATHWARD_SSHACCESS_HOSTKEY_DIR`, else `<data_dir>/ssh` when a durable data dir is configured, else
/// a per-user temp dir (dev/in-memory deployments have no data dir).
fn ssh_host_dir(config_root: &pw_config::Root) -> Result<std::path::PathBuf> {
    if let Some(d) = optional_env("PATHWARD_SSHACCESS_HOSTKEY_DIR")? {
        if !d.is_empty() {
            return Ok(std::path::PathBuf::from(d));
        }
    }
    Ok(match config_root
        .proxy
        .as_ref()
        .and_then(|p| p.data_dir.clone())
        .filter(|d| !d.is_empty())
    {
        Some(d) => std::path::Path::new(&d).join("ssh"),
        None => std::env::temp_dir().join("pathwarden-ssh"),
    })
}

/// SSH node presence TTL; re-registered at half this interval (mirrors the relay heartbeat cadence).
const SSH_NODE_TTL_SECS: u64 = 600;
/// SSH host-certificate lifetime (the CA caps host certs at 24h; Requirement 6.3), auto-renewed.
const SSH_HOST_CERT_TTL_SECS: u64 = 24 * 3600;

/// Re-register a resource in inventory at half the TTL until shutdown, so its presence does not expire
/// while the service runs (Requirement 10.7). `kind` is the inventory kind (e.g. `node`,
/// `kube_cluster`), `name`/`addr` the resource's identity + reachable address.
fn spawn_inventory_heartbeat(
    registry: Arc<dyn Registry>,
    kind: &'static str,
    name: String,
    addr: String,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(SSH_NODE_TTL_SECS / 2)) => {}
            }
            let mut res = pw_inventory::Resource::new(kind, &name);
            res.addr = addr.clone();
            match registry
                .register(res, Duration::from_secs(SSH_NODE_TTL_SECS))
                .await
            {
                Ok(()) => tracing::debug!(kind, name = %name, "inventory heartbeat"),
                Err(e) => tracing::warn!(kind, name = %name, "inventory heartbeat failed: {e}"),
            }
        }
    });
}

/// Parse `role=group1,group2;role2=group3` into a role→kube-groups map (used to build
/// `Impersonate-Group` headers). Blank entries and empty group names are skipped.
fn parse_role_kube_groups(s: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    for entry in s.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        if let Some((role, groups)) = entry.split_once('=') {
            let role = role.trim().to_string();
            if role.is_empty() {
                continue;
            }
            let groups = groups
                .split(',')
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(String::from)
                .collect();
            map.insert(role, groups);
        }
    }
    map
}

/// The SSH access service: listens on a TCP address and serves each accepted connection through the
/// cert-authenticated SSH access handler, with session recording and live lock kill
/// (pathwarden-rust-port task 11.4). At startup it provisions a stable host key + auto-renewed host
/// certificate from the CA (task 11.1) and registers the node in inventory. Recording uses the shared
/// durable recorder; a lock on the authenticated principal drops the connection immediately.
struct SshAccessSvc {
    listen: String,
    /// The cluster SSH CA public keys (OpenSSH PEMs), parsed once at startup.
    ssh_ca_pems: Vec<String>,
    recorder: Arc<dyn pw_session::Recorder>,
    locks: Arc<BackendLockStore>,
    node_name: String,
    /// Issues + renews this server's host certificate (delegates to the in-process CA).
    host_issuer: Arc<dyn pw_ssh::host::HostCertIssuer>,
    /// Where the host key + certificate are persisted (mode 0600).
    host_dir: std::path::PathBuf,
    registry: Arc<dyn Registry>,
}

#[async_trait]
impl Service for SshAccessSvc {
    fn name(&self) -> &str {
        "ssh-access"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        let ca_pubkeys = pw_ssh::server::parse_ssh_ca_pubkeys(&self.ssh_ca_pems)?;

        // Provision a stable host key + certificate (0600) from the CA and keep it fresh on a timer
        // (task 11.1). Subsequent connections read the current key from `host_key`, which the renewal
        // task swaps on re-issuance.
        let host_ttl = Duration::from_secs(SSH_HOST_CERT_TTL_SECS);
        let host_principals = vec![self.node_name.clone()];
        let host_id = pw_ssh::host::provision_host_identity(
            &self.host_issuer,
            &self.node_name,
            &host_principals,
            host_ttl,
            &self.host_dir,
        )
        .await?;
        tracing::info!(node = %self.node_name, dir = %self.host_dir.display(), "ssh host certificate provisioned");
        let host_key: pw_ssh::host::SharedHostKey =
            Arc::new(std::sync::Mutex::new(Arc::new(host_id.key)));
        pw_ssh::host::spawn_host_cert_renewal(
            self.host_issuer.clone(),
            host_key.clone(),
            self.node_name.clone(),
            host_principals,
            host_ttl,
            self.host_dir.clone(),
            host_id.valid_before,
            shutdown.clone(),
        );

        // Register the node in inventory now (so it is present before the first connection) and keep
        // it alive with a half-TTL heartbeat (Requirement 10.7).
        let mut res = pw_inventory::Resource::new("node", &self.node_name);
        res.addr = self.listen.clone();
        self.registry
            .register(res, Duration::from_secs(SSH_NODE_TTL_SECS))
            .await?;
        tracing::info!(node = %self.node_name, addr = %self.listen, "ssh access node registered in inventory");
        spawn_inventory_heartbeat(
            self.registry.clone(),
            "node",
            self.node_name.clone(),
            self.listen.clone(),
            shutdown.clone(),
        );

        let listener = tokio::net::TcpListener::bind(&self.listen)
            .await
            .map_err(|e| Error::unavailable(format!("ssh access bind {}: {e}", self.listen)))?;
        tracing::info!("ssh access listening on {}", self.listen);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let (tcp, _) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("ssh access accept error: {e}");
                            continue;
                        }
                    };
                    // Serve the current (stable, renewable) host key rather than a fresh per-connection
                    // one (task 11.1), so a host-key-pinning client sees a consistent key.
                    let host_key = match host_key.lock() {
                        Ok(guard) => (**guard).clone(),
                        Err(e) => {
                            tracing::warn!("ssh access host key lock poisoned: {e}");
                            continue;
                        }
                    };
                    let ca_pubkeys = ca_pubkeys.clone();
                    let recorder = self.recorder.clone();
                    let locks: Arc<dyn pw_locks::LockStore> = self.locks.clone();
                    let node = self.node_name.clone();
                    tokio::spawn(async move {
                        if let Err(e) = pw_ssh::server::serve_ssh_session(
                            tcp, host_key, ca_pubkeys, recorder, node, Some(locks),
                        )
                        .await
                        {
                            tracing::debug!("ssh access session: {e}");
                        }
                    });
                }
            }
        }
        // Best-effort deregister so the node's presence clears promptly on graceful shutdown.
        if let Err(error) = self.registry.deregister("node", &self.node_name).await {
            tracing::warn!(node = %self.node_name, "SSH node deregistration failed: {error}");
        }
        Ok(())
    }
}

/// The Kubernetes access service: a terminating mTLS listener that mirrors the SSH `:3022` service.
/// Each `kubectl`/HTTPS connection is TLS-terminated with a required, CA-verified client certificate;
/// the caller's identity is derived from that certificate (never a header, Requirement 12.1), the
/// RBAC kube-access check is enforced, and the request is forwarded to the upstream API server with
/// `Impersonate-*` headers derived from the caller's roles (Requirement 12.2). The `kube_cluster`
/// resource is registered in inventory. Opt-in via `PATHWARD_KUBE_LISTEN`; off by default.
struct KubeAccessSvc {
    listen: String,
    acceptor: tokio_rustls::TlsAcceptor,
    verifier: Arc<pw_kube::verify::KubeCertVerifier>,
    checker: Arc<dyn pw_rbac::Checker>,
    /// The kube cluster's RBAC + inventory name.
    cluster_name: String,
    role_kube_groups: BTreeMap<String, Vec<String>>,
    /// The upstream API server address (host:port) requests are forwarded to.
    upstream_addr: String,
    registry: Arc<dyn Registry>,
    /// Audit sink for exec/port-forward events (Requirement 12.4).
    audit: Arc<dyn pw_audit::Log>,
}

#[async_trait]
impl Service for KubeAccessSvc {
    fn name(&self) -> &str {
        "kube-access"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        // Register the cluster in inventory before serving, then keep it alive at half the TTL.
        let mut res = pw_inventory::Resource::new("kube_cluster", &self.cluster_name);
        res.addr = self.listen.clone();
        self.registry
            .register(res, Duration::from_secs(SSH_NODE_TTL_SECS))
            .await?;
        tracing::info!(cluster = %self.cluster_name, addr = %self.listen, "kube access cluster registered in inventory");
        spawn_inventory_heartbeat(
            self.registry.clone(),
            "kube_cluster",
            self.cluster_name.clone(),
            self.listen.clone(),
            shutdown.clone(),
        );

        let listener = tokio::net::TcpListener::bind(&self.listen)
            .await
            .map_err(|e| Error::unavailable(format!("kube access bind {}: {e}", self.listen)))?;
        tracing::info!("kube access listening on {}", self.listen);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let (tcp, _) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("kube access accept error: {e}");
                            continue;
                        }
                    };
                    let acceptor = self.acceptor.clone();
                    let verifier = self.verifier.clone();
                    let checker = self.checker.clone();
                    let cluster = pw_rbac::KubeCluster {
                        name: self.cluster_name.clone(),
                        labels: Default::default(),
                    };
                    let map = self.role_kube_groups.clone();
                    let upstream = self.upstream_addr.clone();
                    let audit = self.audit.clone();
                    tokio::spawn(async move {
                        let tls = match acceptor.accept(tcp).await {
                            Ok(s) => s,
                            Err(e) => {
                                tracing::debug!("kube tls accept: {e}");
                                return;
                            }
                        };
                        // Identity comes from the CA-verified client certificate (Requirement 12.1).
                        let der = match tls.get_ref().1.peer_certificates().and_then(|c| c.first()) {
                            Some(c) => c.as_ref().to_vec(),
                            None => {
                                tracing::debug!("kube: connection without a client certificate");
                                return;
                            }
                        };
                        if let Err(e) = pw_kube::serve_kube(
                            tls,
                            &der,
                            &verifier,
                            checker.as_ref(),
                            &cluster,
                            &map,
                            &upstream,
                            Some(audit),
                        )
                        .await
                        {
                            tracing::debug!("kube session: {e}");
                        }
                    });
                }
            }
        }
        if let Err(error) = self
            .registry
            .deregister("kube_cluster", &self.cluster_name)
            .await
        {
            tracing::warn!(cluster = %self.cluster_name, "Kubernetes cluster deregistration failed: {error}");
        }
        Ok(())
    }
}

struct DebugSvc {
    state: Arc<DebugState>,
    listen: String,
}

#[async_trait]
impl Service for DebugSvc {
    fn name(&self) -> &str {
        "debug"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        pw_debug::serve(self.state.clone(), &self.listen, shutdown.cancelled_owned())
            .await
            .map_err(|e| Error::internal(format!("debug service: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};

    #[test]
    fn backend_kind_durability() {
        assert!(!BackendKind::Memory.is_durable(), "memory is not durable");
        assert!(BackendKind::Sqlite.is_durable());
        assert!(BackendKind::Postgres.is_durable());
        assert!(BackendKind::Dynamo.is_durable());
    }

    #[test]
    fn build_k8s_join_reflects_configuration() -> TestResult {
        // No JWKS configured → the method is not offered.
        std::env::remove_var("PATHWARD_JOIN_K8S_JWKS");
        assert!(build_k8s_join()?.is_none());

        // A valid inline JWKS → the token is constructed.
        std::env::set_var("PATHWARD_JOIN_K8S_JWKS", r#"{"keys":[]}"#);
        std::env::set_var("PATHWARD_JOIN_K8S_SUBJECTS", "pathwarden:agent");
        std::env::set_var("PATHWARD_JOIN_K8S_ROLES", "node,app");
        assert!(build_k8s_join()?.is_some());

        // A malformed JWKS is a fatal startup error, not a silent disable (REQ-153).
        std::env::set_var("PATHWARD_JOIN_K8S_JWKS", "{not json");
        assert!(build_k8s_join().is_err());

        std::env::remove_var("PATHWARD_JOIN_K8S_JWKS");
        std::env::remove_var("PATHWARD_JOIN_K8S_SUBJECTS");
        std::env::remove_var("PATHWARD_JOIN_K8S_ROLES");
        Ok(())
    }

    #[test]
    fn production_refuses_ephemeral_key() {
        // dev off + durable backend but ephemeral key -> refuse to start.
        assert!(resolve_storage(false, true, BackendKind::Sqlite).is_err());
    }

    #[test]
    fn production_refuses_non_durable_backend() {
        // dev off + memory -> refuse to start.
        assert!(resolve_storage(false, false, BackendKind::Memory).is_err());
    }

    #[test]
    fn production_durable_with_key_is_persistent() -> TestResult {
        assert!(
            resolve_storage(false, false, BackendKind::Sqlite)?,
            "durable backend + stable key => persistent CA"
        );
        Ok(())
    }

    #[test]
    fn dev_allows_ephemeral_memory_but_marks_non_persistent() -> TestResult {
        // dev on: starts, but persistent_ca is false (federation disabled).
        assert!(!resolve_storage(true, true, BackendKind::Memory)?);
        Ok(())
    }

    #[test]
    fn dev_with_durable_and_key_is_persistent() -> TestResult {
        // dev on but durable + stable key => still persistent (federation allowed).
        assert!(resolve_storage(true, false, BackendKind::Sqlite)?);
        Ok(())
    }

    #[test]
    fn evicts_only_disabled_or_deleted_leaf_tunnels() {
        let ids = vec![
            "leaf/east".to_string(),   // enabled -> keep
            "leaf/west".to_string(),   // disabled -> evict
            "relay-1".to_string(),     // ordinary relay -> never touched
            "pathway/abc".to_string(), // pathway -> never touched
        ];
        let enabled: std::collections::HashSet<String> = ["east".to_string()].into_iter().collect();
        let evict = leaf_tunnels_to_evict(&ids, &enabled);
        assert_eq!(evict, vec!["leaf/west".to_string()]);
    }

    #[test]
    fn evicts_all_leaf_tunnels_when_none_enabled() {
        let ids = vec![
            "leaf/a".to_string(),
            "leaf/b".to_string(),
            "relay-x".to_string(),
        ];
        let enabled = std::collections::HashSet::new();
        let mut evict = leaf_tunnels_to_evict(&ids, &enabled);
        evict.sort();
        assert_eq!(evict, vec!["leaf/a".to_string(), "leaf/b".to_string()]);
    }

    #[test]
    fn parse_role_kube_groups_maps_roles_to_groups() -> TestResult {
        let m = parse_role_kube_groups("dev=developers,viewers; ops = admins ;empty=");
        assert_eq!(
            required(m.get("dev"), "dev Kubernetes group mapping")?,
            &vec!["developers".to_string(), "viewers".to_string()]
        );
        assert_eq!(
            required(m.get("ops"), "ops Kubernetes group mapping")?,
            &vec!["admins".to_string()]
        );
        // A role with no groups maps to an empty vec (still present).
        assert_eq!(
            required(m.get("empty"), "empty Kubernetes group mapping")?,
            &Vec::<String>::new()
        );
        // Malformed / blank input yields no entries.
        assert!(parse_role_kube_groups("").is_empty());
        assert!(parse_role_kube_groups("no-equals-sign").is_empty());
        Ok(())
    }

    #[test]
    fn dev_memory_with_stable_key_is_still_non_persistent() -> TestResult {
        // dev on + in-memory backend + stable key: starts, but the CA is NOT persistent because the
        // store is not durable — federation stays disabled regardless of the encryption key.
        assert!(!resolve_storage(true, false, BackendKind::Memory)?);
        Ok(())
    }
}

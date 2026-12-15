//! `pathward-server` — runs the selected pathwarden services under the supervisor (Requirement 20.2).
//!
//! This entrypoint wires configuration → service dependencies → supervisor, and translates
//! SIGINT/SIGTERM into a shared shutdown signal. It currently composes the Auth and Debug services
//! (the first real assembly of the verified modules); additional service roles plug into the same
//! supervisor as their socket wiring lands.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod egress;
mod leaf_tunnel;
mod normal_identity;
mod public_ca;
mod recovery;
use pw_auth::ssh_policy;

use async_trait::async_trait;
use pw_auth::AuthState;
use pw_backend::authority::{
    AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch, CacheState,
    CONTINUITY_DEADLINE,
};
use pw_backend::{Backend, Batch, Condition, Event, Item, MemoryBackend, Mutation};
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_credentials::{bot_key, BotRecord, CredentialAuthority, CredentialAuthorityDeps, TtlCaps};
use pw_debug::DebugState;
use pw_errs::{Error, Result};
use pw_inventory::{BackendRegistry, Registry};
use pw_join::{AllowedToken, K8sBotProfile, K8sJoinToken, RateLimiter, TokenValidator};
use pw_locks::{BackendLockStore, LockStore};
use pw_pathways_remote::HostRegistry;
use pw_pathways_svc::{
    AdmissionPolicy, ImmediateReadiness, Orchestrator, OrchestratorDeps, PathwayPolicy,
    PathwayStore, PathwaysSvc, PoolReadiness, ReadinessProbe,
};
use serde::de::{MapAccess, Visitor};
use serde::Deserializer;
use std::fmt;
fn qualification_path(key: &str) -> Result<std::path::PathBuf> {
    let value = std::env::var(key)
        .map_err(|_| Error::bad_parameter(format!("{key} is required for this admission mode")))?;
    if value.trim().is_empty() {
        return Err(Error::bad_parameter(format!("{key} must not be empty")));
    }
    Ok(value.into())
}

fn qualification_files() -> Result<ProfileFiles> {
    Ok(ProfileFiles {
        profile: qualification_path("PATHWARD_QUALIFICATION_PROFILE")?,
        record: qualification_path("PATHWARD_QUALIFICATION_RECORD")?,
        signature: qualification_path("PATHWARD_QUALIFICATION_SIGNATURE")?,
        trusted_key: qualification_path("PATHWARD_QUALIFICATION_KEY")?,
    })
}
use pw_pathways::qualification::{
    CapabilityProfile, ProfileFiles, QualificationInputs, QualifiedProfile,
};
use pw_proxy::Ingress;
use pw_rbac::RoleStore;
use pw_supervisor::{Service, Supervisor};
use pw_websession::SessionManager;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime};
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
    if let Err(error) = pw_tls::install_crypto_provider() {
        eprintln!("pathward-server failed: {error}");
        return ExitCode::FAILURE;
    }
    if std::env::args().skip(1).any(|arg| arg == "--print-public-ca") {
        return match public_ca::print_from_env() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pathward-server failed: {error}");
                ExitCode::FAILURE
            }
        };
    }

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathwaysMode {
    Development,
    Production,
    Qualification,
}

impl PathwaysMode {
    fn selected() -> Result<Self> {
        let dev =
            std::env::args().any(|arg| arg == "--dev") || env_or("PATHWARD_DEV", "false") == "true";
        let qualification = std::env::args().any(|arg| arg == "--pathways-qualify");
        if dev && qualification {
            return Err(Error::bad_parameter(
                "--pathways-qualify cannot be combined with --dev or PATHWARD_DEV=true",
            ));
        }
        Ok(if qualification {
            Self::Qualification
        } else if dev {
            Self::Development
        } else {
            Self::Production
        })
    }

    fn is_development(self) -> bool {
        matches!(self, Self::Development)
    }
}

#[derive(Debug, serde::Serialize)]
struct EffectivePathwaysSettings<'a> {
    cluster: &'a str,
    proxy_listen: &'a str,
    proxy_hostname: &'a str,
    debug_listen: &'a str,
    configuration_authority: &'a [Condition],
    readiness_timeout_secs: u64,
    pathways_enabled: bool,
    default_backend: String,
    require_tunnel: bool,
    root: &'a pw_config::Root,
}

fn digest_bytes(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}

fn executable_digest() -> Result<String> {
    let mut file = std::fs::File::open("/proc/self/exe")
        .map_err(|e| Error::internal(format!("open running executable: {e}")))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 65536];
    loop {
        let count = std::io::Read::read(&mut file, &mut buffer)
            .map_err(|e| Error::internal(format!("hash running executable: {e}")))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn pathways_readiness_timeout() -> Duration {
    Duration::from_secs(
        env_or("PATHWARD_PATHWAYS_READINESS_TIMEOUT_SECS", "60")
            .parse::<u64>()
            .ok()
            .filter(|seconds| *seconds > 0)
            .unwrap_or(60),
    )
}

fn pathways_config_digest(
    settings: &Settings,
    root: &pw_config::Root,
    authority: &[Condition],
) -> Result<String> {
    let effective = EffectivePathwaysSettings {
        cluster: &settings.cluster,
        proxy_listen: &settings.proxy_listen,
        proxy_hostname: &settings.proxy_hostname,
        debug_listen: &settings.debug_listen,
        configuration_authority: authority,
        readiness_timeout_secs: pathways_readiness_timeout().as_secs(),
        pathways_enabled: env_or("PATHWARD_PATHWAYS_ENABLED", "false") == "true",
        default_backend: env_or("PATHWARD_PATHWAYS_DEFAULT_BACKEND", "remote"),
        require_tunnel: env_or("PATHWARD_PATHWAYS_REQUIRE_TUNNEL", "true") != "false",
        root,
    };
    let canonical = serde_json::to_value(&effective)
        .map_err(|e| Error::internal(format!("canonicalize effective Pathways settings: {e}")))?;
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| Error::internal(format!("serialize effective Pathways settings: {e}")))?;
    Ok(digest_bytes(&bytes))
}

fn operator_inspection(
    settings: &Settings,
    root: &pw_config::Root,
    authority: &[Condition],
) -> Result<()> {
    let executable = executable_digest()?;
    let configuration = pathways_config_digest(settings, root, authority)?;
    let revision = serde_json::to_string(authority)
        .map_err(|e| Error::internal(format!("serialize configuration authority: {e}")))?;
    println!("pathways-executable-sha256={executable}");
    println!("pathways-configuration-sha256={configuration}");
    println!("pathways-configuration-revision={revision}");
    Ok(())
}

struct Settings {
    cluster: String,
    proxy_listen: String,
    /// Advertised endpoint; its port may intentionally differ from the bind port.
    proxy_public_addr: String,
    proxy_hostname: String,
    debug_listen: String,
}

// Select storage from the bootstrap config, then derive listeners and advertised endpoints
// from the restored config. Staged changes must not go live before restart.
fn load_base_config() -> Result<pw_config::Root> {
    let mut args = std::env::args().skip(1);
    if args.any(|arg| arg == "--config") {
        let path = args.next().ok_or_else(|| Error::bad_parameter("--config needs a YAML path"))?;
        return pw_config::Root::load(std::path::Path::new(&path));
    }
    let mut root = pw_config::Root::load_str_with_env(
        "version: v1\ncluster_name: pathwarden\nauth: {}\nproxy: {listen_addr: '0.0.0.0:443', public_addr: localhost}\ndebug: {listen_addr: '127.0.0.1:3434'}\npathways: {enabled: false}",
        std::env::vars(),
    )?;
    root.cluster_name = env_or("PATHWARD_CLUSTER_NAME", "pathwarden");
    root.validate()?;
    Ok(root)
}

fn runtime_settings(root: &pw_config::Root) -> Settings {
    let proxy = root.proxy.as_ref();
    let listen = proxy.map_or("0.0.0.0:443", |p| p.listen_addr.as_str());
    let public = proxy.map_or("localhost", |p| p.public_addr.as_str());
    let hostname = host_of(public);
    // Legacy files and env-only deployments also accept a bare public hostname.
    let proxy_public_addr = if hostname == public {
        format!("{public}:{}", port_of(listen))
    } else {
        public.to_owned()
    };
    Settings {
        cluster: root.cluster_name.clone(),
        proxy_listen: listen.to_owned(),
        proxy_public_addr,
        proxy_hostname: hostname.trim_matches(['[', ']']).to_owned(),
        debug_listen: root.debug.as_ref().map_or("127.0.0.1:3434", |d| &d.listen_addr).to_owned(),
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
        delegated_step_up: Vec::new(),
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
        delegated_step_up: Vec::new(),
        require_mfa: false,
    }
}

fn is_loopback_addr(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    let host = host.trim_matches(['[', ']']);
    host == "localhost" || host == "127.0.0.1" || host == "::1"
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

// A configured but empty Secret must never select another backend or bootstrap credential.
fn configured_value(key: &str) -> Result<Option<String>> {
    let value = optional_env(key)?;
    if value.as_deref().is_some_and(|s| s.trim().is_empty()) {
        return Err(Error::bad_parameter(format!("{key} is set but empty")));
    }
    Ok(value)
}

/// An explicitly configured owner file is mandatory. Never fall back to disabled on a
/// parse or I/O error: different replicas must not silently install different authority.
fn owner_file<T: Default>(
    key: &str,
    cluster: &str,
    parse: impl FnOnce(&[u8], &str) -> Result<T>,
) -> Result<T> {
    use rustix::fs::{open, Mode, OFlags};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    const LIMIT: u64 = 1024 * 1024;
    let Some(path) = optional_env(key)? else { return Ok(T::default()) };
    let denied = || Error::bad_parameter(format!("{key}: expected a private, bounded regular file"));
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = std::fs::File::from(open(path.as_str(), flags, Mode::empty()).map_err(|_| denied())?);
    let meta = file.metadata().map_err(|_| denied())?;
    if !meta.is_file() || meta.len() > LIMIT || meta.mode() & 0o077 != 0
        || (meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw())
    {
        return Err(denied());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|_| denied())?;
    if bytes.len() as u64 > LIMIT { return Err(denied()) }
    parse(&bytes, cluster)
}

fn parse_k8s_relay_bindings(raw: &str) -> pw_errs::Result<BTreeMap<String, String>> {
    struct BindingsVisitor;
    impl<'de> Visitor<'de> for BindingsVisitor {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an object mapping ServiceAccount subjects to relay names")
        }
        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut result = BTreeMap::new();
            while let Some((subject, target)) = map.next_entry::<String, String>()? {
                if result.insert(subject, target).is_some() {
                    return Err(serde::de::Error::custom("duplicate Kubernetes relay binding subject"));
                }
            }
            Ok(result)
        }
    }
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let result = deserializer
        .deserialize_map(BindingsVisitor)
        .map_err(|error| Error::bad_parameter(format!("invalid Kubernetes relay bindings: {error}")))?;
    if deserializer.end().is_err() {
        return Err(Error::bad_parameter("invalid Kubernetes relay bindings: trailing data"));
    }
    let mut targets = std::collections::BTreeSet::new();
    for (subject, target) in &result {
        let valid_subject = subject
            .split_once(':')
            .is_some_and(|(namespace, name)| {
                !namespace.is_empty() && !name.is_empty() && !name.contains(':')
            });
        if !valid_subject
            || target.is_empty()
            || target.len() > 253
            || !target.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !targets.insert(target)
        {
            return Err(Error::bad_parameter("invalid or duplicate Kubernetes relay binding"));
        }
    }
    Ok(result)
}

/// Construct the Kubernetes ServiceAccount delegated-join token from the environment, or `None` when
/// `PATHWARD_JOIN_K8S_JWKS` is unset (the method is simply not offered — a request that declares it is
/// then denied). The JWKS value is treated as inline JSON when it begins with `{`, otherwise as a path
/// to read. A malformed or unreadable JWKS is a fatal startup error, never a silent disable
/// (specs/kubernetes-serviceaccount-join; REQ-153/162). These variables use the `JOIN` first token, so
/// they stay out of the `PATHWARD_<SECTION>_<KEY>` config-override namespace and are read directly.
fn build_k8s_join() -> pw_errs::Result<Option<K8sJoinToken>> {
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
    if issuer.trim().is_empty() {
        return Err(Error::bad_parameter("PATHWARD_JOIN_K8S_ISSUER must not be empty"));
    }
    let audiences = list("PATHWARD_JOIN_K8S_AUDIENCES", "");
    if audiences.is_empty() {
        return Err(Error::bad_parameter("PATHWARD_JOIN_K8S_AUDIENCES must not be empty"));
    }
    let subjects = list("PATHWARD_JOIN_K8S_SUBJECTS", "");
    let roles = list("PATHWARD_JOIN_K8S_ROLES", "node");
    let relay_bindings = match std::env::var("PATHWARD_JOIN_K8S_RELAY_BINDINGS") {
        Ok(raw) => {
            let bindings = parse_k8s_relay_bindings(&raw)?;
            if bindings.is_empty() || subjects.iter().any(|s| !bindings.contains_key(s)) {
                return Err(Error::bad_parameter("every Kubernetes relay subject needs an explicit target binding"));
            }
            bindings
        }
        Err(std::env::VarError::NotPresent) => BTreeMap::new(),
        Err(error) => return Err(Error::bad_parameter(error)),
    };
    for subject in relay_bindings.keys() {
        if !subjects.iter().any(|allowed| allowed == subject) {
            return Err(Error::bad_parameter(format!(
                "Kubernetes relay binding subject {subject} is not allowlisted"
            )));
        }
    }
    if subjects.is_empty() {
        tracing::warn!(
            "PATHWARD_JOIN_K8S_JWKS is set but PATHWARD_JOIN_K8S_SUBJECTS is empty: every Kubernetes \
             join will be denied (fail-closed)"
        );
    }
    let subject_count = subjects.len();
    let token = K8sJoinToken::from_jwks_json(issuer, audiences, &jwks_json, subjects, roles)?
        .with_relay_bindings(relay_bindings);
    tracing::info!(
        "Kubernetes ServiceAccount join enabled ({subject_count} subject(s) allowlisted)"
    );
    Ok(Some(token))
}

/// Load the dedicated workload projection profile. This namespace is intentionally separate from
/// `PATHWARD_JOIN_K8S_*`: relay configuration can never select or configure a workload audience.
/// The returned profile is bound to the durable backend by Auth startup before it is admitted.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadK8sProfileConfig {
    name: String,
    revision: String,
    namespace: String,
    #[serde(rename = "serviceAccount")]
    service_account: String,
    #[serde(rename = "serviceAccountUID")]
    service_account_uid: String,
    bot: String,
    role: String,
}

// The old scalar configuration is accepted only at this boundary. Never combine it
// with an explicit profile list (including while draining).
fn workload_profile_entries() -> Result<Option<Vec<WorkloadK8sProfileConfig>>> {
    let Some(raw) = configured_value("PATHWARD_WORKLOAD_K8S_PROFILES")? else {
        return Ok(None);
    };
    for key in [
        "PROFILE",
        "REVISION",
        "NAMESPACE",
        "SERVICE_ACCOUNT",
        "SERVICE_ACCOUNT_UID",
        "BOT",
        "ROLE",
    ] {
        if configured_value(&format!("PATHWARD_WORKLOAD_K8S_{key}"))?.is_some() {
            return Err(Error::bad_parameter(
                "workload Kubernetes profiles conflict with single-binding settings",
            ));
        }
    }
    let entries: Vec<WorkloadK8sProfileConfig> = serde_json::from_str(&raw).map_err(|_| {
        Error::bad_parameter("expected a JSON array of exact workload Kubernetes bindings")
    })?;
    if entries.is_empty() {
        return Err(Error::bad_parameter(
            "workload Kubernetes profile list is empty",
        ));
    }
    Ok(Some(entries))
}

fn build_k8s_workload_profiles() -> pw_errs::Result<Vec<K8sBotProfile>> {
    let enabled = configured_value("PATHWARD_WORKLOAD_K8S_ENABLED")?
        .map(|value| {
            value.parse::<bool>().map_err(|_| {
                Error::bad_parameter("PATHWARD_WORKLOAD_K8S_ENABLED must be true or false")
            })
        })
        .transpose()?
        .unwrap_or(false);
    if !enabled {
        return Ok(Vec::new());
    }
    let get = |key: &str| {
        configured_value(key)?.ok_or_else(|| {
            Error::bad_parameter(format!(
                "{key} is required when workload Kubernetes issuer is enabled"
            ))
        })
    };
    let issuer = get("PATHWARD_WORKLOAD_K8S_ISSUER")?;
    let jwks_src = get("PATHWARD_WORKLOAD_K8S_JWKS")?;
    let jwks_json = if jwks_src.trim_start().starts_with('{') {
        jwks_src
    } else {
        std::fs::read_to_string(&jwks_src).map_err(|e| {
            Error::bad_parameter(format!(
                "read workload Kubernetes JWKS file {jwks_src}: {e}"
            ))
        })?
    };
    let freshness = configured_value("PATHWARD_WORKLOAD_K8S_MAX_FRESHNESS_SECS")?
        .unwrap_or_else(|| "300".into())
        .parse::<u64>()
        .map_err(|_| {
            Error::bad_parameter("PATHWARD_WORKLOAD_K8S_MAX_FRESHNESS_SECS must be an integer")
        })?;
    if freshness == 0 {
        return Err(Error::bad_parameter(
            "PATHWARD_WORKLOAD_K8S_MAX_FRESHNESS_SECS must be positive",
        ));
    }
    let entries = match workload_profile_entries()? {
        Some(entries) => entries,
        None => vec![WorkloadK8sProfileConfig {
            name: get("PATHWARD_WORKLOAD_K8S_PROFILE")?,
            revision: get("PATHWARD_WORKLOAD_K8S_REVISION")?,
            namespace: get("PATHWARD_WORKLOAD_K8S_NAMESPACE")?,
            service_account: get("PATHWARD_WORKLOAD_K8S_SERVICE_ACCOUNT")?,
            service_account_uid: get("PATHWARD_WORKLOAD_K8S_SERVICE_ACCOUNT_UID")?,
            bot: get("PATHWARD_WORKLOAD_K8S_BOT")?,
            role: get("PATHWARD_WORKLOAD_K8S_ROLE")?,
        }],
    };
    let mut names = std::collections::BTreeSet::new();
    let mut bots = std::collections::BTreeSet::new();
    let mut recipients = std::collections::BTreeSet::new();
    let mut profiles = Vec::with_capacity(entries.len());
    for entry in entries {
        if !names.insert(entry.name.clone()) {
            return Err(Error::bad_parameter(
                "duplicate workload Kubernetes profile name",
            ));
        }
        if !bots.insert(entry.bot.clone()) {
            return Err(Error::bad_parameter(
                "duplicate workload Kubernetes bot owner",
            ));
        }
        if !recipients.insert((entry.namespace.clone(), entry.service_account_uid.clone())) {
            return Err(Error::bad_parameter(
                "duplicate workload Kubernetes recipient",
            ));
        }
        profiles.push(
            K8sBotProfile::from_jwks_json(
                entry.name,
                entry.revision,
                issuer.clone(),
                &jwks_json,
                entry.namespace,
                entry.service_account,
                entry.service_account_uid,
                Duration::from_secs(freshness),
            )?
            .with_bot(entry.bot, entry.role),
        );
    }
    Ok(profiles)
}

async fn bootstrap_workload_bot(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn pw_audit::Log>,
    profile: &K8sBotProfile,
) -> Result<()> {
    let marker_key = format!(
        "/workload_identity/k8s_profiles/{}/bot-bootstrap",
        profile.name
    );
    let operation = format!("workload-bot-bootstrap:{}", profile.name);
    let release = pw_audit::ReleaseRef {
        operation_id: operation.clone(),
        phase: "workload-profile".into(),
    };
    match backend.get(&marker_key).await {
        Ok(item) => {
            let marker: serde_json::Value = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid workload bot bootstrap marker"))?;
            let matches = marker.get("profile").and_then(serde_json::Value::as_str)
                == Some(profile.name.as_str())
                && marker.get("bot").and_then(serde_json::Value::as_str)
                    == Some(profile.bot_name())
                && marker.get("role").and_then(serde_json::Value::as_str) == Some(profile.role());
            let accepted = audit.check_release(&release).await?;
            if !matches || accepted.committed_revision != item.revision {
                return Err(Error::access_denied(
                    "workload bot bootstrap marker does not match profile",
                ));
            }
            return Ok(());
        }
        Err(Error::NotFound(_)) => {}
        Err(error) => return Err(error),
    }
    let bot_key_name = bot_key(profile.bot_name());
    let (bot_check, bot_write) = match backend.get(&bot_key_name).await {
        Ok(item) => {
            let bot: BotRecord = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid workload bot record"))?;
            if bot.name != profile.bot_name()
                || !bot.permitted_roles.iter().any(|r| r == profile.role())
            {
                return Err(Error::access_denied(
                    "workload bot record does not permit profile role",
                ));
            }
            (
                Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                },
                None,
            )
        }
        Err(Error::NotFound(_)) => {
            let bot = BotRecord {
                name: profile.bot_name().to_string(),
                permitted_roles: vec![profile.role().to_string()],
                last_join_time: SystemTime::now(),
            };
            let value = serde_json::to_vec(&bot)
                .map_err(|_| Error::internal("workload bot bootstrap encoding"))?;
            (
                Condition::Absent {
                    key: bot_key_name.clone(),
                },
                Some(Mutation::Put(Item::new(bot_key_name.clone(), value))),
            )
        }
        Err(error) => return Err(error),
    };
    let marker = serde_json::json!({
        "profile": profile.name,
        "revision": profile.revision,
        "bot": profile.bot_name(),
        "role": profile.role(),
    });
    let marker_value = serde_json::to_vec(&marker)
        .map_err(|_| Error::internal("workload bot bootstrap marker"))?;
    let mut writes = vec![Mutation::Put(Item::new(marker_key.clone(), marker_value))];
    if let Some(write) = bot_write {
        writes.push(write);
    }
    let result = audit
        .commit(
            pw_audit::AuditIntent::new(
                pw_audit::AuditEvent::new("workload.bot.bootstrapped")
                    .for_operation(&operation, &release.phase)
                    .with("profile", profile.name.as_str())
                    .with("revision", &profile.revision)
                    .with("bot", profile.bot_name()),
                vec![],
                None,
            ),
            Batch {
                operation_id: operation,
                checks: vec![
                    profile.authority_condition().await?,
                    Condition::Absent {
                        key: marker_key.clone(),
                    },
                    bot_check,
                ],
                writes,
            },
        )
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(Error::AlreadyExists(_)) => {
            // An equivalent startup on another replica may win after our initial read.
            let marker = backend.get(&marker_key).await?;
            if audit.check_release(&release).await?.committed_revision == marker.revision {
                Ok(())
            } else {
                Err(Error::access_denied("unaccepted workload bootstrap marker"))
            }
        }
        Err(error) => Err(error),
    }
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
    credentials: Arc<CredentialAuthority>,
    locks: Arc<BackendLockStore>,
    audit: Arc<dyn pw_audit::Log>,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Arc<HostRegistry>,
    rbac: Arc<dyn pw_rbac::Checker>,
    config: Arc<pw_config::ConfigHandle>,
    admission: AdmissionPolicy,
    profile_config_checks: Vec<Condition>,
) -> Result<Option<Arc<Orchestrator>>> {
    if env_or("PATHWARD_PATHWAYS_ENABLED", "false") != "true" {
        return Ok(None);
    }
    let default_backend = env_or("PATHWARD_PATHWAYS_DEFAULT_BACKEND", "remote");
    if !matches!(&admission, AdmissionPolicy::Development)
        && (default_backend != "remote"
            || env_or("PATHWARD_PATHWAYS_REQUIRE_TUNNEL", "true") == "false")
    {
        return Err(Error::bad_parameter(
            "production and qualification Pathways require the remote backend and real tunnel readiness",
        ));
    }
    let profile_caps = match &admission {
        AdmissionPolicy::Production(profile) => profile.profile().capabilities().clone(),
        AdmissionPolicy::Qualification(profile) => profile.capabilities().clone(),
        AdmissionPolicy::Development => pw_pathways::Capabilities {
            image_kinds: vec![
                pw_pathways::ImageKind::KernelRootfs,
                pw_pathways::ImageKind::Oci,
            ],
            network_modes: vec![
                pw_pathways::NetworkMode::Tap,
                pw_pathways::NetworkMode::InMemory,
            ],
            max_vcpus: 0,
            max_mem_mib: 0,
            max_disk_mib: 0,
            supports_restricted_egress: true,
            supports_snapshot: false,
        },
    };

    // Production Firecracker runs only on catalog-configured host agents, not inside the Root.
    let mut reg = pw_pathways::BackendRegistry::new();
    reg.register(Arc::new(pw_pathways::MockBackend::new("mock")));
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
    let host_selector = match &admission {
        AdmissionPolicy::Production(profile) => profile.profile().host_labels().clone(),
        AdmissionPolicy::Qualification(profile) => profile.host_labels().clone(),
        AdmissionPolicy::Development => BTreeMap::new(),
    };
    let remote_caps = profile_caps;
    reg.register(Arc::new(pw_pathways_remote::RemoteBackend::new(
        "remote",
        hosts,
        remote_caps,
        host_selector,
    )));

    // Default resource policy for the `pathway-user` role.
    let mut role_limits = BTreeMap::new();
    role_limits.insert(
        "pathway-user".to_string(),
        pw_config::PathwayLimitsConfig {
            backends: if matches!(&admission, AdmissionPolicy::Development) {
                vec![
                    "mock".into(),
                    "firecracker".into(),
                    "cloud-hypervisor".into(),
                    "qemu".into(),
                    "kata".into(),
                    "remote".into(),
                ]
            } else {
                vec!["remote".into()]
            },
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

    let readiness_timeout = pathways_readiness_timeout();
    let proxy_addr = settings.proxy_public_addr.clone();

    let readiness: Arc<dyn ReadinessProbe> = if matches!(&admission, AdmissionPolicy::Development)
        && env_or("PATHWARD_PATHWAYS_REQUIRE_TUNNEL", "true") == "false"
    {
        Arc::new(ImmediateReadiness)
    } else {
        Arc::new(PoolReadiness::new(pool))
    };
    let orch = Orchestrator::new(OrchestratorDeps {
        backends: reg,
        store: PathwayStore::new(backend.clone(), audit.clone()),
        rbac,
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: credentials,
        readiness,
        policy,
        config: Some(config),
        admission,
        profile_config_checks,
        proxy_addr,
        proxy_sni: settings.proxy_hostname.clone(),
        readiness_timeout,
        default_backend: Some(default_backend),
    });
    Ok(Some(Arc::new(orch)))
}

async fn run() -> Result<()> {
    let mut supervisor = Supervisor::new();
    match configure(&mut supervisor).await {
        Ok(Some(shutdown)) => supervisor.run(shutdown).await,
        Ok(None) => supervisor.shutdown_started().await,
        Err(error) => {
            if let Err(cleanup) = supervisor.shutdown_started().await {
                tracing::error!(%cleanup, "startup owner cleanup failed");
            }
            Err(error)
        }
    }
}

async fn configure(supervisor: &mut Supervisor) -> Result<Option<CancellationToken>> {
    let config_root = load_base_config()?;
    let replace_session_policy = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .windows(2)
        .find(|args| args[0] == "--replace-session-policy")
        .map(|args| args[1].clone());

    let mode = PathwaysMode::selected()?;
    if matches!(mode, PathwaysMode::Qualification)
        && env_or("PATHWARD_PATHWAYS_ENABLED", "false") != "true"
    {
        return Err(Error::bad_parameter(
            "--pathways-qualify requires PATHWARD_PATHWAYS_ENABLED=true",
        ));
    }
    // Dev mode (default off) permits an ephemeral in-memory deployment; production defaults to a
    // durable SQLite store (Requirement 14.5).
    let dev = mode.is_development();
    // Postgres is selected by providing its URL; it is the only multi-instance-capable backend.
    let pg_url = configured_value("PATHWARD_PG_URL")?;
    let kind = if dev {
        BackendKind::Memory
    } else if pg_url.is_some() {
        BackendKind::Postgres
    } else {
        BackendKind::Sqlite
    };

    // Instance-count contract (Requirement 7.6-7.7): only Postgres provides cross-instance
    // coordination; refuse a horizontally-scaled single-node deployment.
    let multi_instance = env_or("PATHWARD_MULTI_INSTANCE", "false") == "true";
    if multi_instance && !matches!(kind, BackendKind::Postgres) {
        return Err(Error::bad_parameter(
            "PATHWARD_MULTI_INSTANCE requires the Postgres backend (set PATHWARD_PG_URL); \
             SQLite and in-memory are single-node only",
        ));
    }
    // Select the backend. SQLite lives under the configured data directory.
    let mut pg_bootstrap = None;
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
            let url = pg_url.as_deref().ok_or_else(|| {
                Error::bad_parameter("PATHWARD_PG_URL required for the Postgres backend")
            })?;
            tracing::info!("connecting to Postgres store (cross-instance coordination active)");
            let pg = pw_backend_pg::PgBackend::connect(url).await?;
            pg_bootstrap = Some(pg.clone());
            pg
        }
        BackendKind::Dynamo => {
            return Err(Error::bad_parameter(
                "the DynamoDB backend is workspace-excluded; use Postgres (PATHWARD_PG_URL) or SQLite",
            ));
        }
    };

    // Durable, append-only audit log: every event is persisted to the backend and survives restarts
    // (Requirement 6.1-6.3). `MetricsLog` wraps it so cumulative counters (cert-issued / auth-failure
    // / pathway-created) increment as a side effect of emission with no handler changes, and `search`
    // delegates to the durable store so the admin console reads persisted history.
    let audit_store = Arc::new(pw_audit::BackendLog::new(backend.clone()));
    let metrics = Arc::new(pw_metrics::Metrics::new());
    let audit: Arc<dyn pw_audit::Log> =
        Arc::new(pw_audit::MetricsLog::new(audit_store, metrics.clone()));
    let prepared = pw_config::ConfigHandle::prepare_restart(
        config_root.clone(),
        backend.clone(),
        audit.clone(),
    )
    .await?;
    let activate = std::env::args().any(|arg| arg == "--activate-workload-issuer");
    let inspect = std::env::args().any(|arg| arg == "--pathways-inspect");
    if activate && (dev || inspect) {
        return Err(Error::bad_parameter(
            "issuer activation requires a durable backend and cannot be combined with inspection",
        ));
    }
    if inspect {
        let (root, condition) = prepared.inspect().await?;
        operator_inspection(&runtime_settings(&root), &root, &[condition])?;
        return Ok(None);
    }
    // Fail closed on a missing encryption key unless dev mode explicitly opts into an ephemeral key
    // (teleport-parity-hardening Req 4.1-4.4); `dev` is the single explicit insecure opt-in.
    let enc = Arc::new(Encryptor::from_env_strict(dev)?);
    // Enforce the production safety gate and learn whether the CA is durable (Requirement 14).
    let persistent_ca = resolve_storage(dev, enc.ephemeral, kind)?;
    let retained_checkpoint = recovery::retained_checkpoint()?;
    if activate || retained_checkpoint.is_some() {
        backend.get("/ca/genesis").await?;
    }
    if activate {
        if retained_checkpoint.is_some() {
            return Err(Error::access_denied(
                "cannot activate an issuer during explicit restore",
            ));
        }
        prepared
            .effective
            .activate_workload_issuer(backend.as_ref())
            .await?;
        tracing::info!(
            "workload issuer activation recorded; restart Auth to serve the configured domain"
        );
        return Ok(None);
    }
    let workload_trust_domain = if retained_checkpoint.is_some() {
        let domain = prepared
            .effective
            .auth
            .as_ref()
            .and_then(|auth| auth.workload_trust_domain.as_deref())
            .ok_or_else(|| {
                Error::access_denied("workload restore requires configured trust domain")
            })?;
        recovery::validate_domain_pin(backend.as_ref(), domain).await?;
        Some(domain.to_string())
    } else {
        prepared
            .effective
            .pin_workload_trust_domain(backend.as_ref())
            .await?
    };
    let config_handle = Arc::new(prepared.start().await?);
    supervisor.register_started(Box::new(AuthoritySvc::Config(config_handle.clone())));
    let (effective_root, authority) = config_handle.authority_snapshot().await?;
    let settings = runtime_settings(&effective_root);
    let workload_issuer_requested = effective_root
        .auth
        .as_ref()
        .and_then(|auth| auth.workload_issuer_enabled)
        != Some(false);
    if !persistent_ca {
        tracing::warn!(
            "running with an EPHEMERAL CA (dev mode): cluster state will not survive a restart and \
             trusted clusters are disabled"
        );
    }
    // Load-or-init the CA from the backend so the same CA keys are restored across restarts
    // (Requirement 14). On a durable backend with a stable encryption key this is persistent.
    let initialize = CertAuthority::load_or_init(
        settings.cluster.clone(),
        enc.clone(),
        backend.clone(),
        audit.clone(),
    );
    let ca = Arc::new(match pg_bootstrap {
        Some(pg) => pg.with_ca_bootstrap_lock(initialize).await?,
        None => initialize.await?,
    });
    if let Some(domain) = workload_trust_domain.as_deref() {
        // An explicit restore must validate existing signer state before normal initialization;
        // otherwise init_workload_signers could create keys in a malformed restore.
        if let Some(checkpoint) = retained_checkpoint {
            let (bundle, checks) = ca.workload_bundle_guarded(domain).await?;
            recovery::validate_restore(backend.as_ref(), domain, &bundle, &checkpoint, checks)
                .await?;
        } else {
            ca.init_workload_signers(domain).await?;
        }
    }
    supervisor.register_started(Box::new(AuthoritySvc::Ca(ca.clone())));

    // Optional bootstrap: write an admin certificate for pathwardctl to a directory.
    if let Some(dir) = optional_env("PATHWARD_BOOTSTRAP_ADMIN_DIR")? {
        let admin = ca
            .issue_tls(TlsCertReq {
                username: "admin".to_string(),
                checks: Vec::new(),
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
                host_binding: None,
                generation: None,
                mfa_verified: false,
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: "system".into(),
                expires: None,
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
            ca.as_ref(),
            &admin.cert_pem,
            &format!("recovery:{}", admin.release_ref.operation_id),
        )
        .await?;
        // Used only for initial authenticated enrollment, never as a live verifier.
        let bootstrap_ca = trust
            .live_view(&settings.cluster, SystemTime::now())?
            .public_keys()
            .join("\n");
        let trust = serde_json::to_vec(&trust)
            .map_err(|error| Error::internal(format!("serialize bootstrap trust: {error}")))?;
        std::fs::create_dir_all(&dir)
            .map_err(|error| Error::internal(format!("bootstrap dir: {error}")))?;
        for (name, bytes) in [
            ("admin-cert.pem", admin.cert_pem.as_bytes()),
            ("admin-key.pem", admin.key_pem.as_bytes()),
            ("trust.json", trust.as_slice()),
            ("bootstrap-ca.pem", bootstrap_ca.as_bytes()),
        ] {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let path = std::path::Path::new(&dir).join(name);
            let temporary = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
            let result = (|| -> std::io::Result<()> {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temporary)?;
                file.write_all(bytes)?;
                file.sync_all()?;
                std::fs::rename(&temporary, &path)
            })();
            if result.is_err() {
                let _ = std::fs::remove_file(&temporary);
            }
            result.map_err(|error| Error::internal(format!("write bootstrap {name}: {error}")))?;
        }
        std::fs::File::open(&dir)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| Error::internal(format!("sync bootstrap directory: {error}")))?;
        tracing::warn!("bootstrap admin certificate written to {dir} (dev only)");
    }

    // Dev join token (configure real tokens via the auth config in production).
    let token = configured_value("PATHWARD_JOIN_TOKEN")?.unwrap_or_else(|| "dev-token".into());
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
        .with_impersonate(impersonate_roles)
        .authorize(
            backend.clone(),
            audit.clone(),
            &uuid::Uuid::new_v4().to_string(),
            "system:bootstrap-config",
        )
        .await?;
    // Enable the dynamic node-token path so admin-minted, per-relay join tokens (specs/resources-
    // console; Requirement 4) are accepted at join in addition to the static configured token.
    let allowed = vec![allowed];
    AllowedToken::retain_authorities(
        &allowed,
        backend.clone(),
        audit.clone(),
        &uuid::Uuid::new_v4().to_string(),
        "system:startup",
    )
    .await?;
    let validator = Arc::new(TokenValidator::new(allowed, backend.clone()).with_dynamic(true));
    // Kubernetes authority binding is performed before any listener is registered. The canonical
    // authority revision is therefore a startup fence for every prepared delegated join.
    let k8s_join = match build_k8s_join()? {
        Some(token) => Some(Arc::new(
            token
                .bind(
                    backend.clone(),
                    audit.clone(),
                    &uuid::Uuid::new_v4().to_string(),
                    "system:startup",
                )
                .await?,
        )),
        None => {
            K8sJoinToken::disable(
                backend.clone(),
                audit.clone(),
                &uuid::Uuid::new_v4().to_string(),
                "system:startup",
            )
            .await?;
            None
        }
    };
    let workload_bot_profiles = match build_k8s_workload_profiles()? {
        profiles if !profiles.is_empty() => {
            if workload_trust_domain.is_none() {
                return Err(Error::bad_parameter(
                    "auth.workload_trust_domain is required for workload enrollment",
                ));
            }
            let mut bound = std::collections::BTreeMap::new();
            for profile in profiles {
                let profile = profile
                    .bind(
                        backend.clone(),
                        audit.clone(),
                        &uuid::Uuid::new_v4().to_string(),
                        "system:startup",
                    )
                    .await?;
                bootstrap_workload_bot(backend.clone(), audit.clone(), &profile).await?;
                bound.insert(profile.name.clone(), Arc::new(profile));
            }
            bound
        }
        _ => {
            if configured_value("PATHWARD_WORKLOAD_K8S_ENABLED")?
                .is_some_and(|value| value.eq_ignore_ascii_case("false"))
            {
                let bindings: Vec<_> = if let Some(entries) = workload_profile_entries()? {
                    entries.into_iter().map(|p| (p.name, p.revision)).collect()
                } else if let Some(name) = configured_value("PATHWARD_WORKLOAD_K8S_PROFILE")? {
                    let revision =
                        configured_value("PATHWARD_WORKLOAD_K8S_REVISION")?.ok_or_else(|| {
                            Error::bad_parameter(
                                "drain requires the current workload profile revision",
                            )
                        })?;
                    vec![(name, revision)]
                } else {
                    Vec::new()
                };
                for (name, revision) in bindings {
                    K8sBotProfile::disable_if_revision(
                        backend.clone(),
                        audit.clone(),
                        &name,
                        Some(&revision),
                        &uuid::Uuid::new_v4().to_string(),
                        "system:startup",
                    )
                    .await?;
                }
            }
            std::collections::BTreeMap::new()
        }
    };

    let webauthn = Arc::new(pw_webauthn::BackendManager::new(
        backend.clone(),
        settings.proxy_hostname.clone(),
        audit.clone(),
        pw_webauthn::UserVerification::Required,
    ));

    // Shared dependencies between the auth handlers, the proxy dispatch, and the Pathways
    // orchestrator (so locks, audit, the relay pool, and the host registry are one instance each).
    let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
    supervisor.register_started(Box::new(AuthoritySvc::Locks(locks.clone())));
    let pool = Arc::new(pw_tunnel::RelayPool::new());
    let hosts = Arc::new(HostRegistry::new(backend.clone()));

    // Disabled recording creates no persistence owner or retention worker. Enabled recording
    // recovers abandoned writers before admission and participates in supervised shutdown.
    let recording_cfg = config_root.recording.clone().unwrap_or_default();
    let policy = match recording_cfg.failure_policy {
        pw_config::FailurePolicy::BestEffort => pw_recording::FailurePolicy::BestEffort,
        pw_config::FailurePolicy::Strict => pw_recording::FailurePolicy::Strict,
    };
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
                Err(error) if recording_cfg.failure_policy == pw_config::FailurePolicy::Strict => {
                    return Err(Error::unavailable(format!(
                        "strict recording recovery failed: {error}"
                    )));
                }
                Err(error) => tracing::warn!(%error, "best-effort recording recovery incomplete"),
            }
            let backend_rec = pw_recording::BackendRecorder::new(
                backend.clone(),
                audit.clone(),
                recording_cfg.max_recording_bytes,
            );
            let recorder: Arc<dyn pw_session::Recorder> = Arc::new(
                pw_recording::PolicyRecorder::new(Arc::new(backend_rec), audit.clone(), policy),
            );
            supervisor.register_started(Box::new(AuthoritySvc::Recording(recorder.clone())));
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
                policy,
            }) as Arc<dyn pw_tunnel::ChannelHandler>
        });

    // One role store backs both the orchestrator's authorization and the admin console, so role
    // edits made through the console take effect on Pathway decisions without a restart
    // (Requirement 8.4). Built-in + the `pathway-user` config role are immutable; the console manages
    // additional editable roles. Its `DynamicChecker` is the cluster's authoritative checker.
    let role_store = pw_rbac::BackendRoleStore::new(
        backend.clone(),
        audit.clone(),
        vec![pathway_user_role(), kube_user_role()],
    )
    .await?;
    supervisor.register_started(Box::new(AuthoritySvc::Policy(role_store.clone())));

    // Trusted-cluster (federation) trust store + single-use join tokens, shared with the auth
    // handlers (and, later, the leaf tunnel dialer and the dynamic tunnel verifier).
    let trust = Arc::new(pw_federation::TrustStore::new(backend.clone()));
    supervisor.register_started(Box::new(AuthoritySvc::Trust(trust.clone())));
    let fed_tokens = Arc::new(pw_federation::FederationTokens::new(backend.clone()));

    // Proxy public coordinates baked into generated relay YAML / federation leaf config. Same shape
    // as the orchestrator's injected proxy_addr and the config's proxy.public_addr.
    let proxy_public_addr = settings.proxy_public_addr.clone();
    let proxy_sni = settings.proxy_hostname.clone();

    // The public address a kubectl client reaches the kube access listener at, for kubeconfigs issued
    // by `POST /kube/v1/kubeconfig` (Requirement 12.3). `Some` only when the kube access service will
    // actually run (both listen + upstream set), so a kubeconfig never points at a dead port.
    let kube_cluster = env_or("PATHWARD_KUBEACCESS_CLUSTER", &settings.cluster);
    let kube_endpoint = {
        let listen = env_or("PATHWARD_KUBEACCESS_LISTEN", "");
        let upstream = env_or("PATHWARD_KUBEACCESS_UPSTREAM", "");
        if listen.is_empty() || upstream.is_empty() {
            None
        } else {
            Some(pw_auth::KubeEndpoint {
                cluster: kube_cluster.clone(),
                public_addr: format!("{}:{}", settings.proxy_hostname, port_of(&listen)),
            })
        }
    };

    // Capture a finite local TLS trust view before constructing any listener or client. The view is
    // checked by Ingress and AuthClient on every use and expires held work at its signed deadline.
    ca.reconcile_rotations().await?;
    let local_view = ca.trust_view(pw_ca::CaType::Tls).await?;
    // Independent administrator channel for distributing the public startup trust snapshot.
    if let Some(path) = configured_value("PATHWARD_PUBLIC_CA_FILE")? {
        public_ca::export(&path, local_view.public_keys())?;
    }
    let local_ca_pems = local_view.public_keys().to_vec();
    let identity_store = normal_identity::Store::new(
        backend.clone(),
        audit.clone(),
        enc,
        settings.cluster.clone(),
        settings.proxy_hostname.clone(),
    )?;
    let selection = identity_store.refresh(ca.as_ref(), &local_view).await?;
    let proxy_cert = &selection.pair;
    let proxy_peers = Arc::new(pw_auth::ProxyAssertionPeers::default());
    proxy_peers.register(&pw_ca::pem_to_der(&proxy_cert.cert_pem)?)?;
    let ingress = Arc::new(Ingress::from_pem(
        &proxy_cert.cert_pem,
        &proxy_cert.key_pem,
        &local_ca_pems,
    )?);
    let replica_peers = pw_identity::replica::ReplicaPeers::from_env()?;
    let browser_cert_path = configured_value("PATHWARD_WEB_TLS_CERT_FILE")?;
    let browser_key_path = configured_value("PATHWARD_WEB_TLS_KEY_FILE")?;
    match (browser_cert_path, browser_key_path) {
        (None, None) => {}
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = std::fs::read_to_string(&cert_path).map_err(|_| {
                Error::bad_parameter("PATHWARD_WEB_TLS_CERT_FILE could not be read")
            })?;
            let key_pem = std::fs::read_to_string(&key_path).map_err(|_| {
                Error::bad_parameter("PATHWARD_WEB_TLS_KEY_FILE could not be read")
            })?;
            ingress.configure_browser_identity(&cert_pem, &key_pem)?;
        }
        _ => {
            return Err(Error::bad_parameter(
                "PATHWARD_WEB_TLS_CERT_FILE and PATHWARD_WEB_TLS_KEY_FILE must be set together",
            ));
        }
    }
    ingress.reload_ca_trust(&local_view, local_view.authority_checks())?;
    // Recovery is an independently authenticated transport. Its certificate and peer pins are
    // refreshed on their own lease, so recovery remains usable while live CA views are expired.
    let recovery_cert = ca
        .issue_recovery_tls(pw_ca::RecoveryTlsReq {
            operation_id: uuid::Uuid::new_v4().to_string(),
            actor: "system".into(),
            name: settings.proxy_hostname.clone(),
            ttl: Duration::from_secs(5 * 60),
            dns_names: vec![settings.proxy_hostname.clone()],
            checks: Vec::new(),
        })
        .await?;
    let recovery = Arc::new(RecoveryListener {
        ingress: ingress.clone(),
        trust: trust.clone(),
        ca: ca.clone(),
        identity: tokio::sync::Mutex::new(recovery_cert),
    });
    recovery.publish(None, None).await?;
    supervisor.register_started(Box::new(AuthoritySvc::Task {
        name: "recovery-trust",
        task: recovery_refresh_task(recovery.clone(), settings.proxy_hostname.clone()),
    }));
    let mut app_auth_address = tokio::net::lookup_host(settings.proxy_listen.as_str())
        .await
        .map_err(Error::unavailable)?
        .next()
        .ok_or_else(|| Error::bad_parameter("proxy listen address has no local endpoint"))?;
    if app_auth_address.ip().is_unspecified() {
        app_auth_address.set_ip(if app_auth_address.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    let app_auth_client = Arc::new(
        pw_authclient::Client::with_trust_identity(
            &proxy_public_addr,
            &proxy_cert.cert_pem,
            &proxy_cert.key_pem,
            local_view.clone(),
        )?
        .with_dial_address(app_auth_address),
    );
    let app_assertions = Arc::new(pw_proxy::auth_proxy::AppAssertionClient::new(
        app_auth_client.clone(),
    ));
    let normal_identity = Arc::new(normal_identity::Runtime::new(
        ca.clone(),
        identity_store,
        ingress.clone(),
        app_auth_client.clone(),
        proxy_peers.clone(),
        selection,
        local_view.clone(),
    ));
    normal_identity.refresh().await?;
    let local_trust = AuthorityStatus::default();
    let remote_trust = AuthorityStatus::default();
    ingress.bind_authority(backend.clone(), local_trust.clone(), remote_trust.clone())?;

    let mut debug_state = DebugState::new();

    // Local web-user store + bootstrap (specs/admin-console-completion Req 1-3). Ensures a fresh
    // cluster is loginable from a browser: an env-provided admin, else a generated one logged once.
    let web_users = Arc::new(pw_webuser::WebUserStore::new(
        backend.clone(),
        BCRYPT_COST,
        audit.clone(),
    )?);
    let env_admin = match (
        configured_value("PATHWARD_WEB_ADMIN_USER")?,
        configured_value("PATHWARD_WEB_ADMIN_PASSWORD")?,
    ) {
        (Some(user), Some(password)) => Some((user, password)),
        (None, None) => None,
        _ => return Err(Error::bad_parameter(
            "set PATHWARD_WEB_ADMIN_USER and PATHWARD_WEB_ADMIN_PASSWORD together",
        )),
    };
    if let Some(password) = web_users.ensure_admin_bootstrap(env_admin).await? {
        tracing::warn!(
            "no web admin configured; created web user 'admin' with generated password: {password} \
             — log in and change it immediately (set PATHWARD_WEB_ADMIN_USER/PASSWORD to avoid this)"
        );
    }

    // Validate and build static plus backend-managed connector resources before serving. Secrets in
    // static legacy config are mapped locally; backend resources use explicit `env:NAME` references.
    let sso_cfg = config_root.sso.clone().unwrap_or_default();
    let role_names = role_store
        .list()
        .await?
        .into_iter()
        .map(|role| role.role.name)
        .collect::<Vec<_>>();
    let role_names_set = role_names.iter().cloned().collect();
    let sso_resources = Arc::new(sso_cfg.to_resources(&role_names_set)?);
    let secret_resolver = Arc::new(pw_sso::registry::SecretMapResolver::new(
        sso_cfg.connectors.iter().map(|connector| {
            (
                connector.client_secret.clone(),
                connector.client_secret.clone(),
            )
        }),
    )?);
    let provider_factory = Arc::new(pw_webadmin::OidcProviderFactory);
    let providers = Arc::new(pw_sso::registry::ProviderRegistry::new());
    providers
        .start_backend(
            backend.clone(),
            audit.clone(),
            sso_resources.as_ref().clone(),
            role_names_set.clone(),
            secret_resolver.clone(),
            provider_factory.clone(),
        )
        .await?;
    let mut connector_names: std::collections::BTreeSet<_> =
        sso_resources.iter().map(|r| r.name.clone()).collect();
    let connectors = pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?;
    for rule in &sso_cfg.routing.rules {
        if !connector_names.contains(&rule.connector) && connectors.get_publication(&rule.connector).await?.is_some() {
            connector_names.insert(rule.connector.clone());
        }
    }
    sso_cfg.routing.validate(&connector_names)?;
    supervisor.register_started(Box::new(AuthoritySvc::Providers(providers.clone())));
    if !providers.snapshot().is_empty() {
        tracing::info!("loaded {} SSO connector(s)", providers.snapshot().len());
    }

    let session_policy = Arc::new(pw_auth::ControlPlaneSessionPolicy {
        cluster: settings.cluster.clone(),
        roles: role_store.clone(),
        locks: locks.clone(),
        web_users: web_users.clone(),
        providers: providers.clone(),
        connectors,
        scim: pw_scim::ScimStore::new(backend.clone(), audit.clone())?,
        static_connectors: sso_resources.clone(),
        group_role_bindings: BTreeMap::new(),
        max_ttl: Duration::from_secs(12 * 3600),
    });
    let web_sessions = Arc::new(pw_websession::Manager::new(
        backend.clone(),
        ca.clone(),
        settings.cluster.clone(),
        audit.clone(),
        session_policy,
    )?);
    // The shared, idempotent remediation fence invalidates every pre-cutover cookie before any
    // protected listener is registered. Failure is a startup failure, not a readiness warning.
    web_sessions
        .activate_remediation(replace_session_policy.as_deref())
        .await?;
    let credentials = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
        web_sessions: Some(web_sessions.clone()),
        ca: ca.clone(),
        backend: backend.clone(),
        audit: audit.clone(),
        locks: locks.clone(),
        roles: role_store.clone(),
        checker: role_store.checker(),
        trust: trust.clone(),
        cluster: settings.cluster.clone(),
        caps: TtlCaps::default(),
    })?);
    let admission = if env_or("PATHWARD_PATHWAYS_ENABLED", "false") != "true"
        || mode.is_development()
    {
        AdmissionPolicy::Development
    } else {
        let expected = QualificationInputs {
            control_plane_sha256: executable_digest()?,
            configuration_sha256: pathways_config_digest(
                &settings,
                &effective_root,
                authority.conditions(),
            )?,
        };
        match mode {
            PathwaysMode::Development => AdmissionPolicy::Development,
            PathwaysMode::Qualification => {
                if !is_loopback_addr(&settings.proxy_listen)
                    || !is_loopback_addr(&settings.debug_listen)
                    || env_or("PATHWARD_PATHWAYS_REQUIRE_TUNNEL", "true") == "false"
                    || !env_or("PATHWARD_FEDERATION_TOKEN", "").is_empty()
                    || {
                        let addr = env_or("PATHWARD_SSHACCESS_LISTEN", "");
                        !addr.is_empty() && !is_loopback_addr(&addr)
                    }
                    || {
                        let addr = env_or("PATHWARD_KUBEACCESS_LISTEN", "");
                        !addr.is_empty() && !is_loopback_addr(&addr)
                    }
                {
                    return Err(Error::bad_parameter(
                        "isolated qualification requires loopback listeners, no federation join, and tunnel readiness",
                    ));
                }
                AdmissionPolicy::Qualification(Arc::new(CapabilityProfile::load(
                    &qualification_path("PATHWARD_QUALIFICATION_PROFILE")?,
                    &expected,
                )?))
            }
            PathwaysMode::Production => AdmissionPolicy::Production(Arc::new(
                QualifiedProfile::load(&qualification_files()?, &expected, SystemTime::now())?,
            )),
        }
    };
    let profile_config_checks = if matches!(&admission, AdmissionPolicy::Development) {
        Vec::new()
    } else {
        authority.conditions().to_vec()
    };
    let pathways = build_orchestrator(
        &settings,
        backend.clone(),
        credentials.clone(),
        locks.clone(),
        audit.clone(),
        pool.clone(),
        hosts.clone(),
        role_store.checker(),
        config_handle.clone(),
        admission,
        profile_config_checks,
    )?;
    if let Some(orchestrator) = &pathways {
        tracing::info!(admission = ?orchestrator.admission_diagnostics(), "Pathways admission configured");
    }

    let scim_credentials = optional_env("PATHWARD_SCIM_SCOPED_CREDENTIALS")?
        .filter(|value| !value.trim().is_empty())
        .map(|value| pw_auth::ScimCredentials::from_json(&value))
        .transpose()?
        .unwrap_or_default();
    let telemetry = owner_file("PATHWARD_OKTA_TELEMETRY_FILE", &settings.cluster,
        pw_auth::telemetry::Registrations::parse)?;
    let writer_manifest = optional_env("PATHWARD_OKTA_WRITERS")?;
    let reader_manifest = optional_env("PATHWARD_OKTA_READERS")?;
    for manifest in writer_manifest.iter().chain(&reader_manifest) {
        telemetry.reject_workforce_reuse(manifest)?;
    }
    let workforce_readers = reader_manifest
        .map(|raw| pw_auth::workforce::Readers::from_json(raw.as_bytes()))
        .transpose()?.unwrap_or_default();
    let assignment_writers = Arc::new(
        writer_manifest
            .map(|raw| pw_adminops::okta::assignment::Writers::from_json(raw.as_bytes()))
            .transpose()?
            .unwrap_or_default(),
    );
    let generic_workforce = owner_file("PATHWARD_GENERIC_SCIM_FILE", &settings.cluster,
        pw_auth::generic_scim::Registrations::parse)?;
    let entra_workforce = owner_file("PATHWARD_ENTRA_WORKFORCE_FILE", &settings.cluster,
        pw_auth::entra_workforce::Readers::parse)?;
    let aws_assignments = owner_file("PATHWARD_AWS_ASSIGNMENTS_FILE", &settings.cluster,
        pw_auth::aws_assignment::Registrations::parse)?;
    let downstream = owner_file("PATHWARD_DOWNSTREAM_SAML_FILE", &settings.cluster,
        pw_webadmin::downstream::Installations::parse)?;
    if !kind.is_durable() && (!telemetry.is_empty() || !aws_assignments.is_empty() || !downstream.is_empty()) {
        return Err(Error::bad_parameter("Okta telemetry, AWS assignments and outbound SAML require durable storage"));
    }
    let workforce_authority = pw_adminops::workforce::Store::new(backend.clone(), audit.clone());
    // Reject orphaned, managed or mismatched sources before starting a reader.
    // Entra's confidential reader is not the interactive OIDC application.
    use pw_sso::resource::SsoConnectorSpec;
    use std::borrow::Cow;
    let publications = pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?;
    if !telemetry.is_empty() {
        let published = publications.list(&role_names_set).await?;
        for resource in sso_resources.iter().chain(published.iter().map(|p| &p.resource)) {
            let oidc = match &resource.spec {
                SsoConnectorSpec::Oidc(s) => s,
                SsoConnectorSpec::OktaOidc(s) => &s.oidc,
                _ => continue,
            };
            if telemetry.reserves_client(&oidc.client_id)
                || oidc.mfa.as_ref().is_some_and(|mfa| telemetry.reserves_client(&mfa.client_id)) {
                return Err(Error::bad_parameter("Okta telemetry cannot reuse a login client"));
            }
        }
    }
    let telemetry_store = Arc::new(pw_adminops::telemetry::Store::new(backend.clone(), audit.clone()));
    telemetry.enroll(&telemetry_store).await?;
    let registrations = generic_workforce.enrollments().map(|(e, b)| (Cow::Borrowed(e), b, None));
    let readers = entra_workforce.enrollments().map(|(e, b, id)| (Cow::Owned(e), b, Some(id)));
    for (enrollment, binding, reader) in registrations.chain(readers) {
        let published = publications.get(&enrollment.connector, &role_names_set).await?;
        let source = published.as_ref().map(|p| &p.resource)
            .or_else(|| sso_resources.iter().find(|r| r.name == enrollment.connector))
            .ok_or_else(|| Error::bad_parameter("workforce source is not registered"))?;
        let matches = match (&source.spec, reader) {
            (SsoConnectorSpec::Saml(s), reader) => {
                s.require_signed_assertions && s.issuer == enrollment.issuer &&
                    s.stable_subject_attribute.as_deref().is_some_and(|attribute| {
                        reader.is_none() || attribute == "http://schemas.microsoft.com/identity/claims/objectidentifier"
                    })
            }
            (SsoConnectorSpec::Oidc(s), Some(id)) => {
                s.issuer == enrollment.issuer && !s.client_id.eq_ignore_ascii_case(id)
            }
            _ => false,
        };
        if !matches || !source.enabled || published.as_ref().is_some_and(|p| p.managed_owner.is_some())
            || enrollment.lists.iter().flat_map(|l| &l.roles).any(|r| !role_names_set.contains(r))
        {
            return Err(Error::bad_parameter("workforce source, reader or governed roles do not match enrollment"));
        }
        let check = published.map(|p| p.check).unwrap_or_else(|| pw_backend::Condition::Absent {
            key: format!("{}{}", pw_sso::registry::SSO_CONNECTOR_PREFIX, enrollment.connector),
        });
        workforce_authority.enroll_checked(&enrollment, binding, "workforce-config", vec![check]).await?;
    }
    let auth_state = Arc::new(AuthState {
        ca: ca.clone(),
        workload_trust_domain,
        workload_issuer_requested,
        workload_bot_profiles,
        app_proxy_peers: Some(proxy_peers),
        recovery_peers: Some(recovery),
        validator,
        rate: Arc::new(RateLimiter::default_limits()),
        locks: locks.clone(),
        registry: Arc::new(BackendRegistry::new(backend.clone())),
        providers: providers.clone(),
        backend: backend.clone(),
        audit: audit.clone(),
        web_sessions: web_sessions.clone(),
        webauthn,
        generic_workforce,
        entra_workforce,
        aws_assignments,
        workforce_readers,
        assignment_writers: assignment_writers.clone(),
        // SCIM provisioning token from the environment; absent → SCIM disabled (deny-all, Req 3.1).
        scim_token: optional_env("PATHWARD_SCIM_TOKEN")?.filter(|token| !token.trim().is_empty()),
        scim_credentials,
        group_role_bindings: Default::default(),
        cluster: settings.cluster.clone(),
        sso_routing: Arc::new(sso_cfg.routing.clone()),
        credentials,
        join_cert_ttl: Duration::from_secs(12 * 3600),
        pathways: pathways.clone(),
        // The same shared dynamic checker the orchestrator uses, so console role edits affect auth
        // decisions live (Requirement 11). App RBAC enforcement is opt-in.
        checker: role_store.checker(),
        roles: role_store.clone(),
        trust: trust.clone(),
        fed_tokens: fed_tokens.clone(),
        persistent_ca,
        proxy_public_addr: proxy_public_addr.clone(),
        proxy_sni: proxy_sni.clone(),
        kube_endpoint,
        k8s_join,
    });

    auth_state.aws_assignments.enroll(&auth_state).await?;
    // Assemble the admin console when enabled. All handles are shared with the running services so
    // the console reflects live state. Login always works (below) regardless of this flag.
    let admin_ui_enabled = effective_root
        .proxy
        .as_ref()
        .is_some_and(|proxy| proxy.admin_ui_enabled);
    let console = if admin_ui_enabled {
        let admin_state = Arc::new(pw_webadmin::AdminState {
            sessions: web_sessions.clone(),
            // The same checker/store the orchestrator authorizes against, so edits are live.
            checker: role_store.checker(),
            roles: role_store.clone(),
            config: config_handle.clone(),
            relays: pool.clone(),
            hosts: hosts.clone(),
            pathways: pathways.clone(),
            providers: providers.clone(),
            metrics: metrics.clone(),
            audit: audit.clone(),
            backend: backend.clone(),
            recordings: Arc::new(pw_recording::RecordingStore::new(backend.clone())),
            locks: locks.clone(),
            web_users: web_users.clone(),
            assignment_writers: assignment_writers.clone(),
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
    let pathways_service = pathways.as_ref().map(|orch| PathwaysSvc::new(orch.clone()));
    let leaf_health = leaf_tunnel::LeafHealth::default();
    debug_state.register(Box::new(AuthorityHealth {
        process: supervisor.health(),
        backend: backend.clone(),
        ca: ca.clone(),
        locks: locks.clone(),
        roles: role_store.clone(),
        config: config_handle.clone(),
        providers: providers.clone(),
        trust: trust.clone(),
        local_trust: local_trust.clone(),
        remote_trust: remote_trust.clone(),
        pathways: pathways_service.clone(),
        leaf: persistent_ca.then(|| leaf_health.clone()),
    }));

    // The unified browser web app: login/portal always, console merged when enabled.
    let web_state = Arc::new(pw_webadmin::WebState {
        backend: backend.clone(),
        sessions: web_sessions.clone(),
        device_logins: Arc::new(pw_websession::device_login::DeviceLoginStore::new(
            backend.clone(),
            audit.clone(),
        )?),
        web_users: web_users.clone(),
        providers: providers.clone(),
        roles: role_store.clone(),
        audit: audit.clone(),
        metrics: metrics.clone(),
        login_transactions: Arc::new(pw_sso::transaction::LoginTransactionStore::new(
            backend.clone(),
            Duration::from_secs(600),
        )),
        // Throttle failed local logins: 10 attempts per 60s per username.
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(12 * 3600),
        cluster: settings.cluster.clone(),
        routing: Arc::new(sso_cfg.routing.clone()),
        downstream,
    });
    web_state.downstream.install(&web_state).await?;
    let web = pw_webadmin::web_app(web_state, console)
        .merge(pw_auth::workforce_scim_router(auth_state.clone()));
    let session_runtime = Arc::new(pw_session::guard::SessionRuntime::new(backend.clone()));
    let host_authority = match &pathways {
        Some(orchestrator) => Some(egress::authority_factory(
            orchestrator.clone(), auth_state.clone(), session_runtime.clone(),
            role_store.clone(), &settings.proxy_listen, &settings.proxy_hostname,
        ).await?),
        None => None,
    };
    let guest_authority = pathways.as_ref().map(|orchestrator|
        egress::guest_authority(orchestrator.clone(), auth_state.clone(), session_runtime.clone()));

    let ssh_policy = Arc::new(ssh_policy::ChannelPolicy::new(&auth_state));
    let enforcement = pw_proxy::Enforcement {
        backend: Some(backend.clone()),
        session_runtime: Some(session_runtime),
        checker: Some(role_store.checker()),
        recording_terminator,
        resolver: Some(Arc::new(RelayDefResolver {
            backend: backend.clone(),
            roles: role_store.clone(),
            ssh_policy: ssh_policy.clone(),
            pathways: pathways.clone(),
        })),
        locks: Some(locks.clone()),
        audit: Some(audit.clone()),
        app_assertions: Some(app_assertions),
        trust: Some(trust.clone()),
        host_authority,
        guest_authority,
        replica_peers,
        replica_cluster: Some(settings.cluster.clone()),
    };
    if let Some(service) = pathways_service {
        supervisor.register(Box::new(service));
    }

    // SSH access service on the configured listen addr (opt-in via PATHWARD_SSHACCESS_LISTEN, e.g.
    // "0.0.0.0:3022"). Serves cert-authenticated SSH to the local host with recording + live lock
    // kill (pathwarden-rust-port task 11.4), a CA-provisioned auto-renewed host certificate (task
    // 11.1), and inventory registration of the node. Off by default so existing deployments are
    // unchanged.
    let ssh_access_listen = env_or("PATHWARD_SSHACCESS_LISTEN", "");
    if !ssh_access_listen.is_empty() {
        let ssh_trust = ca.trust_view(pw_ca::CaType::Ssh).await?;
        let ssh_recorder: Arc<dyn pw_session::Recorder> = session_recorder
            .clone()
            .unwrap_or_else(|| Arc::new(pw_session::NoopRecorder));
        let node_name = env_or("PATHWARD_SSHACCESS_NODE", &settings.proxy_hostname);
        let host_issuer: Arc<dyn pw_ssh::host::HostCertIssuer> =
            Arc::new(CaHostIssuer { ca: ca.clone() });
        let registry: Arc<dyn Registry> = Arc::new(BackendRegistry::new(backend.clone()));
        tracing::info!("SSH access service enabled on {ssh_access_listen} (node {node_name})");
        let maintenance = MaintenanceHealth::new("ssh_inventory");
        debug_state.register(Box::new(maintenance.clone()));
        let renewal_health = MaintenanceHealth::new("ssh_host_renewal");
        debug_state.register(Box::new(renewal_health.clone()));
        supervisor.register(Box::new(SshAccessSvc {
            listen: ssh_access_listen,
            ssh_trust,
            ca: ca.clone(),
            recorder: ssh_recorder,
            locks: locks.clone(),
            backend: backend.clone(),
            ssh_policy,
            node_name,
            host_issuer,
            host_dir: ssh_host_dir(&config_root)?,
            registry,
            maintenance,
            renewal_health,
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
            let cluster_name = kube_cluster;
            let role_kube_groups =
                parse_role_kube_groups(&env_or("PATHWARD_KUBEACCESS_ROLE_GROUPS", ""));
            let registry: Arc<dyn Registry> = Arc::new(BackendRegistry::new(backend.clone()));
            tracing::info!(
                "kube access service enabled on {kube_listen} (cluster {cluster_name}, upstream {kube_upstream})"
            );
            let maintenance = MaintenanceHealth::new("kubernetes_inventory");
            debug_state.register(Box::new(maintenance.clone()));
            supervisor.register(Box::new(KubeAccessSvc {
                listen: kube_listen,
                ingress: ingress.clone(),
                authorizer: Arc::new(pw_kube::KubeAuthorizer {
                    backend: backend.clone(),
                    audit: audit.clone(),
                    roles: role_store.clone(),
                    locks: locks.clone(),
                    cluster: pw_rbac::KubeCluster {
                        name: cluster_name.clone(),
                        labels: std::iter::once(("name".to_string(), cluster_name)).collect(),
                    },
                    role_kube_groups,
                }),
                upstream_addr: kube_upstream,
                registry,
                audit: audit.clone(),
                maintenance,
            }));
        }
    }

    let shutdown = CancellationToken::new();
    supervisor.register(Box::new(SignalSvc {
        health: supervisor.health(),
    }));

    if !telemetry.is_empty() {
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "okta-telemetry",
            task: AuthorityTask::spawn("Okta telemetry collection", move |shutdown| {
                telemetry.run(telemetry_store, shutdown)
            }),
        }));
    }
    if !auth_state.aws_assignments.is_empty() {
        let state = auth_state.clone();
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "aws-assignments",
            task: AuthorityTask::spawn("AWS assignment reconciliation", move |shutdown| {
                pw_auth::aws_assignment::run_scheduled(state, shutdown)
            }),
        }));
    }
    if !auth_state.entra_workforce.is_empty() {
        let state = auth_state.clone();
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "entra-workforce-sync",
            task: AuthorityTask::spawn("Entra workforce synchronization", move |shutdown| {
                pw_auth::entra_workforce::run_scheduled(state, shutdown)
            }),
        }));
    }
    if auth_state.workforce_readers.has_cluster(&auth_state.cluster) {
        let state = auth_state.clone();
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "okta-workforce-sync",
            task: AuthorityTask::spawn("Okta workforce synchronization", move |shutdown| {
                pw_auth::workforce::run_scheduled(state, shutdown)
            }),
        }));
    }
    if auth_state.assignment_writers.scopes(&auth_state.cluster).next().is_some() {
        let state = auth_state.clone();
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "okta-assignment-reconciliation",
            task: AuthorityTask::spawn("Okta assignment reconciliation", move |shutdown| {
                pw_auth::assignment_worker::run(state, shutdown)
            }),
        }));
    }

    // Retention sweep for recordings, when a retention period is configured (REQ-033/035).
    if let Some(period) = retention_period {
        let maintenance = MaintenanceHealth::new("recording_retention");
        debug_state.register(Box::new(maintenance.clone()));
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "recording-retention",
            task: retention_task(backend.clone(), audit.clone(), period, maintenance),
        }));
        tracing::info!(
            "recording retention sweep enabled ({}s period)",
            period.as_secs()
        );
    }
    // Recovery is also swept while serving so a surviving replica fences abandoned writers after
    // a peer loss. Each pass is bounded in the recording crate; live leases are left untouched.
    if recording_cfg.enabled {
        let maintenance = MaintenanceHealth::new("recording_recovery");
        debug_state.register(Box::new(maintenance.clone()));
        supervisor.register_started(Box::new(AuthoritySvc::Task {
            name: "recording-recovery",
            task: recording_recovery_task(backend.clone(), maintenance),
        }));
    }


    let debug_state = Arc::new(debug_state);
    supervisor.register(Box::new(ProxySvc {
        ingress: ingress.clone(),
        pool: pool.clone(),
        hosts: pathways.as_ref().map(|_| hosts.clone()),
        listen: settings.proxy_listen.clone(),
        auth_router: pw_auth::router(auth_state.clone()),
        recovery_router: pw_auth::ca_recovery::router(pw_auth::ca_recovery::RecoveryState {
            ca: auth_state.ca.clone(),
            trust: auth_state.trust.clone(),
            locks: auth_state.locks.clone(),
            backend: auth_state.backend.clone(),
            cluster: auth_state.cluster.clone(),
        }),
        web: Some(web.merge(pw_debug::readiness_router(debug_state.clone()))),
        enforcement: enforcement.clone(),
    }));

    // Own both monitors for the serving lifetime. No listener starts before its trust snapshot
    // is installed and a real backend watermark establishes continuity.
    let remote_ca_watcher = remote_ca_task(
        ingress.clone(),
        backend.clone(),
        pool.clone(),
        remote_trust.clone(),
    );
    let local_ca_watcher = ca_rotation_task(
        normal_identity.clone(),
        backend.clone(),
        pool.clone(),
        local_trust.clone(),
    );
    let trust_ready = tokio::select! {
        biased;
        _ = local_ca_watcher.stopped() => Err(Error::internal("local TLS trust monitor ended during startup")),
        _ = remote_ca_watcher.stopped() => Err(Error::internal("remote TLS trust monitor ended during startup")),
        result = async {
            let (local, remote) = tokio::join!(local_trust.wait_ready(), remote_trust.wait_ready());
            local.and(remote).map(|_| ())
        } => result,
    };
    if let Err(error) = trust_ready {
        local_ca_watcher.cancel();
        remote_ca_watcher.cancel();
        let (local, remote) = tokio::join!(
            local_ca_watcher.supervise(CancellationToken::new()),
            remote_ca_watcher.supervise(CancellationToken::new()),
        );
        local.and(remote)?;
        return Err(error);
    }
    // Initial trust installation owns refresh until readiness. Starting the periodic
    // worker earlier queues duplicate refreshes behind the same serialized writer.
    supervisor.register_started(Box::new(AuthoritySvc::Task {
        name: "proxy-identity-renewal",
        task: normal_identity.task(),
    }));
    supervisor.register_started(Box::new(AuthoritySvc::Task {
        name: "local-tls-trust",
        task: local_ca_watcher,
    }));
    supervisor.register_started(Box::new(AuthoritySvc::Task {
        name: "remote-tls-trust",
        task: remote_ca_watcher,
    }));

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
                    root_ca_pem: std::fs::read_to_string(
                        std::env::var("PATHWARD_FEDERATION_ROOT_CA").map_err(|_| {
                            Error::bad_parameter("PATHWARD_FEDERATION_ROOT_CA is required")
                        })?,
                    )
                    .map_err(|e| Error::not_found(format!("read federation root CA: {e}")))?,
                    root_recovery_ca_pem: std::fs::read_to_string(
                        std::env::var("PATHWARD_FEDERATION_ROOT_RECOVERY_CA").map_err(|_| {
                            Error::bad_parameter("PATHWARD_FEDERATION_ROOT_RECOVERY_CA is required")
                        })?,
                    )
                    .map_err(|e| Error::not_found(format!("read federation recovery CA: {e}")))?,
                    role_map: pw_federation::parse_role_map(&env_or(
                        "PATHWARD_FEDERATION_ROLE_MAP",
                        "",
                    ))?,
                };
                let ca_dyn: Arc<dyn pw_ca::Issuer> = ca.clone();
                leaf_tunnel::bootstrap_join(&ca_dyn, &trust, &audit, &settings.cluster, join)
                    .await?;
            }
        }
    }

    if persistent_ca {
        let max_user_connections = optional_env("PATHWARD_LEAF_MAX_USER_CONNECTIONS")?
            .map(|value| {
                value.parse::<usize>().map_err(|error| {
                    Error::bad_parameter(format!("PATHWARD_LEAF_MAX_USER_CONNECTIONS: {error}"))
                })
            })
            .transpose()?
            .unwrap_or(leaf_tunnel::DEFAULT_MAX_USER_CONNECTIONS);
        if max_user_connections == 0 {
            return Err(Error::bad_parameter(
                "PATHWARD_LEAF_MAX_USER_CONNECTIONS must be greater than zero",
            ));
        }
        supervisor.register(Box::new(AuthoritySvc::Leaf(Arc::new(
            leaf_tunnel::LeafTunnels {
                ca: ca.clone(),
                roles: role_store.clone(),
                enforcement,
                app_ttl: auth_state.credentials.caps().app_cert,
                user_connections: Arc::new(pw_app::ConnLimiter::new(max_user_connections)),
                trust: trust.clone(),
                pool: pool.clone(),
                backend: backend.clone(),
                cluster: settings.cluster.clone(),
                health: leaf_health,
            },
        ))));
    }
    supervisor.register(Box::new(DebugSvc {
        state: debug_state,
        listen: settings.debug_listen.clone(),
    }));

    tracing::info!(
        auth = "in-process",
        proxy = %settings.proxy_listen,
        debug = %settings.debug_listen,
        "services starting"
    );
    Ok(Some(shutdown))
}

enum AuthoritySvc {
    Ca(Arc<CertAuthority>),
    Locks(Arc<BackendLockStore>),
    Policy(Arc<pw_rbac::BackendRoleStore>),
    Config(Arc<pw_config::ConfigHandle>),
    Providers(Arc<pw_sso::registry::ProviderRegistry>),
    Trust(Arc<pw_federation::TrustStore>),
    Leaf(Arc<leaf_tunnel::LeafTunnels>),
    Recording(Arc<dyn pw_session::Recorder>),
    Task {
        name: &'static str,
        task: AuthorityTask,
    },
}

#[async_trait]
impl Service for AuthoritySvc {
    fn name(&self) -> &str {
        match self {
            Self::Ca(_) => "ca-authority",
            Self::Locks(_) => "lock-authority",
            Self::Policy(_) => "policy-authority",
            Self::Config(_) => "configuration-authority",
            Self::Providers(_) => "sso-authority",
            Self::Trust(_) => "federation-authority",
            Self::Leaf(_) => "leaf-tunnels",
            Self::Recording(_) => "session-recording",
            Self::Task { name, .. } => name,
        }
    }

    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        match self {
            Self::Ca(owner) => owner.supervise(shutdown).await,
            Self::Locks(owner) => owner.supervise(shutdown).await,
            Self::Policy(owner) => owner.supervise(shutdown).await,
            Self::Config(owner) => owner.supervise(shutdown).await,
            Self::Providers(owner) => owner.supervise(shutdown).await,
            Self::Trust(owner) => owner.supervise(shutdown).await,
            Self::Leaf(owner) => owner.clone().run(shutdown).await,
            Self::Recording(owner) => {
                shutdown.cancelled().await;
                owner.shutdown().await
            }
            Self::Task { task, .. } => task.supervise(shutdown).await,
        }
    }
}

#[derive(Clone)]
struct MaintenanceHealth {
    name: &'static str,
    ready: Arc<AtomicBool>,
}

impl MaintenanceHealth {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            ready: Arc::new(AtomicBool::new(false)),
        }
    }

    fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }
}

#[async_trait]
impl pw_debug::HealthCheck for MaintenanceHealth {
    fn name(&self) -> &str {
        self.name
    }

    async fn check(&self) -> std::result::Result<(), String> {
        if self.ready.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err("maintenance_unavailable".into())
        }
    }
}

struct AuthorityHealth {
    process: pw_supervisor::SupervisorHealth,
    backend: Arc<dyn Backend>,
    ca: Arc<CertAuthority>,
    locks: Arc<BackendLockStore>,
    roles: Arc<pw_rbac::BackendRoleStore>,
    config: Arc<pw_config::ConfigHandle>,
    providers: Arc<pw_sso::registry::ProviderRegistry>,
    trust: Arc<pw_federation::TrustStore>,
    local_trust: AuthorityStatus,
    remote_trust: AuthorityStatus,
    pathways: Option<PathwaysSvc>,
    leaf: Option<leaf_tunnel::LeafHealth>,
}

#[async_trait]
impl pw_debug::HealthCheck for AuthorityHealth {
    fn name(&self) -> &str {
        "authority"
    }

    async fn check(&self) -> std::result::Result<(), String> {
        let process = self.process.readiness();
        if !process.is_ready() {
            return Err(process.as_label().into());
        }
        if self
            .pathways
            .as_ref()
            .is_some_and(|service| !service.is_ready())
        {
            return Err("pathways_unavailable".into());
        }
        if self.leaf.as_ref().is_some_and(|health| !health.is_ready()) {
            return Err("leaf_tunnel_unavailable".into());
        }
        for (name, state) in [
            ("ca", self.ca.cache_state()),
            ("locks", self.locks.cache_state()),
            ("policy", self.roles.cache_state()),
            ("configuration", self.config.cache_state()),
            ("sso", self.providers.cache_state()),
            ("federation", self.trust.cache_state()),
            ("local_tls", self.local_trust.state()),
            ("remote_tls", self.remote_trust.state()),
        ] {
            if !matches!(state, CacheState::Consistent { .. }) {
                return Err(format!("{name}_unavailable"));
            }
        }
        match tokio::time::timeout(CONTINUITY_DEADLINE, self.backend.watermark(&[])).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err("backend_unavailable".into()),
        }
    }
}

/// Reconcile the proxy tunnel verifier and relay pool with the current remote (leaf) clusters:
/// trust the host CAs of every *enabled* remote on the tunnel listener, and evict any live leaf
/// tunnel whose remote is now disabled or deleted so the root both refuses new tunnels AND closes
/// existing ones and stops routing to it (Requirement 7.2).
async fn reload_remote_ca_anchors(
    ingress: &Ingress,
    items: &BTreeMap<String, Item>,
    pool: &pw_tunnel::RelayPool,
) -> Result<()> {
    let mut enabled = std::collections::HashSet::new();
    let mut views = Vec::new();
    let mut checks = Vec::with_capacity(items.len());
    for item in items.values() {
        let remote: pw_federation::RemoteCluster = serde_json::from_slice(&item.value)
            .map_err(|error| Error::bad_parameter(format!("remote trust snapshot: {error}")))?;
        pw_federation::validate_cluster_name(&remote.name)?;
        if item.key != format!("{}{}", pw_federation::REMOTE_PREFIX, remote.name) {
            return Err(Error::bad_parameter("remote trust key/name mismatch"));
        }
        if remote.enabled {
            match remote.leaf_trust.clone().verify(
                &remote.leaf_recovery_ca_pem,
                &remote.name,
                pw_ca::CaType::Tls,
                SystemTime::now(),
            ) {
                Ok(view) => {
                    enabled.insert(remote.name);
                    views.push(view);
                    checks.push(Condition::Revision {
                        key: item.key.clone(),
                        revision: item.revision.clone(),
                    });
                }
                Err(error) => {
                    tracing::warn!(peer = %remote.name, %error, "foreign trust view unavailable");
                }
            }
        }
    }
    ingress.reload_tunnel_trust(&views, checks)?;
    let ids: Vec<String> = pool.list().into_iter().map(|relay| relay.id).collect();
    for id in leaf_tunnels_to_evict(&ids, &enabled) {
        tracing::info!(relay = %id, "federation: closing tunnel for disabled/removed/expired leaf");
        pool.remove(&id);
    }
    Ok(())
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
/// Serialize complete verifier replacements with periodic identity renewal. An older
/// snapshot must never overwrite a just-acknowledged join.
struct RecoveryListener {
    ingress: Arc<Ingress>,
    trust: Arc<pw_federation::TrustStore>,
    ca: Arc<dyn Issuer>,
    identity: tokio::sync::Mutex<pw_ca::CertPair>,
}

impl RecoveryListener {
    async fn publish(&self, renewed: Option<pw_ca::CertPair>, joined: Option<(&str, &str)>) -> Result<()> {
        let mut cert = self.identity.lock().await;
        let mut peers = vec![self.ca.recovery_anchor().await?];
        let mut found = joined.is_none();
        for remote in self.trust.list_remote().await? {
            if remote.enabled && !remote.leaf_recovery_ca_pem.is_empty() {
                found |= joined == Some((remote.name.as_str(), remote.leaf_recovery_ca_pem.as_str()));
                peers.push(remote.leaf_recovery_ca_pem);
            }
        }
        if !found {
            return Err(Error::access_denied("joined leaf has no enabled recovery authority"));
        }
        for trusted in self.trust.list_trusted().await? {
            if trusted.enabled && !trusted.root_recovery_ca_pem.is_empty() {
                peers.push(trusted.root_recovery_ca_pem);
            }
        }
        let lease = SystemTime::now().checked_add(Duration::from_secs(90))
            .ok_or_else(|| Error::internal("recovery lease overflow"))?;
        let next = renewed.as_ref().unwrap_or(&cert);
        self.ingress.reload_recovery(&next.cert_pem, &next.key_pem, &peers, Vec::new(), lease)?;
        if let Some(next) = renewed {
            *cert = next;
        }
        Ok(())
    }
}

#[async_trait]
impl pw_auth::ca_recovery::RecoveryPeerPublisher for RecoveryListener {
    async fn publish_joined(&self, leaf: &str, recovery_pin: &str) -> Result<()> {
        self.publish(None, Some((leaf, recovery_pin))).await
    }
}

fn recovery_refresh_task(
    listener: Arc<RecoveryListener>,
    name: String,
) -> AuthorityTask {
    AuthorityTask::spawn("recovery trust monitor", move |shutdown| async move {
        let mut refresh = tokio::time::interval(Duration::from_secs(60));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        refresh.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                _ = refresh.tick() => {
                    let cert = listener.ca.issue_recovery_tls(pw_ca::RecoveryTlsReq {
                        operation_id: uuid::Uuid::new_v4().to_string(),
                        actor: "system".into(),
                        name: name.clone(),
                        ttl: Duration::from_secs(5 * 60),
                        dns_names: vec![name.clone()],
                        checks: Vec::new(),
                    }).await?;
                    listener.publish(Some(cert), None).await?;
                }
            }
        }
    })
}

/// Positioned local trust monitoring. The owner aborts on drop; an errored or stalled generation
/// cannot continue admitting handshakes through the previously installed verifier.
fn ca_rotation_task(
    identity: Arc<normal_identity::Runtime>,
    backend: Arc<dyn Backend>,
    pool: Arc<pw_tunnel::RelayPool>,
    status: AuthorityStatus,
) -> AuthorityTask {
    AuthorityTask::spawn("local TLS trust monitor", move |shutdown| async move {
        loop {
            let result: Result<()> = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                result = async {
                    let (mut watch, snapshot) = AuthorityWatch::open(
                        backend.clone(), pw_ca::CA_TLS_KEY, status.clone(), Vec::new(),
                    ).await?;
                    // Subscriptions are prefix-scoped: this snapshot also includes
                    // trust-ledger and rotation history rows below the CA key.
                    if !snapshot.items.iter().any(|item| item.key == pw_ca::CA_TLS_KEY) {
                        return Err(Error::access_denied("TLS authority snapshot omitted its CA row"));
                    }
                    tokio::time::timeout(CONTINUITY_DEADLINE,
                        identity.refresh(),
                    ).await.map_err(|_| Error::unavailable("TLS authority reload deadline exceeded"))??;
                    watch.applied()?;
                    // Runtime's renewal task owns the timer and handoff deadlines.
                    // Keep polling continuity while it renews an unchanged CA; a
                    // second refresh here queues behind it and starves this watch.
                    loop {
                        let change = watch.next().await?;
                        if change.event.key() != pw_ca::CA_TLS_KEY {
                            watch.applied()?;
                            continue;
                        }
                        let Event::Put(_) = change.event else {
                            return Err(Error::access_denied("TLS authority was removed"));
                        };
                        tokio::time::timeout(CONTINUITY_DEADLINE,
                            identity.refresh(),
                        ).await.map_err(|_| Error::unavailable("TLS authority reload deadline exceeded"))??;
                        watch.applied()?;
                    }
                } => result,
            };
            let error = result
                .err()
                .ok_or_else(|| Error::internal("local trust monitor returned"))?;
            for relay in pool.list() {
                pool.remove(&relay.id);
            }
            if !matches!(error, Error::Unavailable(_) | Error::HistoryUnavailable(_)) {
                return Err(error);
            }
            tracing::warn!(%error, "local trust unavailable; recovering without serving");
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    })
}

/// Install complete decoded remote snapshots and apply ordered changes before acknowledging
/// progress. Backend heartbeats, not passive watch traffic, maintain authority continuity.
fn remote_ca_task(
    ingress: Arc<Ingress>,
    backend: Arc<dyn Backend>,
    pool: Arc<pw_tunnel::RelayPool>,
    status: AuthorityStatus,
) -> AuthorityTask {
    AuthorityTask::spawn("remote TLS trust monitor", move |shutdown| async move {
        loop {
            let result: Result<()> = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                result = async {
                    let (mut watch, snapshot) = AuthorityWatch::open(
                        backend.clone(), pw_federation::REMOTE_PREFIX, status.clone(), Vec::new(),
                    ).await?;
                    let mut items: BTreeMap<String, Item> = snapshot.items.into_iter()
                        .map(|item| (item.key.clone(), item)).collect();
                    reload_remote_ca_anchors(&ingress, &items, &pool).await?;
                    watch.applied()?;
                    let mut refresh = tokio::time::interval(Duration::from_secs(60));
                    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    refresh.tick().await;
                    loop {
                        tokio::select! {
                            biased;
                            _ = refresh.tick() => {
                                reload_remote_ca_anchors(&ingress, &items, &pool).await?;
                            }
                            change = watch.next() => {
                                let change = change?;
                                match change.event {
                                    Event::Put(item) => { items.insert(item.key.clone(), item); }
                                    Event::Delete { key } => { items.remove(&key); }
                                }
                                reload_remote_ca_anchors(&ingress, &items, &pool).await?;
                                watch.applied()?;
                            }
                        }
                    }
                } => result,
            };
            let error = result
                .err()
                .ok_or_else(|| Error::internal("remote trust monitor returned"))?;
            ingress.reload_tunnel_trust(&[], Vec::new())?;
            for relay in pool.list() {
                pool.remove(&relay.id);
            }
            if !matches!(error, Error::Unavailable(_) | Error::HistoryUnavailable(_)) {
                return Err(error);
            }
            tracing::warn!(%error, "remote trust unavailable; recovering without serving");
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    })
}

/// A [`pw_tunnel::ChannelHandler`] terminating the Pathway reverse recording channel: it decodes the
/// agent's recording frames into calls on the shared durable recorder (specs/session-recording §3.4).
struct RecordingTerminator {
    recorder: Arc<dyn pw_session::Recorder>,
    policy: pw_recording::FailurePolicy,
}

#[async_trait]
impl pw_tunnel::ChannelHandler for RecordingTerminator {
    async fn handle(&self, stream: Box<dyn pw_tunnel::RwStream>) -> Result<()> {
        pw_recording::replay_frames(stream, self.recorder.clone(), self.policy).await
    }
}

fn recording_recovery_task(
    backend: Arc<dyn Backend>,
    health: MaintenanceHealth,
) -> AuthorityTask {
    AuthorityTask::spawn("recording recovery", move |shutdown| async move {
        let mut cursor = None;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    health.set_ready(false);
                    return Ok(());
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            match pw_recording::recover_interrupted_page(&backend, cursor.as_deref()).await {
                Ok((count, next)) => {
                    cursor = next;
                    health.set_ready(true);
                    if count > 0 {
                        tracing::warn!(count, "recovered abandoned recordings");
                    }
                }
                Err(Error::Unavailable(error)) => {
                    health.set_ready(false);
                    tracing::warn!(%error, "recording recovery dependency unavailable");
                }
                Err(error) => {
                    health.set_ready(false);
                    return Err(error);
                }
            }
        }
    })
}
/// Periodically sweep recordings past their retention period (REQ-033, REQ-036). Cadence is the
/// retention period capped to [60s, 1h]; on the Postgres backend the sweep's CAS claim keeps
/// concurrent instances from double-deleting.
fn retention_task(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn pw_audit::Log>,
    period: Duration,
    health: MaintenanceHealth,
) -> AuthorityTask {
    let interval = period
        .min(Duration::from_secs(3600))
        .max(Duration::from_secs(60));
    AuthorityTask::spawn("recording retention", move |shutdown| async move {
        let mut delay = Duration::ZERO;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    health.set_ready(false);
                    return Ok(());
                }
                _ = tokio::time::sleep(delay) => {}
            }
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::internal("recording retention clock precedes epoch"))?
                .as_millis();
            let now_ms = u64::try_from(now_ms).map_err(|_| {
                Error::internal("recording retention clock exceeds supported range")
            })?;
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    health.set_ready(false);
                    return Ok(());
                }
                result = pw_recording::run_retention_sweep(&backend, &audit, period, now_ms) => result,
            };
            match result {
                Ok(count) => {
                    health.set_ready(true);
                    delay = interval;
                    if count > 0 {
                        tracing::info!(count, "retention deleted expired recordings");
                    }
                }
                Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_))) => {
                    health.set_ready(false);
                    delay = Duration::from_secs(1);
                    tracing::warn!(%error, "recording retention dependency unavailable");
                }
                Err(error) => {
                    health.set_ready(false);
                    return Err(error);
                }
            }
        }
    })
}

struct SignalSvc {
    health: pw_supervisor::SupervisorHealth,
}

#[async_trait]
impl Service for SignalSvc {
    fn name(&self) -> &str {
        "signal-monitor"
    }

    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(
                    |error| Error::internal(format!("install SIGTERM handler: {error}")),
                )?;
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| Error::internal(format!("monitor SIGINT: {error}")))?;
                }
                received = term.recv() => {
                    received.ok_or_else(|| Error::internal("SIGTERM signal stream closed"))?;
                }
            }
        }
        #[cfg(not(unix))]
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            result = tokio::signal::ctrl_c() => {
                result.map_err(|error| Error::internal(format!("monitor shutdown signal: {error}")))?;
            }
        }
        tracing::info!("shutdown signal received");
        self.health.request_shutdown(&shutdown);
        Ok(())
    }
}

struct ProxySvc {
    ingress: Arc<Ingress>,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Option<Arc<pw_pathways_remote::HostRegistry>>,
    listen: String,
    auth_router: axum::Router,
    recovery_router: axum::Router,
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
    roles: Arc<pw_rbac::BackendRoleStore>,
    ssh_policy: Arc<ssh_policy::ChannelPolicy>,
    pathways: Option<Arc<pw_pathways_svc::Orchestrator>>,
}

#[async_trait]
impl pw_proxy::TargetResolver for RelayDefResolver {
    fn ssh_channel_authorizer(
        &self,
        target: &str,
        outer: &pw_identity::AuthContext,
        device: Option<&pw_identity::AuthContext>,
    ) -> Result<Arc<dyn pw_session::execution::SshChannelAuthorizer>> {
        self.ssh_policy.forwarded(target, outer, device)
    }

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

    async fn contains_target(&self, target: &str) -> Result<bool> {
        Ok(pw_adminops::relays::list_relay_defs(&self.backend)
            .await?
            .iter()
            .any(|definition| {
                definition.apps.iter().any(|app| {
                    app.name == target || app.cluster_hostname.as_deref() == Some(target)
                })
            }))
    }
    async fn replica_owner(&self, target: &str) -> Result<Option<String>> {
        let defs = pw_adminops::relays::list_relay_defs(&self.backend).await?;
        let mut owner = None;
        for definition in defs {
            if definition.apps.iter().any(|app| app.name == target || app.cluster_hostname.as_deref() == Some(target)) {
                if owner.is_some() {
                    return Err(Error::access_denied("application has ambiguous replica ownership"));
                }
                owner = Some(definition.node_name);
            }
        }
        Ok(owner)
    }

    async fn http_upstream(&self, relay_cn: &str, target: &str) -> Result<Option<String>> {
        let node = relay_cn.rsplit('/').next().unwrap_or(relay_cn);
        let item = self
            .backend
            .get(&format!("{}{node}", pw_adminops::relays::RELAY_DEF_PREFIX))
            .await?;
        let definition: pw_adminops::relays::RelayDef = serde_json::from_slice(&item.value)
            .map_err(|error| Error::unavailable(format!("relay definition decode: {error}")))?;
        if definition.node_name != node {
            return Err(Error::access_denied("relay definition key/name mismatch"));
        }
        let app = definition
            .apps
            .into_iter()
            .find(|app| app.name == target || app.cluster_hostname.as_deref() == Some(target))
            .ok_or_else(|| {
                Error::access_denied("selected relay does not serve this application")
            })?;
        if app.uri.starts_with("http://") || app.uri.starts_with("https://") {
            Ok(Some(app.uri))
        } else if app.uri.starts_with("tcp://") {
            Ok(None)
        } else {
            Err(Error::bad_parameter(
                "unsupported application upstream scheme",
            ))
        }
    }

    async fn authorize_target(
        &self,
        relay_cn: &str,
        target: &str,
        caller: &pw_identity::CertIdentity,
    ) -> Result<AdmissionChecks> {
        if let Some(id) = target.strip_prefix("pathway/") {
            if relay_cn != target {
                return Err(Error::access_denied(
                    "selected relay does not match the pathway",
                ));
            }
            let pathways = self
                .pathways
                .as_ref()
                .ok_or_else(|| Error::unavailable("pathway authority is not configured"))?;
            return pathways.connection_admission(caller, id).await;
        }
        let authority = self.roles.authority(&caller.identity.roles).await?;
        let node = relay_cn.rsplit('/').next().unwrap_or(relay_cn);
        let key = format!("{}{}", pw_adminops::relays::RELAY_DEF_PREFIX, node);
        let item = self.backend.get(&key).await?;
        let definition: pw_adminops::relays::RelayDef = serde_json::from_slice(&item.value)
            .map_err(|error| Error::unavailable(format!("relay authority decode: {error}")))?;
        if definition.node_name != node {
            return Err(Error::access_denied("relay definition key/name mismatch"));
        }
        let app = definition
            .apps
            .into_iter()
            .find(|app| app.name == target || app.cluster_hostname.as_deref() == Some(target))
            .ok_or_else(|| {
                Error::access_denied("selected relay does not serve this application")
            })?;
        pw_app::validate_target_port(
            &app.uri,
            caller
                .route_to_app
                .as_ref()
                .map_or(0, |route| route.target_port),
            app.tcp_ports.iter().map(|port| pw_app::TcpPort {
                port: *port,
                end_port: 0,
            }),
        )?;
        if authority.roles.is_empty()
            || (!app.required_roles.is_empty()
                && !app
                    .required_roles
                    .iter()
                    .any(|role| authority.roles.contains_key(role)))
        {
            return Err(Error::access_denied(
                "no current role permits this application",
            ));
        }
        let mut checks = authority.check_access(
            &caller.identity,
            pw_rbac::ResourceKind::App,
            pw_rbac::Action::Read,
            &app.into_access_labels(),
        )?;
        checks.add_conditions(vec![Condition::Revision {
            key,
            revision: item.revision,
        }]);
        Ok(checks)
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
            self.auth_router.clone(),
            Some(self.recovery_router.clone()),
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
                checks: Vec::new(),
                node_name: node_name.to_string(),
                principals: principals.to_vec(),
                ttl,
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: "system".into(),
                expires: None,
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
    Ok(
        match config_root
            .proxy
            .as_ref()
            .and_then(|p| p.data_dir.clone())
            .filter(|d| !d.is_empty())
        {
            Some(d) => std::path::Path::new(&d).join("ssh"),
            None => std::env::temp_dir().join("pathwarden-ssh"),
        },
    )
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
    health: MaintenanceHealth,
) -> AuthorityTask {
    AuthorityTask::spawn(kind, move |shutdown| async move {
        health.set_ready(true);
        let period = Duration::from_secs(SSH_NODE_TTL_SECS / 2);
        let mut delay = period;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    health.set_ready(false);
                    return Ok(());
                }
                _ = tokio::time::sleep(delay) => {}
            }
            let mut res = pw_inventory::Resource::new(kind, &name);
            res.addr = addr.clone();
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    health.set_ready(false);
                    return Ok(());
                }
                result = tokio::time::timeout(
                    CONTINUITY_DEADLINE,
                    registry.register(res, Duration::from_secs(SSH_NODE_TTL_SECS), Vec::new()),
                ) => result.unwrap_or_else(|_| Err(Error::unavailable("inventory heartbeat timed out"))),
            };
            match result {
                Ok(()) => {
                    health.set_ready(true);
                    delay = period;
                    tracing::debug!(kind, name = %name, "inventory heartbeat");
                }
                Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_))) => {
                    health.set_ready(false);
                    delay = Duration::from_secs(1);
                    tracing::warn!(kind, %error, "inventory dependency unavailable");
                }
                Err(error) => {
                    health.set_ready(false);
                    return Err(error);
                }
            }
        }
    })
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
    /// Finite SSH CA view; each accepted connection checks its expiry before admission.
    ssh_trust: pw_ca::TrustView,
    ca: Arc<dyn pw_ca::Issuer>,
    recorder: Arc<dyn pw_session::Recorder>,
    locks: Arc<BackendLockStore>,
    backend: Arc<dyn pw_backend::Backend>,
    ssh_policy: Arc<ssh_policy::ChannelPolicy>,
    node_name: String,
    /// Issues + renews this server's host certificate (delegates to the in-process CA).
    host_issuer: Arc<dyn pw_ssh::host::HostCertIssuer>,
    /// Where the host key + certificate are persisted (mode 0600).
    host_dir: std::path::PathBuf,
    registry: Arc<dyn Registry>,
    maintenance: MaintenanceHealth,
    renewal_health: MaintenanceHealth,
}

#[async_trait]
impl Service for SshAccessSvc {
    fn name(&self) -> &str {
        "ssh-access"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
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

        // Register the node in inventory now (so it is present before the first connection) and keep
        // it alive with a half-TTL heartbeat (Requirement 10.7).
        let mut res = pw_inventory::Resource::new("node", &self.node_name);
        res.addr = self.listen.clone();
        self.registry
            .register(res, Duration::from_secs(SSH_NODE_TTL_SECS), Vec::new())
            .await?;
        tracing::info!(node = %self.node_name, addr = %self.listen, "ssh access node registered in inventory");

        let mut ssh_trust = self.ssh_trust.clone();
        let consumer = format!("ssh:{}:{}", self.node_name, uuid::Uuid::new_v4());
        self.ca
            .acknowledge_trust(
                ssh_trust.as_signed().clone(),
                &consumer,
                "system",
                ssh_trust.authority_checks(),
            )
            .await?;
        let listener = tokio::net::TcpListener::bind(&self.listen)
            .await
            .map_err(|e| Error::unavailable(format!("ssh access bind {}: {e}", self.listen)))?;
        tracing::info!("ssh access listening on {}", self.listen);
        let renewal_health = self.renewal_health.clone();
        let renewal = pw_ssh::host::spawn_host_cert_renewal(
            self.host_issuer.clone(),
            host_key.clone(),
            pw_ssh::host::HostRenewalConfig {
                node_name: self.node_name.clone(),
                principals: host_principals,
                ttl: host_ttl,
                dir: self.host_dir.clone(),
            },
            host_id.valid_before,
            move |ready| renewal_health.set_ready(ready),
        );
        let heartbeat = spawn_inventory_heartbeat(
            self.registry.clone(),
            "node",
            self.node_name.clone(),
            self.listen.clone(),
            self.maintenance.clone(),
        );
        let runtime = Arc::new(pw_session::guard::SessionRuntime::new(self.backend.clone()));
        let mut connections = tokio::task::JoinSet::new();
        let mut trust_refresh = tokio::time::interval(Duration::from_secs(60));
        trust_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        trust_refresh.tick().await;
        let mut result = loop {
            tokio::select! {
                biased;
                _ = renewal.stopped() => break Err(Error::internal("SSH host renewal stopped")),
                _ = heartbeat.stopped() => break Err(Error::internal("SSH inventory heartbeat stopped")),
                _ = trust_refresh.tick() => {
                    ssh_trust = match self.ca.trust_view(pw_ca::CaType::Ssh).await {
                        Ok(view) => view,
                        Err(error) => break Err(error),
                    };
                    if let Err(error) = self.ca.acknowledge_trust(
                        ssh_trust.as_signed().clone(), &consumer, "system", ssh_trust.authority_checks(),
                    ).await {
                        break Err(error);
                    }
                }
                _ = shutdown.cancelled() => break Ok(()),
                completed = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(_)) = completed {
                        break Err(Error::internal("SSH connection owner panicked"));
                    }
                }
                accepted = listener.accept() => {
                    let (tcp, _) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            break Err(Error::unavailable(format!("SSH access accept: {e}")));
                        }
                    };
                    // Serve the current (stable, renewable) host key rather than a fresh per-connection
                    // one (task 11.1), so a host-key-pinning client sees a consistent key.
                    let host_key = match host_key.lock() {
                        Ok(guard) => (**guard).clone(),
                        Err(_) => {
                            break Err(Error::internal("SSH access host key lock poisoned"));
                        }
                    };
                    let recorder = self.recorder.clone();
                    let locks: Arc<dyn pw_locks::LockStore> = self.locks.clone();
                    let node = self.node_name.clone();
                    let trust = ssh_trust.clone();
                    let runtime = runtime.clone();
                    let source = self.ssh_policy.clone();
                    let target: Arc<str> = node.as_str().into();
                    let policy: Arc<pw_ssh::server::SshPolicyFactory> = Arc::new(move |peer, signed| source.direct(target.clone(), peer, signed));
                    connections.spawn(async move {
                        if let Err(e) = pw_ssh::server::serve_ssh_session_with_policy(
                            tcp,
                            host_key,
                            &trust,
                            pw_ssh::server::SshSessionConfig::new(recorder, node, runtime),
                            locks,
                            policy,
                        )
                        .await
                        {
                            tracing::debug!("ssh access session: {e}");
                        }
                    });
                }
            }
        };
        drop(listener);
        renewal.cancel();
        heartbeat.cancel();
        connections.abort_all();
        while let Some(completed) = connections.join_next().await {
            if let Err(error) = completed {
                if !error.is_cancelled() {
                    result = Err(Error::internal(
                        "SSH connection owner panicked during shutdown",
                    ));
                }
            }
        }
        let (renewed, heartbeat, stopped) = tokio::join!(
            renewal.supervise(shutdown.clone()),
            heartbeat.supervise(shutdown.clone()),
            runtime.shutdown(),
        );
        let deregistered = self
            .registry
            .deregister("node", &self.node_name, Vec::new())
            .await;
        renewed
            .and(heartbeat)
            .and(result)
            .and(stopped)
            .and(deregistered)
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
    ingress: Arc<Ingress>,
    authorizer: Arc<pw_kube::KubeAuthorizer>,
    /// The upstream API server address (host:port) requests are forwarded to.
    upstream_addr: String,
    registry: Arc<dyn Registry>,
    /// Audit sink for exec/port-forward events (Requirement 12.4).
    audit: Arc<dyn pw_audit::Log>,
    maintenance: MaintenanceHealth,
}

#[async_trait]
impl Service for KubeAccessSvc {
    fn name(&self) -> &str {
        "kube-access"
    }
    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        // Register the cluster in inventory before serving, then keep it alive at half the TTL.
        let mut res = pw_inventory::Resource::new("kube_cluster", &self.authorizer.cluster.name);
        res.addr = self.listen.clone();
        self.registry
            .register(res, Duration::from_secs(SSH_NODE_TTL_SECS), Vec::new())
            .await?;
        tracing::info!(cluster = %self.authorizer.cluster.name, addr = %self.listen, "kube access cluster registered in inventory");

        let listener = tokio::net::TcpListener::bind(&self.listen)
            .await
            .map_err(|e| Error::unavailable(format!("kube access bind {}: {e}", self.listen)))?;
        tracing::info!("kube access listening on {}", self.listen);
        let heartbeat = spawn_inventory_heartbeat(
            self.registry.clone(),
            "kube_cluster",
            self.authorizer.cluster.name.clone(),
            self.listen.clone(),
            self.maintenance.clone(),
        );
        let runtime = Arc::new(pw_session::guard::SessionRuntime::new(
            self.authorizer.backend.clone(),
        ));
        let mut connections = tokio::task::JoinSet::new();
        let mut result = loop {
            tokio::select! {
                biased;
                _ = heartbeat.stopped() => break Err(Error::internal("Kubernetes inventory heartbeat stopped")),
                _ = shutdown.cancelled() => break Ok(()),
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(_)) = result {
                        break Err(Error::internal("Kubernetes connection owner panicked"));
                    }
                }
                accepted = listener.accept() => {
                    let (tcp, _) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            break Err(Error::unavailable(format!("Kubernetes access accept: {e}")));
                        }
                    };
                    let ingress = self.ingress.clone();
                    let authorizer = self.authorizer.clone();
                    let upstream = self.upstream_addr.clone();
                    let audit = self.audit.clone();
                    let runtime = runtime.clone();
                    connections.spawn(async move {
                        let accepted = match ingress.accept_local(tcp).await {
                            Ok(accepted) => accepted,
                            Err(e) => {
                                tracing::debug!("kube tls accept: {e}");
                                return;
                            }
                        };
                        if !matches!(accepted.alpn(), None | Some(b"http/1.1")) {
                            tracing::debug!("kube: unsupported negotiated protocol");
                            return;
                        }
                        let transport = accepted.transport_context().clone();
                        if let Err(e) = pw_kube::serve_kube_transport(
                            accepted.stream, &transport, authorizer, &runtime, upstream, Some(audit),
                        )
                        .await
                        {
                            tracing::debug!("kube session: {e}");
                        }
                    });
                }
            }
        };
        drop(listener);
        heartbeat.cancel();
        connections.abort_all();
        while let Some(completed) = connections.join_next().await {
            if let Err(error) = completed {
                if !error.is_cancelled() {
                    result = Err(Error::internal(
                        "Kubernetes connection owner panicked during shutdown",
                    ));
                }
            }
        }
        let (heartbeat, cleanup) =
            tokio::join!(heartbeat.supervise(shutdown.clone()), runtime.shutdown(),);
        let deregistered = self
            .registry
            .deregister("kube_cluster", &self.authorizer.cluster.name, Vec::new())
            .await;
        heartbeat.and(result).and(cleanup).and(deregistered)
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

    #[tokio::test]
    async fn workload_bootstrap_does_not_resurrect_a_revoked_bot() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let profile = K8sBotProfile::from_jwks_json(
            "binding",
            "1",
            "issuer",
            r#"{"keys":[]}"#,
            "ns",
            "sa",
            "uid",
            Duration::from_secs(60),
        )?
        .with_bot("test-bot", "test-role")
        .bind(backend.clone(), audit.clone(), "setup", "operator")
        .await?;
        bootstrap_workload_bot(backend.clone(), audit.clone(), &profile).await?;
        let key = bot_key(profile.bot_name());
        let bot: BotRecord = serde_json::from_slice(&backend.get(&key).await?.value)?;
        assert_eq!(bot.permitted_roles, ["test-role"]);
        backend.delete(&key).await?;
        bootstrap_workload_bot(backend.clone(), audit.clone(), &profile).await?;
        assert!(matches!(backend.get(&key).await, Err(Error::NotFound(_))));
        assert_eq!(
            audit
                .search(Some("workload.bot.bootstrapped".into()), 10)
                .await?
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn configuration_advertises_external_port_not_bind_port() -> TestResult {
        let file = include_str!("../../../examples/config/pathwarden.yaml");
        let root = pw_config::Root::load_str_with_env(file, [
            ("PATHWARD_PROXY_PUBLIC_ADDR".into(), "public.example:443".into()),
        ])?;
        let settings = runtime_settings(&root);
        assert_eq!(settings.proxy_listen, "127.0.0.1:18443");
        assert_eq!(settings.proxy_public_addr, "public.example:443");
        assert_eq!(settings.proxy_hostname, "public.example");
        let legacy = pw_config::Root::from_yaml_str(
            "version: v1\ncluster_name: c\nproxy: {listen_addr: '127.0.0.1:8443', public_addr: public.example}",
        )?;
        assert_eq!(runtime_settings(&legacy).proxy_public_addr, "public.example:8443");
        Ok(())
    }

    #[tokio::test]
    async fn relay_admission_pins_the_selected_definition() -> TestResult {
        use pw_proxy::TargetResolver;
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let role = serde_json::from_value(serde_json::json!({
            "name": "app-reader",
            "allow": [{"resources": ["app"], "actions": ["read"], "labels": {"name": "app"}}]
        }))?;
        let roles = pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), vec![role]).await?;
        let resolver = RelayDefResolver {
            backend: backend.clone(),
            ssh_policy: Arc::new(ssh_policy::ChannelPolicy::from_authorities(backend.clone(), audit, roles.clone(), Arc::new(pw_sso::registry::ProviderRegistry::new()))),
            roles,
            pathways: None,
        };
        let caller = pw_identity::CertIdentity {
            identity: pw_identity::Identity {
                username: "alice".into(),
                roles: vec!["app-reader".into()],
                traits: Default::default(),
                mfa_verified: false,
            },
            cluster: "test".into(),
            renewable: false,
            bot_name: None,
            host_binding: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            not_after: std::time::SystemTime::now() + Duration::from_secs(300),
            subject_authority: vec![pw_backend::Condition::Absent {
                key: pw_locks::revocation::subject_key("alice"),
            }],
        };
        let mut definition = pw_adminops::relays::RelayDef {
            node_name: "relay-a".into(),
            roles: Vec::new(),
            apps: vec![pw_adminops::relays::AppEntryDto {
                name: "app".into(),
                uri: "tcp://127.0.0.1:8080".into(),
                tcp_ports: Vec::new(),
                tls_ca_pems: Vec::new(),
                cluster_hostname: Some("app.example".into()),
                required_roles: vec!["app-reader".into()],
            }],
            created_at_unix: 0,
        };
        backend
            .create(Item::new(
                "/relay_defs/relay-a",
                serde_json::to_vec(&definition)?,
            ))
            .await?;
        definition.node_name = "relay-b".into();
        definition.apps[0].required_roles = vec!["different-role".into()];
        backend
            .create(Item::new(
                "/relay_defs/relay-b",
                serde_json::to_vec(&definition)?,
            ))
            .await?;
        assert!(
            matches!(
                resolver
                    .authorize_target("cluster/relay-b", "app", &caller)
                    .await,
                Err(Error::AccessDenied(_))
            ),
            "a permissive definition on another relay must not authorize this channel"
        );
        let admission = resolver
            .authorize_target("cluster/relay-a", "app.example", &caller)
            .await?;
        definition.node_name = "relay-a".into();
        backend
            .put(Item::new(
                "/relay_defs/relay-a",
                serde_json::to_vec(&definition)?,
            ))
            .await?;
        let publication = admission
            .commit(|conditions| async move {
                backend.watermark(&conditions).await?;
                Ok(())
            })
            .await;
        assert!(
            publication.is_err(),
            "a replica's policy change must fence an already-read admission"
        );
        Ok(())
    }

    #[tokio::test]
    async fn malformed_remote_change_cancels_the_serving_generation() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init(
            "trust-test",
            Encryptor::from_master(b"isolated-trust-test")?,
            backend.clone(),
            audit,
        )
        .await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                username: "proxy.test".into(),
                roles: vec!["proxy".into()],
                traits: Default::default(),
                cluster: "trust-test".into(),
                ttl: Duration::from_secs(60),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                host_binding: None,
                generation: None,
                mfa_verified: false,
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: "test".into(),
                expires: None,
                checks: Vec::new(),
            })
            .await?;
        let ingress = Arc::new(Ingress::from_pem(
            &pair.cert_pem,
            &pair.key_pem,
            &ca.ca_certs(pw_ca::CaType::Tls).await?,
        )?);
        let status = AuthorityStatus::default();
        let shutdown = CancellationToken::new();
        let watcher = remote_ca_task(
            ingress,
            backend.clone(),
            Arc::new(pw_tunnel::RelayPool::new()),
            status.clone(),
        );
        let continuity = status.wait_ready().await?;
        backend
            .put(Item::new("/remote_clusters/broken", b"not-json".to_vec()))
            .await?;
        let result = tokio::time::timeout(
            CONTINUITY_DEADLINE,
            continuity.guard(std::future::pending::<Result<()>>()),
        )
        .await?;
        assert!(
            result.is_err(),
            "malformed authority must cancel an in-flight admission"
        );
        assert!(
            status.lease().is_err(),
            "the old serving generation must not remain ready"
        );
        let outcome =
            tokio::time::timeout(CONTINUITY_DEADLINE, watcher.supervise(shutdown)).await?;
        assert!(
            matches!(outcome, Err(Error::Internal(_))),
            "malformed trust must produce a terminal supervised failure"
        );
        Ok(())
    }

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
        std::env::set_var("PATHWARD_JOIN_K8S_AUDIENCES", "pathwarden");
        std::env::set_var("PATHWARD_JOIN_K8S_ROLES", "node,app");
        assert!(build_k8s_join()?.is_some());
        for incomplete in ["", "{}", r#"{"other:agent":"relay"}"#] {
            std::env::set_var("PATHWARD_JOIN_K8S_RELAY_BINDINGS", incomplete);
            assert!(build_k8s_join().is_err());
        }
        std::env::set_var("PATHWARD_JOIN_K8S_RELAY_BINDINGS", r#"{"pathwarden:agent":"relay"}"#);
        assert!(build_k8s_join()?.is_some());

        // A malformed JWKS is a fatal startup error, not a silent disable (REQ-153).
        std::env::set_var("PATHWARD_JOIN_K8S_JWKS", "{not json");
        assert!(build_k8s_join().is_err());

        std::env::remove_var("PATHWARD_JOIN_K8S_JWKS");
        std::env::remove_var("PATHWARD_JOIN_K8S_SUBJECTS");
        std::env::remove_var("PATHWARD_JOIN_K8S_AUDIENCES");
        std::env::remove_var("PATHWARD_JOIN_K8S_ROLES");
        std::env::remove_var("PATHWARD_JOIN_K8S_RELAY_BINDINGS");
        Ok(())
    }

    #[test]
    fn k8s_relay_bindings_reject_duplicate_keys_and_targets() {
        assert!(parse_k8s_relay_bindings(
            r#"{"ns:a":"relay-a","ns:a":"relay-b"}"#
        )
        .is_err());
        assert!(parse_k8s_relay_bindings(
            r#"{"ns:a":"relay-a","ns:b":"relay-a"}"#
        )
        .is_err());
        assert!(parse_k8s_relay_bindings(
            r#"{"ns:a":"relay.a"}"#
        )
        .is_err());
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

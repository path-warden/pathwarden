//! `pathways-host` — the deployable Pathways host agent (specs/pathways §3.10; Requirement 5).
//!
//! Runs on a VM host (a laptop, a customer fleet box, or an AWS EC2 bare-metal instance). It joins
//! the cluster through the proxy's `pathward-auth` path to obtain a `pathways-host` certificate, then
//! dials *out* to the proxy over `pathward-tunnel-tls` (mTLS) and serves the host-agent RPC,
//! driving a *local* [`pw_pathways::VmBackend`] to manage real VMs. It exposes no inbound port.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_authclient::{Client, HostEnrollmentRequest, IssuedIdentity, TrustEnrollment};
use pw_ca::{CaType, TrustView};
use pw_errs::{Error, Result};
use pw_pathways::{EffectFence, MockBackend, VmBackend};
use pw_pathways_remote::{HostAgentServer, HostAuthorityClient, HostJournal, HostSession};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt};

struct AuthReaderLog {
    client: Arc<Client>,
}
impl AuthReaderLog {
    fn new(client: Arc<Client>) -> Self {
        Self { client }
    }
    fn reject() -> pw_errs::Error {
        Error::access_denied("host audit adapter is read-only")
    }
}

#[async_trait]
impl Log for AuthReaderLog {
    async fn emit(&self, _event: AuditEvent) -> Result<AuditReceipt> {
        Err(Self::reject())
    }
    async fn stage(&self, _intent: AuditIntent, _batch: Batch) -> Result<BatchReceipt> {
        Err(Self::reject())
    }
    async fn accept(&self, _release: &ReleaseRef) -> Result<AuditReceipt> {
        Err(Self::reject())
    }
    async fn commit(&self, _intent: AuditIntent, _batch: Batch) -> Result<AuditReceipt> {
        Err(Self::reject())
    }
    async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        self.client.check_audit_release(release).await
    }
    fn is_bound_to(&self, _backend: &dyn Backend) -> bool {
        false
    }
    async fn search(&self, _kind: Option<String>, _limit: usize) -> Result<Vec<AuditEvent>> {
        Err(Error::unavailable("host audit adapter cannot search"))
    }
}

#[derive(Parser)]
#[command(name = "pathways-host", about = "pathwarden Pathways host agent")]
struct Cli {
    /// Proxy address (host:port) — the single connection point.
    #[arg(long, default_value = "127.0.0.1:443")]
    proxy_addr: String,
    /// SNI / hostname to present to the proxy.
    #[arg(long, default_value = "localhost")]
    proxy_sni: String,
    /// First-enrollment token. Never used when persisted identity exists.
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: Option<String>,
    /// Host name to register as.
    #[arg(long, default_value = "pathways-host-1")]
    node_name: String,
    /// Root CA PEM file used to verify the proxy before enrollment.
    #[arg(long, env = "PATHWARD_ROOT_CA")]
    ca: String,
    /// Production host runtime; mock requires an explicit test-only opt-in.
    #[arg(long, default_value = "firecracker")]
    backend: String,
    /// Protected JSON Firecracker configuration, including signed host-side catalog inputs.
    #[arg(long, required_if_eq("backend", "firecracker"))]
    firecracker_config: Option<String>,
    /// Private, pre-created mode-0700 journal/credential directory.
    #[arg(long)]
    state_dir: String,
    /// Protected capability profile whose digest and labels are enrolled with the host.
    #[arg(long, required_if_eq("backend", "firecracker"))]
    profile: Option<String>,
    #[arg(long)]
    test_only_mock: bool,
}

fn main() -> ExitCode {
    if let Err(error) = pw_tls::install_crypto_provider() {
        eprintln!("pathways-host failed: {error}");
        return ExitCode::FAILURE;
    }
    // Namespace helpers must be dispatched before constructing a multi-thread runtime.
    let first = std::env::args_os().nth(1);
    if first.as_deref() == Some(std::ffi::OsStr::new("--firecracker-sandbox-helper")) {
        return match pw_pathways_firecracker::run_sandbox_helper() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sandbox helper failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let sandbox_exec = first.as_deref()
        == Some(std::ffi::OsStr::new("--firecracker-sandbox-exec"));
    if sandbox_exec {
        return match pw_pathways_firecracker::run_sandbox_exec_helper() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sandbox exec helper failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let launcher = first.as_deref() == Some(std::ffi::OsStr::new("--egress-network-launcher"))
        && std::env::args_os().nth(2).is_none();
    let mut arguments = std::env::args_os();
    arguments.next();
    let helper = arguments.next().as_deref() == Some(std::ffi::OsStr::new("--egress-network-helper"))
        && arguments.next().is_none();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
    let mut builder = if helper || launcher {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    let runtime = match builder.enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "cannot initialize host runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        if launcher {
            #[cfg(target_os = "linux")]
            return pw_pathways_egress::network::run_launcher().await;
            #[cfg(not(target_os = "linux"))]
            return Err(Error::unavailable("isolated egress requires Linux"));
        }
        if helper {
            #[cfg(target_os = "linux")]
            return pw_pathways_egress::network::run_helper().await;
            #[cfg(not(target_os = "linux"))]
            return Err(Error::unavailable("isolated egress requires Linux"));
        }
        run().await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("pathways-host failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Build the local VM backend named on the command line.
async fn build_backend(
    name: &str,
    config: Option<&str>,
    journal: &HostJournal,
    authority: Arc<dyn pw_pathways_egress::RuntimeAuthority>,
) -> Result<Arc<dyn VmBackend>> {
    match name {
        "mock" if config.is_none() => Ok(Arc::new(MockBackend::new("mock"))),
        "firecracker" => {
            let path = config.ok_or_else(|| {
                Error::access_denied("Firecracker requires a protected catalog configuration")
            })?;
            let bytes = pw_pathways::protected::read_file(std::path::Path::new(path))?;
            let config: pw_pathways_firecracker::FirecrackerConfig = serde_json::from_slice(&bytes)
                .map_err(|_| Error::bad_parameter("invalid Firecracker configuration"))?;
            journal.require_runtime_root(Path::new(&config.run_dir))?;
            let backend = pw_pathways_firecracker::FirecrackerBackend::new(config, authority)?;
            let probe = backend.self_test().await?;
            tracing::info!(kernel = %probe.kernel_release, firecracker = %probe.firecracker_version, "host prerequisites exercised; isolation qualification remains separate");
            Ok(Arc::new(backend))
        }
        "mock" => Err(Error::bad_parameter(
            "Firecracker configuration cannot be used with mock",
        )),
        other => Err(Error::bad_parameter(format!("unknown backend: {other}"))),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedIdentity {
    cert_pem: String,
    key_pem: String,
    trust: TrustEnrollment,
}

impl From<IssuedIdentity> for PersistedIdentity {
    fn from(identity: IssuedIdentity) -> Self {
        Self {
            cert_pem: identity.cert_pem,
            key_pem: identity.key_pem,
            trust: identity.trust,
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let shutdown = CancellationToken::new();
    let work = run_host(cli, shutdown.clone());
    tokio::pin!(work);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|error| Error::internal(format!("host signal handler: {error}")))?;
    tokio::select! {
        result = &mut work => result,
        signal = tokio::signal::ctrl_c() => {
            shutdown.cancel();
            signal.map_err(|error| Error::internal(format!("host signal handler: {error}")))?;
            work.await
        },
        _ = term.recv() => { shutdown.cancel(); work.await }
    }
}

async fn recover_identity(
    proxy: &str,
    proxy_sni: &str,
    identity: &PersistedIdentity,
) -> Result<(Arc<Client>, Arc<Mutex<TrustState>>)> {
    pw_tls::validate_client_identity(&identity.cert_pem, &identity.key_pem)?;
    let source = source_identity(&identity.cert_pem)?;
    source.validate_host_identity()?;
    if source.is_expired(SystemTime::now()) {
        return Err(Error::unauthenticated(
            "persisted host identity expired; enrollment is not a recovery fallback",
        ));
    }
    let mut enrollment = identity.trust.clone();
    let recovery = enrollment.recovery_client(proxy, &source.cluster)?
        .with_server_name(proxy_sni)?;
    let view = tokio::time::timeout(Duration::from_secs(5), recovery.trust_view(CaType::Tls))
        .await
        .map_err(|_| Error::unavailable("host trust recovery deadline elapsed"))??;
    enrollment.install_view(view.clone())?;
    tokio::time::timeout(Duration::from_secs(5), recovery.acknowledge(&view))
        .await
        .map_err(|_| Error::unavailable("host trust acknowledgement deadline elapsed"))??;
    let client = Arc::new(Client::with_trust_identity(
        proxy,
        &identity.cert_pem,
        &identity.key_pem,
        view.clone(),
    )?.with_server_name(proxy_sni)?);
    let state = Arc::new(Mutex::new(TrustState {
        enrollment,
        view,
        cluster: source.cluster,
        source_expires: source.not_after,
    }));
    Ok((client, state))
}

fn auth_failure(failure: pw_lifecycle::FailureClass) -> Error {
    use pw_lifecycle::FailureClass;
    match failure {
        FailureClass::Transient | FailureClass::RateLimited { .. } => {
            Error::unavailable(format!("host Auth request failed: {failure:?}"))
        }
        FailureClass::PermanentIdentity(_) => {
            Error::access_denied(format!("host identity rejected: {failure:?}"))
        }
        FailureClass::PermanentConfiguration => {
            Error::bad_parameter("host Auth configuration rejected")
        }
        FailureClass::ProtocolViolation => Error::access_denied("host Auth protocol violation"),
    }
}

async fn run_host(cli: Cli, shutdown: CancellationToken) -> Result<()> {
    let ca = pw_pathways::protected::read_file(Path::new(&cli.ca))?;
    let journal = HostJournal::open(Path::new(&cli.state_dir), &ca)?;
    let egress_authority = Arc::new(HostAuthorityClient::default());
    if cli.backend == "mock" && !cli.test_only_mock {
        return Err(Error::access_denied(
            "mock host requires --test-only-mock; production requires Firecracker",
        ));
    }
    let (profile_sha256, labels) = match cli.profile.as_deref() {
        Some(path) => {
            let bytes = pw_pathways::protected::read_file(Path::new(path))?;
            let profile: pw_pathways::qualification::CapabilityProfile =
                serde_json::from_slice(&bytes)
                    .map_err(|_| Error::bad_parameter("invalid host capability profile"))?;
            if profile.version != 1
                || profile.backend != cli.backend
                || profile.transport != "remote"
            {
                return Err(Error::access_denied("host profile runtime mismatch"));
            }
            (format!("{:x}", Sha256::digest(&bytes)), profile.host_labels)
        }
        None if cli.backend == "mock" && cli.test_only_mock => (
            format!("{:x}", Sha256::digest(b"explicit-test-only-mock")),
            BTreeMap::new(),
        ),
        None => {
            return Err(Error::access_denied(
                "production host requires a protected capability profile",
            ))
        }
    };
    let backend = build_backend(&cli.backend, cli.firecracker_config.as_deref(), &journal, egress_authority.clone()).await?;
    if shutdown.is_cancelled() {
        return Ok(());
    }
    let mut identity: PersistedIdentity = match journal.load_identity()? {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| {
            Error::access_denied("persisted host identity is corrupt; refusing token fallback")
        })?,
        None => {
            let token = cli
                .token
                .as_ref()
                .ok_or_else(|| Error::access_denied("first host enrollment requires a token"))?;
            let operation = journal.begin_enrollment()?;
            let bootstrap = Client::new(&cli.proxy_addr, None, &ca)?
                .with_server_name(&cli.proxy_sni)?;
            let request = HostEnrollmentRequest {
                host_id: cli.node_name.clone(),
                backend: cli.backend.clone(),
                labels: labels.clone(),
                profile_sha256: profile_sha256.clone(),
                token: token.clone(),
            };
            let issued = tokio::time::timeout(
                Duration::from_secs(10),
                bootstrap.enroll_host(&request, &operation),
            )
            .await
            .map_err(|_| Error::indeterminate(&operation))?
            .map_err(|failure| {
                if failure.is_retryable() {
                    Error::indeterminate(&operation)
                } else {
                    auth_failure(failure)
                }
            })?;
            let identity = PersistedIdentity::from(issued);
            journal.persist_identity(
                &serde_json::to_vec(&identity)
                    .map_err(|_| Error::internal("host identity encode"))?,
            )?;
            identity
        }
    };
    let mut retry = pw_lifecycle::RetryPolicy::relay().schedule();
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let started = tokio::time::Instant::now();
        let attempt = async {
            let source = source_identity(&identity.cert_pem)?;
            let binding = source.validate_host_identity()?;
            if binding.host_id != cli.node_name
                || binding.backend != cli.backend
                || binding.profile_sha256 != profile_sha256
                || binding.labels != labels
            {
                return Err(Error::access_denied(
                    "persisted host identity differs from operator configuration",
                ));
            }
            let (previous_client, _) = recover_identity(&cli.proxy_addr, &cli.proxy_sni, &identity).await?;
            // Every new management transport takes a new durable generation, never the old lease.
            let renewal_operation = uuid::Uuid::new_v4().to_string();
            let renewed = tokio::time::timeout(
                Duration::from_secs(10),
                previous_client.renew_host(true, &renewal_operation),
            )
            .await
            .map_err(|_| Error::indeterminate(&renewal_operation))?
            .map_err(|failure| {
                if failure.is_retryable() {
                    Error::indeterminate(&renewal_operation)
                } else {
                    auth_failure(failure)
                }
            })?;
            identity = renewed.into();
            journal.persist_identity(
                &serde_json::to_vec(&identity)
                    .map_err(|_| Error::internal("host identity encode"))?,
            )?;
            let (client, state) = recover_identity(&cli.proxy_addr, &cli.proxy_sni, &identity).await?;
            let source = source_identity(&identity.cert_pem)?;
            let lease = tokio::time::timeout(
                Duration::from_secs(5),
                client.renew_host_lease(&uuid::Uuid::new_v4().to_string()),
            )
            .await
            .map_err(|_| Error::unavailable("host lease deadline elapsed"))?
            .map_err(auth_failure)?
            .lease;
            if &lease.binding != source.validate_host_identity()? {
                return Err(Error::access_denied(
                    "issued host lease differs from certificate",
                ));
            }
            let authority = if backend.recovery().is_some() || journal.requires_recovery()? {
                journal.begin_recovery(lease, source.not_after)?
            } else {
                journal.begin(lease, source.not_after)?
            };
            let audit: Arc<dyn Log> = Arc::new(AuthReaderLog::new(client.clone()));
            let session_shutdown = shutdown.child_token();
            let serve = dial_and_serve(
                &cli.proxy_addr,
                &cli.proxy_sni,
                &identity.cert_pem,
                &identity.key_pem,
                DialContext {
                    authority: authority.clone(),
                    backend: backend.clone(),
                    audit,
                    state: state.clone(),
                    egress_authority: egress_authority.clone(),
                    shutdown: session_shutdown.clone(),
                },
            );
            tokio::pin!(serve);
            let refresh = refresh_trust_worker(
                &cli.proxy_addr,
                &cli.proxy_sni,
                state,
                client.clone(),
                session_shutdown.clone(),
            );
            let leases = renew_leases(
                client,
                authority.clone(),
                source.not_after,
                session_shutdown.clone(),
            );
            let renewal_delay = source
                .not_after
                .duration_since(SystemTime::now())
                .map_err(|_| Error::unauthenticated("host source expired"))?
                / 2;
            let mut completed = false;
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => Ok(()),
                result = &mut serve => { completed = true; result },
                result = refresh => result,
                result = leases => result,
                _ = tokio::time::sleep(renewal_delay) => Ok(()),
            };
            authority.shutdown.cancel();
            session_shutdown.cancel();
            if !completed {
                tokio::time::timeout(Duration::from_secs(30), &mut serve)
                    .await
                    .map_err(|_| Error::unavailable("host shutdown deadline elapsed"))??;
            }
            result
        }
        .await;
        if shutdown.is_cancelled() {
            return Ok(());
        }
        if let Err(error) = attempt {
            if !matches!(error, Error::Unavailable(_) | Error::HistoryUnavailable(_)) {
                return Err(error);
            }
            tracing::warn!(%error, "host transport ended; reconnect requires a new generation");
        }
        if started.elapsed() >= Duration::from_secs(60) {
            retry.reset();
        }
        let delay = retry
            .next_delay(pw_lifecycle::FailureClass::Transient, rand::random())
            .ok_or_else(|| Error::unavailable("host reconnect schedule exhausted"))?;
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

async fn renew_leases(
    client: Arc<Client>,
    authority: Arc<HostSession>,
    source_expires: SystemTime,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        authority.check()?;
        let renewed = tokio::time::timeout(
            Duration::from_secs(5),
            client.renew_host_lease(&uuid::Uuid::new_v4().to_string()),
        )
        .await
        .map_err(|_| Error::unavailable("host lease renewal stalled"))?
        .map_err(auth_failure)?;
        authority.renew(&renewed.lease, source_expires)?;
    }
}

struct TrustState {
    enrollment: TrustEnrollment,
    view: TrustView,
    cluster: String,
    source_expires: SystemTime,
}

async fn refresh_trust_worker(
    proxy_addr: &str,
    proxy_sni: &str,
    state: Arc<Mutex<TrustState>>,
    client: Arc<Client>,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        let delay = {
            let guard = state
                .lock()
                .map_err(|_| Error::internal("trust state poisoned"))?;
            let now = SystemTime::now();
            if now >= guard.source_expires {
                return Err(Error::unauthenticated("host source certificate expired"));
            }
            let cutoff = guard.view.valid_until().min(guard.source_expires);
            (cutoff.duration_since(now).unwrap_or_default() / 2).min(Duration::from_secs(60))
        };
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
        if let Err(error) = refresh_trust(proxy_addr, proxy_sni, &state, &client).await {
            shutdown.cancel();
            return Err(error);
        }
    }
}

async fn refresh_trust(
    proxy_addr: &str,
    proxy_sni: &str,
    state: &Arc<Mutex<TrustState>>,
    client: &Arc<Client>,
) -> Result<()> {
    let (mut enrollment, cluster, source_expires) = {
        let guard = state
            .lock()
            .map_err(|_| Error::internal("trust state poisoned"))?;
        (
            guard.enrollment.clone(),
            guard.cluster.clone(),
            guard.source_expires,
        )
    };
    if SystemTime::now() >= source_expires {
        return Err(Error::unauthenticated("host source certificate expired"));
    }
    let recovery = enrollment.recovery_client(proxy_addr, &cluster)?
        .with_server_name(proxy_sni)?;
    let view = tokio::time::timeout(Duration::from_secs(5), recovery.trust_view(CaType::Tls))
        .await
        .map_err(|_| Error::unavailable("host trust refresh timed out"))??;
    enrollment.install_view(view.clone())?;
    if SystemTime::now() >= source_expires {
        return Err(Error::unauthenticated(
            "host source certificate expired during refresh",
        ));
    }
    tokio::time::timeout(Duration::from_secs(5), recovery.acknowledge(&view))
        .await
        .map_err(|_| Error::unavailable("host trust acknowledgement timed out"))??;
    client.set_trust(view.clone())?;
    {
        let mut guard = state
            .lock()
            .map_err(|_| Error::internal("trust state poisoned"))?;
        guard.enrollment = enrollment;
        guard.view = view.clone();
    }
    Ok(())
}

struct DialContext {
    authority: Arc<HostSession>,
    backend: Arc<dyn VmBackend>,
    audit: Arc<dyn Log>,
    state: Arc<Mutex<TrustState>>,
    egress_authority: Arc<HostAuthorityClient>,
    shutdown: CancellationToken,
}

async fn dial_and_serve(
    proxy_addr: &str,
    proxy_sni: &str,
    cert_pem: &str,
    key_pem: &str,
    context: DialContext,
) -> Result<()> {
    let DialContext {
        authority,
        backend,
        audit,
        state,
        egress_authority,
        shutdown,
    } = context;
    let (view, source_expires) = {
        let guard = state
            .lock()
            .map_err(|_| Error::internal("trust state poisoned"))?;
        (guard.view.clone(), guard.source_expires)
    };
    check_host_authority(&view, source_expires)?;
    let connector = TlsConnector::from(Arc::new(tunnel_client_config(
        cert_pem,
        key_pem,
        view.public_keys(),
    )?));
    let server_name = ServerName::try_from(proxy_sni.to_string())
        .map_err(|e| Error::bad_parameter(format!("invalid SNI: {e}")))?;
    let session_shutdown = shutdown.child_token();
    let socket = HostSocket(Mutex::new(None));
    let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let peer_deadline = Mutex::new(None::<(SystemTime, tokio::time::Instant)>);
    let work = async {
        let tcp = tokio::select! {
            biased;
            _ = session_shutdown.cancelled() => return Ok(()),
            result = TcpStream::connect(proxy_addr) => result
                .map_err(|e| Error::unavailable(format!("connect {proxy_addr}: {e}")))?,
        };
        check_host_authority(&view, source_expires)?;
        let tcp = tcp
            .into_std()
            .map_err(|e| Error::unavailable(format!("host socket: {e}")))?;
        *socket
            .0
            .lock()
            .map_err(|_| Error::internal("host socket guard poisoned"))? = Some(
            tcp.try_clone()
                .map_err(|e| Error::unavailable(format!("host socket guard: {e}")))?,
        );
        let tcp = TcpStream::from_std(tcp)
            .map_err(|e| Error::unavailable(format!("host socket registration: {e}")))?;
        let tls = tokio::select! {
            biased;
            _ = session_shutdown.cancelled() => return Ok(()),
            result = connector.connect(server_name, tcp) => result.map_err(pw_tls::transport_error)?,
        };
        check_host_authority(&view, source_expires)?;
        let peer = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| Error::unauthenticated("control-plane TLS certificate missing"))?;
        let peer = pw_identity::parse_cert_der(peer.as_ref())?;
        let cluster = state
            .lock()
            .map_err(|_| Error::internal("host trust state poisoned"))?
            .cluster
            .clone();
        if peer.cluster != cluster
            || peer.identity.roles.as_slice() != ["proxy"]
            || peer.route_to_app.is_some()
            || peer.route_to_cluster.is_some()
            || peer.host_binding.is_some()
            || peer.route_to_database.is_some()
            || peer.bot_name.is_some()
            || peer.bot_instance.is_some()
        {
            return Err(Error::access_denied(
                "host RPC peer is not an enrolled local control-plane service",
            ));
        }
        let peer_remaining = peer
            .not_after
            .duration_since(SystemTime::now())
            .map_err(|_| Error::unauthenticated("control-plane service certificate expired"))?;
        *peer_deadline
            .lock()
            .map_err(|_| Error::internal("host peer deadline poisoned"))? =
            Some((peer.not_after, tokio::time::Instant::now() + peer_remaining));
        HostAgentServer::serve(
            tls,
            pw_tunnel::generate_host_key()?,
            view.public_keys(),
            backend,
            audit,
            authority.clone(),
            &egress_authority,
            session_shutdown.clone(),
        )
        .await
    };
    tokio::pin!(work);
    let mut clock = tokio::time::interval(Duration::from_millis(100));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (result, completed) = loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break (Ok(()), false),
            _ = tokio::time::sleep_until(handshake_deadline), if peer_deadline.lock().map_err(|_| Error::internal("host peer deadline poisoned"))?.is_none() => {
                break (Err(Error::unavailable("host TLS handshake deadline elapsed")), false);
            },
            _ = clock.tick() => {
                let current = state.lock().map_err(|_| Error::internal("host trust state poisoned"))?;
                let mut checked = check_host_authority(&current.view, source_expires).and_then(|_| authority.check());
                if peer_deadline.lock().map_err(|_| Error::internal("host peer deadline poisoned"))?
                    .is_some_and(|(wall, monotonic)| SystemTime::now() >= wall || tokio::time::Instant::now() >= monotonic)
                {
                    checked = Err(Error::unauthenticated("control-plane service certificate expired"));
                }
                if let Err(error) = checked { break (Err(error), false); }
            },
            result = &mut work => break (result, true),
        }
    };
    session_shutdown.cancel();
    socket.close();
    let closed = if completed {
        Ok(())
    } else {
        match tokio::time::timeout(Duration::from_secs(30), &mut work).await {
            Ok(Err(error @ Error::Internal(_))) => Err(error),
            Ok(_) => Ok(()),
            Err(_) => Err(Error::internal(
                "host session cleanup exceeded shutdown deadline",
            )),
        }
    };
    result.and(closed)
}

fn check_host_authority(view: &TrustView, source_expires: SystemTime) -> Result<()> {
    let now = SystemTime::now();
    if now >= source_expires {
        return Err(Error::unauthenticated("host source certificate expired"));
    }
    if now >= view.valid_until() {
        return Err(Error::unavailable(
            "host trust expired; awaiting independent recovery",
        ));
    }
    view.check(now)
}

/// Retain shutdown authority even when inner SSH owns the original descriptor.
struct HostSocket(Mutex<Option<std::net::TcpStream>>);

impl HostSocket {
    fn close(&self) {
        let socket = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(socket) = socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Drop for HostSocket {
    fn drop(&mut self) {
        self.close();
    }
}

/// Build the mTLS client config that authenticates the host agent to the proxy's tunnel listener.
fn tunnel_client_config(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<ClientConfig> {
    pw_tls::client_config(
        ca_pems,
        Some((cert_pem, key_pem)),
        &[pw_mux::ALPN_TUNNEL_TLS],
    )
}

fn source_identity(cert_pem: &str) -> Result<pw_identity::CertIdentity> {
    let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| Error::bad_parameter("source certificate is empty"))?
        .map_err(|e| Error::bad_parameter(format!("source certificate: {e}")))?;
    pw_identity::parse_cert_der(cert.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::TcpListener;
    #[tokio::test]
    async fn finite_authority_closes_stalled_tls_peer() -> Result<()> {
        use pw_audit::BackendLog;
        use pw_authclient::TrustEnrollment;
        use pw_backend::MemoryBackend;
        use pw_ca::{CertAuthority, Encryptor, Issuer, RecoveryTlsReq, RotationPolicy, TlsCertReq};
        use tokio::io::AsyncReadExt;

        let ca_backend = MemoryBackend::new();
        let ca_log = Arc::new(BackendLog::new(ca_backend.clone()));
        let ca = CertAuthority::load_or_init_with_policy(
            "host-wire-test",
            Encryptor::from_master(b"host-wire-test")?,
            ca_backend,
            ca_log.clone(),
            RotationPolicy::new(
                Duration::from_secs(2),
                Duration::from_secs(1),
                Duration::from_secs(2),
            )?,
        )
        .await?;
        let issued = ca
            .issue_tls(TlsCertReq {
                operation_id: "host-wire-cert".into(),
                actor: "test".into(),
                username: "host".into(),
                roles: Vec::new(),
                traits: Default::default(),
                cluster: "host-wire-test".into(),
                ttl: Duration::from_secs(30),
                expires: None,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                host_binding: None,
                checks: Vec::new(),
            })
            .await?;
        let view = ca.trust_view(CaType::Tls).await?;
        let recovery = ca
            .issue_recovery_tls(RecoveryTlsReq {
                operation_id: "host-wire-recovery".into(),
                actor: "test".into(),
                name: "host-wire-recovery".into(),
                dns_names: Vec::new(),
                ttl: Duration::from_secs(30),
                checks: Vec::new(),
            })
            .await?;
        let enrollment = TrustEnrollment::new(
            view.clone(),
            ca.recovery_anchor().await?,
            recovery.cert_pem,
            recovery.key_pem,
        )?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| Error::internal(format!("test listener: {e}")))?;
        let address = listener
            .local_addr()
            .map_err(|e| Error::internal(format!("test listener address: {e}")))?;
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener
                .accept()
                .await
                .map_err(|e| Error::internal(format!("test peer accept: {e}")))?;
            let mut hello = Vec::new();
            tokio::time::timeout(Duration::from_secs(4), socket.read_to_end(&mut hello))
                .await
                .map_err(|_| Error::internal("test peer EOF timeout"))?
                .map_err(|e| Error::internal(format!("test peer read: {e}")))?;
            Ok::<(), Error>(())
        });
        let state = Arc::new(Mutex::new(TrustState {
            enrollment,
            view: view.clone(),
            cluster: "host-wire-test".into(),
            source_expires: source_identity(&issued.cert_pem)?.not_after,
        }));
        let directory = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .map_err(|error| Error::internal(format!("host test directory: {error}")))?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|error| Error::internal(format!("host test permissions: {error}")))?;
        let journal = HostJournal::open(directory.path(), b"host-wire-test-anchor")?;
        let authority = journal.begin(
            pw_identity::HostLease {
                binding: pw_identity::HostBinding {
                    host_id: "host".into(),
                    backend: "mock".into(),
                    labels: BTreeMap::new(),
                    profile_sha256: "a".repeat(64),
                    generation: 1,
                    lease_id: "host-wire-lease".into(),
                },
                expires_at: SystemTime::now() + Duration::from_secs(15),
            },
            source_identity(&issued.cert_pem)?.not_after,
        )?;
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(4),
            dial_and_serve(
                &address.to_string(),
                "localhost",
                &issued.cert_pem,
                &issued.key_pem,
                DialContext {
                    authority,
                    backend: Arc::new(MockBackend::new("mock")),
                    audit: ca_log,
                    state,
                    egress_authority: Arc::new(HostAuthorityClient::default()),
                    shutdown: CancellationToken::new(),
                },
            ),
        )
        .await
        .map_err(|_| Error::internal("host authority cutoff stalled"))?;
        let elapsed = started.elapsed();
        assert!(matches!(result, Err(Error::Unavailable(_))));
        assert!(
            elapsed < Duration::from_secs(4),
            "authority cutoff took {elapsed:?}"
        );
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .map_err(|_| Error::internal("test peer task timeout"))?
            .map_err(|e| Error::internal(format!("test peer task join: {e}")))??;
        Ok(())
    }
}

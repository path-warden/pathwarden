//! Relay credential renewal, validation, and atomic publication.

use arc_swap::ArcSwap;
use pw_authclient::{Client, ClientTimeouts, TrustEnrollment};
use pw_errs::{Error, Result};
use pw_lifecycle::{FailureClass, RetryPolicy};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use x509_parser::prelude::{FromDer, X509Certificate};

const ACTIVE_FILE: &str = "active";
const CERT_FILE: &str = "tls-cert.pem";
const KEY_FILE: &str = "tls-key.pem";
const CA_FILE: &str = "tls-ca-cert.pem";
const TRUST_FILE: &str = "trust-enrollment.json";
static PUBLICATION_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Complete immutable relay credential and trust snapshot.
///
/// This type intentionally does not implement `Debug`: it contains private key material.
#[derive(Clone)]
pub struct RelayIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub trust: TrustEnrollment,
}

impl RelayIdentity {
    pub fn not_after(&self) -> Result<SystemTime> {
        let identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&self.cert_pem)?)?;
        Ok(identity.not_after)
    }

    pub fn live_trust(&self, now: SystemTime) -> Result<pw_ca::TrustView> {
        let source = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&self.cert_pem)?)?;
        let view = self.trust.live_view(&source.cluster, now)?;
        if view.public_keys().concat() != self.ca_cert_pem {
            return Err(Error::access_denied(
                "relay trust material differs from its signed view",
            ));
        }
        Ok(view)
    }

    pub fn effective_deadline(&self, now: SystemTime) -> Result<SystemTime> {
        Ok(self.not_after()?.min(self.live_trust(now)?.valid_until()))
    }

    pub fn validate_for_node(&self, node_name: &str, now: SystemTime) -> Result<()> {
        validate_identity(self, node_name, now).map(|_| ())
    }
}

/// Lock-free publication of one internally consistent relay identity generation.
pub struct RelayIdentityPublisher {
    current: ArcSwap<RelayIdentity>,
    publication: std::sync::Mutex<()>,
    renewal_requested: std::sync::atomic::AtomicBool,
    changed: tokio::sync::Notify,
}

impl RelayIdentityPublisher {
    /// Publish the bootstrap identity's existing shared allocation without copying credentials.
    pub fn new(identity: Arc<RelayIdentity>) -> Self {
        Self {
            current: ArcSwap::from(identity),
            publication: std::sync::Mutex::new(()),
            renewal_requested: std::sync::atomic::AtomicBool::new(false),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Load one snapshot for the complete lifetime of a dial attempt.
    pub fn load(&self) -> Arc<RelayIdentity> {
        self.current.load_full()
    }

    /// The supervisor calls this before spawning workers, never from a second credential writer.
    pub(crate) fn renew_after_restore(&self) {
        self.renewal_requested.store(true, Ordering::Release);
    }

    fn publish(
        &self,
        store: &RelayIdentityStore,
        expected: &RelayIdentity,
        mut identity: RelayIdentity,
        node_name: &str,
        now: SystemTime,
    ) -> Result<Arc<RelayIdentity>> {
        let _writer = self
            .publication
            .lock()
            .map_err(|_| Error::unavailable("relay publication state unavailable"))?;
        let current = self.load();
        if current.trust.recovery_anchor() != identity.trust.recovery_anchor() {
            return Err(Error::access_denied(
                "relay recovery enrollment cannot change during refresh",
            ));
        }
        let renewed = identity.cert_pem != expected.cert_pem;
        let issuing_generation = identity.trust.view_version().0;
        if renewed {
            if current.cert_pem != expected.cert_pem {
                return Err(Error::access_denied("relay renewal predecessor changed"));
            }
            if current.trust.view_version() > identity.trust.view_version() {
                identity.trust.install_view(current.live_trust(now)?)?;
                identity.ca_cert_pem = current.ca_cert_pem.clone();
            }
        } else {
            if current.trust.view_version() > identity.trust.view_version() {
                return Ok(current);
            }
            // A refresh must never overwrite a concurrently renewed source credential.
            let view = identity.live_trust(now)?;
            identity.trust = current.trust.clone();
            identity.trust.install_view(view)?;
            identity.cert_pem = current.cert_pem.clone();
            identity.key_pem = current.key_pem.clone();
        }
        validate_identity(&identity, node_name, now)?;
        store.save(&identity)?;
        let needs_renewal = if renewed {
            issuing_generation < identity.trust.view_version().0
        } else {
            self.renewal_requested.load(Ordering::Acquire)
                || identity.trust.view_version().0 > current.trust.view_version().0
        };
        let identity = Arc::new(identity);
        self.current.store(identity.clone());
        self.renewal_requested
            .store(needs_renewal, Ordering::Release);
        if needs_renewal {
            self.changed.notify_one();
        }
        Ok(identity)
    }
}

/// Crash-safe relay identity store using an atomic active-generation pointer.
#[derive(Clone)]
pub struct RelayIdentityStore {
    dir: PathBuf,
}

impl RelayIdentityStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn active_directory(&self) -> Result<Option<PathBuf>> {
        let active = self.dir.join(ACTIVE_FILE);
        let generation = match std::fs::read_to_string(&active) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(Error::internal(format!(
                    "read relay identity pointer {}: {error}",
                    active.display()
                )))
            }
        };
        let generation = generation.trim();
        if !generation.starts_with("identity-") || generation.contains('/') {
            return Err(Error::bad_parameter(
                "invalid relay identity generation pointer",
            ));
        }
        Ok(Some(self.dir.join(generation)))
    }

    /// Read only the active leaf certificate, never the private key or recovery enrollment.
    pub fn public_certificate(&self) -> Result<String> {
        let dir = self.active_directory()?.ok_or_else(|| Error::not_found("no relay identity"))?;
        let cert = read_file(&dir.join(CERT_FILE))?;
        let (rest, pem) = x509_parser::pem::parse_x509_pem(cert.as_bytes())
            .map_err(|_| Error::bad_parameter("invalid relay leaf PEM"))?;
        if !cert.starts_with("-----BEGIN CERTIFICATE-----") || pem.label != "CERTIFICATE"
            || !rest.iter().all(u8::is_ascii_whitespace) {
            return Err(Error::bad_parameter("expected one relay leaf certificate"));
        }
        let (trailing, _) = X509Certificate::from_der(&pem.contents)
            .map_err(|_| Error::bad_parameter("invalid relay leaf certificate"))?;
        if !trailing.is_empty() {
            return Err(Error::bad_parameter("unexpected data after relay certificate"));
        }
        Ok(cert)
    }

    pub fn load(&self) -> Result<Option<RelayIdentity>> {
        let Some(dir) = self.active_directory()? else { return Ok(None) };
        Ok(Some(RelayIdentity {
            cert_pem: read_file(&dir.join(CERT_FILE))?,
            key_pem: read_file(&dir.join(KEY_FILE))?,
            ca_cert_pem: read_file(&dir.join(CA_FILE))?,
            trust: serde_json::from_str(&read_file(&dir.join(TRUST_FILE))?).map_err(|error| {
                Error::bad_parameter(format!("decode relay trust enrollment: {error}"))
            })?,
        }))
    }

    /// Publish a complete already-validated generation and retain only it plus its predecessor.
    pub fn save(&self, identity: &RelayIdentity) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|error| Error::internal(format!("create relay identity dir: {error}")))?;
        let previous = std::fs::read_to_string(self.dir.join(ACTIVE_FILE))
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty() && !value.contains('/'));
        let suffix = publication_suffix()?;
        let staging_name = format!(".staging-{suffix}");
        let generation_name = format!("identity-{suffix}");
        let staging = self.dir.join(&staging_name);
        std::fs::create_dir(&staging).map_err(|error| {
            Error::internal(format!("create relay identity staging dir: {error}"))
        })?;
        let result = self.save_staging(&staging, identity, &generation_name, previous.as_deref());
        if result.is_err() {
            let _ignored = std::fs::remove_dir_all(&staging);
        }
        result
    }

    fn save_staging(
        &self,
        staging: &Path,
        identity: &RelayIdentity,
        generation_name: &str,
        previous: Option<&str>,
    ) -> Result<()> {
        write_synced(&staging.join(CERT_FILE), identity.cert_pem.as_bytes())?;
        write_synced(&staging.join(KEY_FILE), identity.key_pem.as_bytes())?;
        write_synced(&staging.join(CA_FILE), identity.ca_cert_pem.as_bytes())?;
        let trust = serde_json::to_vec(&identity.trust)
            .map_err(|error| Error::internal(format!("encode relay trust enrollment: {error}")))?;
        write_synced(&staging.join(TRUST_FILE), &trust)?;
        sync_dir(staging)?;

        let generation = self.dir.join(generation_name);
        std::fs::rename(staging, &generation).map_err(|error| {
            Error::internal(format!("publish relay identity generation: {error}"))
        })?;
        sync_dir(&self.dir)?;
        let pointer_staging = self
            .dir
            .join(format!(".{ACTIVE_FILE}.{generation_name}.tmp"));
        write_synced(&pointer_staging, generation_name.as_bytes())?;
        std::fs::rename(&pointer_staging, self.dir.join(ACTIVE_FILE)).map_err(|error| {
            Error::internal(format!("activate relay identity generation: {error}"))
        })?;
        sync_dir(&self.dir)?;
        if let Err(error) = self.remove_obsolete_generations(generation_name, previous) {
            tracing::warn!(%error, "relay identity generation cleanup deferred");
        }
        Ok(())
    }

    fn remove_obsolete_generations(&self, active: &str, previous: Option<&str>) -> Result<()> {
        let entries = std::fs::read_dir(&self.dir).map_err(|error| {
            Error::internal(format!("scan relay identity generations: {error}"))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                Error::internal(format!("read relay identity generation entry: {error}"))
            })?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if entry.path().is_dir()
                && name.starts_with("identity-")
                && name != active
                && previous != Some(name.as_ref())
            {
                std::fs::remove_dir_all(entry.path()).map_err(|error| {
                    Error::internal(format!("remove obsolete relay identity: {error}"))
                })?;
            }
        }
        Ok(())
    }
}

/// Authenticated relay identity protocol adapter.
#[derive(Clone)]
pub struct RelayIdentityClient {
    proxy_addr: String,
    ca_pem: String,
}

impl RelayIdentityClient {
    pub fn new(proxy_addr: impl Into<String>, ca_pem: impl Into<String>) -> Self {
        Self {
            proxy_addr: proxy_addr.into(),
            ca_pem: ca_pem.into(),
        }
    }
    /// Bootstrap using the configured root anchor and a typed join request.
    ///
    /// The bearer is consumed only for this request; it is never retained in the
    /// durable identity or renewal state.
    pub async fn bootstrap_with_join(
        &self,
        ctx: &pw_join::JoinCtx,
        node_name: &str,
        timeouts: ClientTimeouts,
    ) -> std::result::Result<RelayIdentity, FailureClass> {
        let client =
            Client::new_with_timeouts(&self.proxy_addr, None, self.ca_pem.as_bytes(), timeouts)
                .map_err(|_| FailureClass::PermanentConfiguration)?;
        ctx.validate()
            .map_err(|_| FailureClass::PermanentConfiguration)?;
        let joined = client.join_relay(ctx).await?;
        let identity = RelayIdentity {
            cert_pem: joined.cert_pem,
            key_pem: joined.key_pem,
            ca_cert_pem: joined.ca_cert_pem,
            trust: joined.trust,
        };
        validate_identity(&identity, node_name, SystemTime::now()).map_err(|_| {
            FailureClass::PermanentIdentity(pw_lifecycle::IdentityFailure::InvalidIdentity)
        })?;
        Ok(identity)
    }

    /// Bootstrap with the legacy static token target.
    pub async fn bootstrap(
        &self,
        token: &str,
        node_name: &str,
        timeouts: ClientTimeouts,
    ) -> std::result::Result<RelayIdentity, FailureClass> {
        let ctx = pw_join::JoinCtx {
            token: token.to_string(),
            method: pw_join::JoinMethod::Token,
            target: pw_join::JoinTarget::Relay(node_name.to_string()),
        };
        self.bootstrap_with_join(&ctx, node_name, timeouts).await
    }
    /// Bootstrap from a projected ServiceAccount token file. The file is read
    /// only when an actual bootstrap attempt is made.
    pub async fn bootstrap_kubernetes_file(
        &self,
        path: &Path,
        node_name: &str,
        timeouts: ClientTimeouts,
    ) -> std::result::Result<RelayIdentity, FailureClass> {
        let token = std::fs::read_to_string(path)
            .map_err(|_| FailureClass::PermanentConfiguration)?;
        let token = token.trim();
        if token.is_empty() {
            return Err(FailureClass::PermanentConfiguration);
        }
        let ctx = pw_join::JoinCtx {
            token: token.to_owned(),
            method: pw_join::JoinMethod::Kubernetes,
            target: pw_join::JoinTarget::KubernetesServiceAccount(node_name.to_owned()),
        };
        self.bootstrap_with_join(&ctx, node_name, timeouts).await
    }

    /// Renew using a current signed trust view obtained through independent recovery transport.
    pub async fn renew(
        &self,
        current: Arc<RelayIdentity>,
    ) -> std::result::Result<RelayIdentity, FailureClass> {
        let refreshed = self.refresh_trust(&current).await?;
        let client = Client::with_trust_identity(
            &self.proxy_addr,
            &current.cert_pem,
            &current.key_pem,
            refreshed
                .live_trust(SystemTime::now())
                .map_err(FailureClass::from_error)?,
        )
        .map_err(|_| FailureClass::ProtocolViolation)?;
        let issued = client.renew_tls_identity().await?;
        let view = issued
            .trust
            .live_view(
                refreshed
                    .live_trust(SystemTime::now())
                    .map_err(FailureClass::from_error)?
                    .cluster(),
                SystemTime::now(),
            )
            .map_err(FailureClass::from_error)?;
        Ok(RelayIdentity {
            cert_pem: issued.cert_pem,
            key_pem: issued.key_pem,
            ca_cert_pem: view.public_keys().concat(),
            trust: issued.trust,
        })
    }

    pub async fn refresh_trust(
        &self,
        current: &RelayIdentity,
    ) -> std::result::Result<RelayIdentity, FailureClass> {
        let source = pw_identity::parse_cert_der(
            &pw_ca::pem_to_der(&current.cert_pem).map_err(|_| FailureClass::ProtocolViolation)?,
        )
        .map_err(|_| FailureClass::ProtocolViolation)?;
        let client = current
            .trust
            .recovery_client(&self.proxy_addr, &source.cluster)
            .map_err(|_| {
                FailureClass::PermanentIdentity(pw_lifecycle::IdentityFailure::InvalidIdentity)
            })?;
        let view = client
            .trust_view(pw_ca::CaType::Tls)
            .await
            .map_err(FailureClass::from_error)?;
        let mut replacement = current.clone();
        replacement.ca_cert_pem = view.public_keys().concat();
        replacement
            .trust
            .install_view(view)
            .map_err(FailureClass::from_error)?;
        Ok(replacement)
    }

    /// Restored credentials require independent phase recovery before any live connection.
    /// This never retries enrollment with the stored join token.
    pub async fn restore(
        &self,
        current: RelayIdentity,
        node_name: &str,
        shutdown: CancellationToken,
    ) -> Result<RelayBootstrapExit> {
        let source = validate_source_identity(&current, node_name, SystemTime::now())?;
        let expires_at = tokio::time::Instant::now()
            + source
                .not_after
                .duration_since(SystemTime::now())
                .unwrap_or_default();
        let mut retry = RetryPolicy::relay().schedule();
        loop {
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(RelayBootstrapExit::Shutdown),
                _ = tokio::time::sleep_until(expires_at) => return Ok(RelayBootstrapExit::Terminal(
                    FailureClass::PermanentIdentity(pw_lifecycle::IdentityFailure::Expired),
                )),
                result = self.refresh_trust(&current) => result,
            };
            match result {
                Ok(identity) => {
                    validate_identity(&identity, node_name, SystemTime::now())?;
                    return Ok(RelayBootstrapExit::Ready(Arc::new(identity)));
                }
                Err(class) => {
                    let Some(delay) = retry.next_delay(class, rand::random::<u64>()) else {
                        return Ok(RelayBootstrapExit::Terminal(class));
                    };
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(RelayBootstrapExit::Shutdown),
                        _ = tokio::time::sleep_until(expires_at) => return Ok(RelayBootstrapExit::Terminal(
                            FailureClass::PermanentIdentity(pw_lifecycle::IdentityFailure::Expired),
                        )),
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    }
}

pub struct RelayBootstrapConfig {
    pub node_name: String,
    pub timeouts: ClientTimeouts,
}

pub enum RelayBootstrapExit {
    /// Validated bootstrap identity, shared directly with the live publisher.
    Ready(Arc<RelayIdentity>),
    Shutdown,
    Terminal(FailureClass),
}

pub struct RelayBootstrapSupervisor {
    config: RelayBootstrapConfig,
}

impl RelayBootstrapSupervisor {
    pub fn new(config: RelayBootstrapConfig) -> Result<Self> {
        if config.node_name.trim().is_empty() {
            return Err(Error::bad_parameter("relay node name must not be empty"));
        }
        if config.timeouts.connect.is_zero()
            || config.timeouts.tls_handshake.is_zero()
            || config.timeouts.request.is_zero()
        {
            return Err(Error::bad_parameter(
                "relay bootstrap stage timeouts must be positive",
            ));
        }
        Ok(Self { config })
    }

    pub async fn run(
        &self,
        identity: RelayIdentityClient,
        store: &RelayIdentityStore,
        token: &str,
        shutdown: CancellationToken,
    ) -> Result<RelayBootstrapExit> {
        self.run_with(
            store,
            shutdown,
            || identity.bootstrap(token, &self.config.node_name, self.config.timeouts),
            rand::random::<u64>,
        )
        .await
    }
    /// Bootstrap with a typed join request. The bearer remains in memory only
    /// for this bootstrap/retry loop and is never persisted.
    pub async fn run_join(
        &self,
        identity: RelayIdentityClient,
        store: &RelayIdentityStore,
        ctx: pw_join::JoinCtx,
        shutdown: CancellationToken,
    ) -> Result<RelayBootstrapExit> {
        self.run_with(
            store,
            shutdown,
            || identity.bootstrap_with_join(&ctx, &self.config.node_name, self.config.timeouts),
            rand::random::<u64>,
        )
        .await
    }
    pub async fn run_kubernetes_file(
        &self,
        identity: RelayIdentityClient,
        store: &RelayIdentityStore,
        path: PathBuf,
        shutdown: CancellationToken,
    ) -> Result<RelayBootstrapExit> {
        self.run_with(
            store,
            shutdown,
            || identity.bootstrap_kubernetes_file(&path, &self.config.node_name, self.config.timeouts),
            rand::random::<u64>,
        )
        .await
    }

    async fn run_with<F, Fut, E>(
        &self,
        store: &RelayIdentityStore,
        shutdown: CancellationToken,
        mut bootstrap: F,
        mut entropy: E,
    ) -> Result<RelayBootstrapExit>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = std::result::Result<RelayIdentity, FailureClass>>,
        E: FnMut() -> u64,
    {
        let mut schedule = RetryPolicy::relay().schedule();
        loop {
            let result = tokio::select! {
                _ = shutdown.cancelled() => return Ok(RelayBootstrapExit::Shutdown),
                result = bootstrap() => result,
            };
            match result {
                Ok(identity) => {
                    validate_identity(&identity, &self.config.node_name, SystemTime::now())?;
                    store.save(&identity)?;
                    return Ok(RelayBootstrapExit::Ready(Arc::new(identity)));
                }
                Err(class) => {
                    let Some(delay) = schedule.next_delay(class, entropy()) else {
                        return Ok(RelayBootstrapExit::Terminal(class));
                    };
                    tokio::select! {
                        _ = shutdown.cancelled() => return Ok(RelayBootstrapExit::Shutdown),
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayIdentityExit {
    Shutdown,
    Expired,
    Terminal(FailureClass),
}

pub struct RelayIdentitySupervisor {
    node_name: String,
    renewal_margin: Duration,
    store: RelayIdentityStore,
    published: Arc<RelayIdentityPublisher>,
}

impl RelayIdentitySupervisor {
    pub fn new(
        node_name: impl Into<String>,
        renewal_margin: Duration,
        store: RelayIdentityStore,
        published: Arc<RelayIdentityPublisher>,
    ) -> Result<Self> {
        if renewal_margin.is_zero() {
            return Err(Error::bad_parameter(
                "relay renewal margin must be positive",
            ));
        }
        Ok(Self {
            node_name: node_name.into(),
            renewal_margin,
            store,
            published,
        })
    }

    pub async fn run(
        &self,
        client: RelayIdentityClient,
        shutdown: CancellationToken,
        health: Arc<crate::health::RelayHealthAdapter>,
    ) -> Result<RelayIdentityExit> {
        let result = tokio::select! {
            biased;
            result = self.run_with(
                shutdown.clone(),
                |identity| {
                    let client = client.clone();
                    async move { client.renew(identity).await }
                },
                SystemTime::now,
                rand::random::<u64>,
            ) => result,
            result = self.refresh_loop(&client, &health, shutdown) => result,
        };
        health.set_authority(None)?;
        result
    }

    async fn refresh_loop(
        &self,
        client: &RelayIdentityClient,
        health: &crate::health::RelayHealthAdapter,
        shutdown: CancellationToken,
    ) -> Result<RelayIdentityExit> {
        let mut delay = Duration::ZERO;
        let mut retry = RetryPolicy::relay().schedule();
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(RelayIdentityExit::Shutdown),
                _ = tokio::time::sleep(delay) => {}
            }
            let current = self.published.load();
            let refresh = async {
                let replacement = client.refresh_trust(&current).await?;
                let view = replacement
                    .live_trust(SystemTime::now())
                    .map_err(FailureClass::from_error)?;
                let recovery = replacement
                    .trust
                    .recovery_client(&client.proxy_addr, view.cluster())
                    .map_err(FailureClass::from_error)?;
                recovery
                    .acknowledge(&view)
                    .await
                    .map_err(FailureClass::from_error)?;
                view.check(SystemTime::now())
                    .map_err(FailureClass::from_error)?;
                let published = self
                    .published
                    .publish(
                        &self.store,
                        &current,
                        replacement,
                        &self.node_name,
                        SystemTime::now(),
                    )
                    .map_err(FailureClass::from_error)?;
                health
                    .set_authority(Some(&published))
                    .map_err(FailureClass::from_error)?;
                let deadline = published
                    .effective_deadline(SystemTime::now())
                    .map_err(FailureClass::from_error)?;
                Ok::<_, FailureClass>(
                    (deadline
                        .duration_since(SystemTime::now())
                        .unwrap_or_default()
                        / 2)
                    .min(Duration::from_secs(60)),
                )
            };
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(RelayIdentityExit::Shutdown),
                result = refresh => result,
            };
            match result {
                Ok(next) => {
                    retry.reset();
                    delay = next;
                }
                Err(class) => {
                    health.set_authority(None)?;
                    let Some(next) = retry.next_delay(class, rand::random::<u64>()) else {
                        return Ok(RelayIdentityExit::Terminal(class));
                    };
                    tracing::warn!(?class, "relay trust refresh or acknowledgement failed");
                    delay = next;
                }
            }
        }
    }

    async fn run_with<F, Fut, C, E>(
        &self,
        shutdown: CancellationToken,
        mut renew: F,
        clock: C,
        mut entropy: E,
    ) -> Result<RelayIdentityExit>
    where
        F: FnMut(Arc<RelayIdentity>) -> Fut,
        Fut: Future<Output = std::result::Result<RelayIdentity, FailureClass>>,
        C: Fn() -> SystemTime,
        E: FnMut() -> u64,
    {
        let mut schedule = RetryPolicy::relay().schedule();
        loop {
            let current = self.published.load();
            let (current_identity, validity) = validated_lifetime(&current, &self.node_name, clock())?;
            let expiry = current_identity.not_after;
            let renewal_at = expiry
                .checked_sub(self.renewal_margin.min(validity / 2))
                .unwrap_or(UNIX_EPOCH);
            let wait = if self.published.renewal_requested.load(Ordering::Acquire) {
                Duration::ZERO
            } else {
                renewal_at.duration_since(clock()).unwrap_or(Duration::ZERO)
            };
            let expires_at =
                tokio::time::Instant::now() + expiry.duration_since(clock()).unwrap_or_default();
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(RelayIdentityExit::Shutdown),
                _ = tokio::time::sleep_until(expires_at) => return Ok(RelayIdentityExit::Expired),
                _ = self.published.changed.notified() => continue,
                _ = tokio::time::sleep(wait) => {}
            }
            if clock() >= expiry {
                return Ok(RelayIdentityExit::Expired);
            }

            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(RelayIdentityExit::Shutdown),
                _ = tokio::time::sleep_until(expires_at) => return Ok(RelayIdentityExit::Expired),
                result = async { renew(current.clone()).await } => result,
            };
            match result {
                Ok(replacement) => {
                    if clock() >= expiry {
                        return Ok(RelayIdentityExit::Expired);
                    }
                    validate_replacement(&current, &replacement, &self.node_name, clock())?;
                    self.published.publish(
                        &self.store,
                        &current,
                        replacement,
                        &self.node_name,
                        clock(),
                    )?;
                    schedule.reset();
                }
                Err(class) => {
                    let Some(delay) = schedule.next_delay(class, entropy()) else {
                        return Ok(RelayIdentityExit::Terminal(class));
                    };
                    let now = clock();
                    if now >= expiry {
                        return Ok(RelayIdentityExit::Expired);
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(RelayIdentityExit::Shutdown),
                        _ = tokio::time::sleep_until(expires_at) => return Ok(RelayIdentityExit::Expired),
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    }
}

fn validate_replacement(
    current: &RelayIdentity,
    replacement: &RelayIdentity,
    node_name: &str,
    now: SystemTime,
) -> Result<()> {
    let current_identity = validate_source_identity(current, node_name, now)?;
    let replacement_identity = validate_identity(replacement, node_name, now)?;
    if replacement_identity.bot_instance != current_identity.bot_instance {
        return Err(Error::access_denied("replacement relay instance changed"));
    }
    let expected_generation = current_identity
        .generation
        .and_then(|generation| generation.checked_add(1))
        .ok_or_else(|| Error::access_denied("invalid relay credential generation"))?;
    if replacement_identity.generation != Some(expected_generation) {
        return Err(Error::access_denied(
            "replacement relay credential generation mismatch",
        ));
    }
    Ok(())
}

fn validate_identity(
    identity: &RelayIdentity,
    node_name: &str,
    now: SystemTime,
) -> Result<pw_identity::CertIdentity> {
    identity.live_trust(now)?;
    validate_source_identity(identity, node_name, now)
}

/// Source lifecycle inspection is not a live authorization decision.
fn validate_source_identity(
    identity: &RelayIdentity,
    node_name: &str,
    now: SystemTime,
) -> Result<pw_identity::CertIdentity> {
    validated_lifetime(identity, node_name, now).map(|(cert, _)| cert)
}

// The first leaf cannot outlive its projected ServiceAccount token. A fixed one-hour
// margin on a ten-minute leaf races the very first authenticated relay connection.
fn validated_lifetime(
    identity: &RelayIdentity,
    node_name: &str,
    now: SystemTime,
) -> Result<(pw_identity::CertIdentity, Duration)> {
    pw_tls::client_config(
        std::slice::from_ref(&identity.ca_cert_pem),
        Some((&identity.cert_pem, &identity.key_pem)),
        &[],
    )?;
    let leaf_der = pw_ca::pem_to_der(&identity.cert_pem)?;
    let parsed = pw_identity::verify_certificate_der_at(
        &leaf_der,
        std::slice::from_ref(&identity.ca_cert_pem),
        now,
    )?;
    if parsed.is_expired(now) {
        return Err(Error::access_denied("relay identity is expired"));
    }
    if parsed.identity.username != node_name || !parsed.renewable {
        return Err(Error::access_denied(
            "relay identity does not match configured node",
        ));
    }
    if parsed.bot_instance.is_none() || parsed.generation.is_none() {
        return Err(Error::access_denied(
            "relay identity lacks generation binding",
        ));
    }
    let (_, leaf) = X509Certificate::from_der(&leaf_der)
        .map_err(|error| Error::bad_parameter(format!("relay certificate parse: {error}")))?;
    let lifetime = leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp();
    Ok((parsed, Duration::from_secs(u64::try_from(lifetime).map_err(Error::bad_parameter)?)))
}

fn publication_suffix() -> Result<String> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| Error::internal(format!("system clock before epoch: {error}")))?
        .as_nanos();
    let sequence = PUBLICATION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    Ok(format!("{timestamp}-{sequence}"))
}

fn write_synced(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| Error::internal(format!("create {}: {error}", path.display())))?;
    file.write_all(data)
        .map_err(|error| Error::internal(format!("write {}: {error}", path.display())))?;
    file.sync_all()
        .map_err(|error| Error::internal(format!("sync {}: {error}", path.display())))
}

fn sync_dir(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| Error::internal(format!("sync directory {}: {error}", path.display())))
}

fn read_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|error| Error::internal(format!("read {}: {error}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_lifecycle::IdentityFailure;
    use pw_test_support::{required, TestResult};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    async fn test_ca(name: &str, key: &[u8]) -> TestResult<CertAuthority> {
        let backend = pw_backend::MemoryBackend::new();
        Ok(CertAuthority::load_or_init(
            name,
            Encryptor::from_master(key)?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
        )
        .await?)
    }

    async fn relay_identity(
        ca: &CertAuthority,
        generation: u64,
        ttl: Duration,
    ) -> TestResult<RelayIdentity> {
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: format!("tunnel-relay-generation-{generation}"),
                actor: "system".into(),
                expires: None,
                username: "relay-1".into(),
                roles: vec!["node".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl,
                renewable: true,
                bot_name: Some("relay-1".into()),
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: Some("instance-1".into()),
                generation: Some(generation),
                mfa_verified: false,
                host_binding: None,
                checks: Vec::new(),
                route_to_database: None,
            })
            .await?;
        let view = ca.trust_view(CaType::Tls).await?;
        let recovery_ca_pem = ca.recovery_anchor().await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: format!("tunnel-relay-recovery-{generation}"),
                actor: "system".into(),
                name: "relay-1".into(),
                dns_names: vec!["relay-1".into()],
                ttl,
                checks: Vec::new(),
            })
            .await?;
        let trust =
            TrustEnrollment::new(view, recovery_ca_pem, recovery.cert_pem, recovery.key_pem)?;
        Ok(RelayIdentity {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ca_cert_pem: ca.ca_certs(CaType::Tls).await?.join("\n"),
            trust,
        })
    }

    fn temp_dir(tag: &str) -> TestResult<PathBuf> {
        let suffix = publication_suffix()?;
        let path = std::env::temp_dir().join(format!("pw-relay-identity-{tag}-{suffix}"));
        std::fs::create_dir_all(&path)?;
        Ok(path)
    }

    fn cleanup(path: &Path) -> TestResult {
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renews_at_expiry_margin_and_publishes_complete_generation() -> TestResult {
        let ca = test_ca("test", b"relay-renewal-key").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(3_600)).await?;
        let replacement = relay_identity(&ca, 2, Duration::from_secs(7_200)).await?;
        let expiry = initial.not_after()?;
        let now = expiry - Duration::from_secs(3_600);
        let dir = temp_dir("early")?;
        let store = RelayIdentityStore::new(&dir);
        store.save(&initial)?;
        let published = Arc::new(RelayIdentityPublisher::new(Arc::new(initial)));
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(300),
            store,
            published.clone(),
        )?;
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let (published_tx, mut published_rx) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            supervisor
                .run_with(
                    shutdown,
                    move |_| {
                        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                        let replacement = replacement.clone();
                        let published_tx = published_tx.clone();
                        async move {
                            if attempt == 0 {
                                Ok(replacement)
                            } else {
                                published_tx
                                    .send(())
                                    .await
                                    .map_err(|_| FailureClass::Transient)?;
                                std::future::pending().await
                            }
                        }
                    },
                    move || now,
                    || 0,
                )
                .await
        });
        required(published_rx.recv().await, "published relay identity")?;
        cancel.cancel();
        assert_eq!(task.await??, RelayIdentityExit::Shutdown);
        let active = published.load();
        assert_eq!(
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&active.cert_pem)?)?.generation,
            Some(2)
        );
        let stored = required(
            RelayIdentityStore::new(&dir).load()?,
            "stored relay identity",
        )?;
        assert_eq!(stored.cert_pem, active.cert_pem);
        assert_eq!(stored.key_pem, active.key_pem);
        assert_eq!(stored.ca_cert_pem, active.ca_cert_pem);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn transient_renewal_recovers_before_expiry() -> TestResult {
        let ca = test_ca("test", b"relay-transient-key").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(180)).await?;
        let replacement = relay_identity(&ca, 2, Duration::from_secs(240)).await?;
        let now = initial.not_after()? - Duration::from_secs(170);
        let dir = temp_dir("transient")?;
        let published = Arc::new(RelayIdentityPublisher::new(Arc::new(initial)));
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(170),
            RelayIdentityStore::new(&dir),
            published.clone(),
        )?;
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let (published_tx, mut published_rx) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            supervisor
                .run_with(
                    shutdown,
                    move |_| {
                        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                        let replacement = replacement.clone();
                        let published_tx = published_tx.clone();
                        async move {
                            match attempt {
                                0 => Err(FailureClass::Transient),
                                1 => Ok(replacement),
                                _ => {
                                    published_tx
                                        .send(())
                                        .await
                                        .map_err(|_| FailureClass::Transient)?;
                                    std::future::pending().await
                                }
                            }
                        }
                    },
                    move || now,
                    || u64::MAX,
                )
                .await
        });
        required(published_rx.recv().await, "published relay identity")?;
        cancel.cancel();
        assert_eq!(task.await??, RelayIdentityExit::Shutdown);
        assert_eq!(observed.load(Ordering::SeqCst), 3);
        assert_eq!(
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&published.load().cert_pem)?)?
                .generation,
            Some(2)
        );
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_revocation_does_not_retry() -> TestResult {
        let ca = test_ca("test", b"relay-revoked-key").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let now = initial.not_after()? - Duration::from_secs(300);
        let dir = temp_dir("revoked")?;
        let published = Arc::new(RelayIdentityPublisher::new(Arc::new(initial)));
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(300),
            RelayIdentityStore::new(&dir),
            published,
        )?;
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let exit = supervisor
            .run_with(
                CancellationToken::new(),
                move |_| {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    async { Err(FailureClass::PermanentIdentity(IdentityFailure::Revoked)) }
                },
                move || now,
                || 0,
            )
            .await?;
        assert_eq!(
            exit,
            RelayIdentityExit::Terminal(FailureClass::PermanentIdentity(IdentityFailure::Revoked))
        );
        assert_eq!(observed.load(Ordering::SeqCst), 1);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn transient_outage_past_identity_lifetime_exits_expired() -> TestResult {
        let ca = test_ca("test", b"relay-expiry-key").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let now = initial.not_after()? - Duration::from_millis(500);
        let dir = temp_dir("expired-outage")?;
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(300),
            RelayIdentityStore::new(&dir),
            Arc::new(RelayIdentityPublisher::new(Arc::new(initial))),
        )?;
        let started = tokio::time::Instant::now();
        let exit = supervisor
            .run_with(
                CancellationToken::new(),
                move |_| async { Err(FailureClass::Transient) },
                move || now,
                || u64::MAX,
            )
            .await?;
        assert_eq!(exit, RelayIdentityExit::Expired);
        assert_eq!(started.elapsed(), Duration::from_millis(500));
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn source_expiry_cancels_stalled_auth_renewal_at_the_deadline() -> TestResult {
        let ca = test_ca("test", b"relay-stalled-expiry").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let now = initial.not_after()? - Duration::from_secs(2);
        let started = tokio::time::Instant::now();
        let dir = temp_dir("stalled-expiry")?;
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(30),
            RelayIdentityStore::new(&dir),
            Arc::new(RelayIdentityPublisher::new(Arc::new(initial))),
        )?;
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            supervisor
                .run_with(
                    CancellationToken::new(),
                    move |_| {
                        let _sent = attempt_tx.send(());
                        std::future::pending()
                    },
                    move || now + started.elapsed(),
                    || u64::MAX,
                )
                .await
        });
        required(attempt_rx.recv().await, "renewal within the refresh margin")?;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(task.await??, RelayIdentityExit::Expired);
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert!(attempt_rx.recv().await.is_none());
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn rejected_persisted_identity_never_falls_back_to_token_bootstrap() -> TestResult {
        use crate::connection::{
            RelayDialDeadlines, RelayEndpointDialer, RelaySession, SystemEndpointResolver,
        };
        use crate::health::{InventoryHeartbeat, RelayHealthAdapter};
        use crate::supervisor::{RelaySupervisor, RelaySupervisorConfig};
        struct UnusedAdapters;
        #[async_trait::async_trait]
        impl RelayEndpointDialer for UnusedAdapters {
            async fn dial(
                &self,
                _endpoint: &str,
                _address: std::net::SocketAddr,
                _identity: Arc<RelayIdentity>,
                _deadlines: RelayDialDeadlines,
            ) -> Result<Box<dyn RelaySession>> {
                Err(Error::internal("rejected identity reached relay dialer"))
            }
        }
        #[async_trait::async_trait]
        impl InventoryHeartbeat for UnusedAdapters {
            async fn heartbeat(&self, _identity: Arc<RelayIdentity>) -> Result<()> {
                Err(Error::internal(
                    "rejected identity reached inventory heartbeat",
                ))
            }
        }
        let ca = test_ca("test", b"relay-no-rejoin").await?;
        let identity = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let dir = temp_dir("no-rejoin")?;
        let store = RelayIdentityStore::new(&dir);
        store.save(&identity)?;
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy.local_addr()?.to_string();
        let health = Arc::new(RelayHealthAdapter::new(1, Duration::from_secs(30))?);
        let supervisor = RelaySupervisor::new(
            RelaySupervisorConfig {
                node_name: "different-relay".into(),
                endpoints: vec![proxy_addr.clone()],
                bootstrap_timeouts: ClientTimeouts::default(),
                dial_deadlines: RelayDialDeadlines {
                    dns: Duration::from_secs(1),
                    tcp: Duration::from_secs(1),
                    tls: Duration::from_secs(1),
                    ssh: Duration::from_secs(1),
                },
                renewal_margin: Duration::from_secs(30),
                renew_on_restore: false,
                heartbeat_lease: Duration::from_secs(30),
            },
            store,
            RelayIdentityClient::new(proxy_addr, identity.ca_cert_pem),
            Arc::new(SystemEndpointResolver),
            Arc::new(UnusedAdapters),
            Arc::new(UnusedAdapters),
            health.clone(),
        )?;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            supervisor.run("never-rejoin", CancellationToken::new()),
        )
        .await?;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        assert!(!health.snapshot(std::time::Instant::now())?.is_live());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), proxy.accept())
                .await
                .is_err()
        );
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_interrupts_in_flight_renewal() -> TestResult {
        let ca = test_ca("test", b"relay-cancel-key").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let now = initial.not_after()? - Duration::from_secs(300);
        let dir = temp_dir("cancel")?;
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(300),
            RelayIdentityStore::new(&dir),
            Arc::new(RelayIdentityPublisher::new(Arc::new(initial))),
        )?;
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (called_tx, mut called_rx) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            supervisor
                .run_with(
                    shutdown,
                    move |_| {
                        let called_tx = called_tx.clone();
                        async move {
                            called_tx
                                .send(())
                                .await
                                .map_err(|_| FailureClass::Transient)?;
                            std::future::pending().await
                        }
                    },
                    move || now,
                    || 0,
                )
                .await
        });
        required(called_rx.recv().await, "renewal call")?;
        cancel.cancel();
        assert_eq!(task.await??, RelayIdentityExit::Shutdown);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_chain_and_expired_identity_are_refused() -> TestResult {
        let ca = test_ca("trusted", b"relay-trusted-key").await?;
        let other_ca = test_ca("other", b"relay-other-key").await?;
        let initial = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let invalid = relay_identity(&other_ca, 2, Duration::from_secs(600)).await?;
        let invalid = RelayIdentity {
            ca_cert_pem: initial.ca_cert_pem.clone(),
            ..invalid
        };
        assert!(validate_replacement(&initial, &invalid, "relay-1", SystemTime::now()).is_err());
        assert!(validate_identity(&initial, "relay-1", initial.not_after()?).is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_recovers_without_replacing_supervisor() -> TestResult {
        let ca = test_ca("test", b"relay-bootstrap-key").await?;
        let joined = relay_identity(&ca, 1, Duration::from_secs(600)).await?;
        let dir = temp_dir("bootstrap-recovery")?;
        let store = RelayIdentityStore::new(&dir);
        let supervisor = RelayBootstrapSupervisor::new(RelayBootstrapConfig {
            node_name: "relay-1".into(),
            timeouts: ClientTimeouts::default(),
        })?;
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let exit = supervisor
            .run_with(
                &store,
                CancellationToken::new(),
                move || {
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                    let joined = joined.clone();
                    async move {
                        if attempt < 2 {
                            Err(FailureClass::Transient)
                        } else {
                            Ok(joined)
                        }
                    }
                },
                || u64::MAX,
            )
            .await?;
        match exit {
            RelayBootstrapExit::Ready(identity) => {
                assert_eq!(
                    pw_identity::parse_cert_der(&pw_ca::pem_to_der(&identity.cert_pem)?)?
                        .generation,
                    Some(1)
                );
            }
            RelayBootstrapExit::Shutdown | RelayBootstrapExit::Terminal(_) => {
                return Err(std::io::Error::other("bootstrap did not recover").into());
            }
        }
        assert_eq!(observed.load(Ordering::SeqCst), 3);
        assert!(store.load()?.is_some());
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_permanent_outcomes_terminate_immediately() -> TestResult {
        let classes = [
            FailureClass::PermanentConfiguration,
            FailureClass::PermanentIdentity(IdentityFailure::InvalidToken),
            FailureClass::PermanentIdentity(IdentityFailure::DeniedJoin),
            FailureClass::PermanentIdentity(IdentityFailure::Revoked),
            FailureClass::ProtocolViolation,
        ];
        for class in classes {
            let dir = temp_dir("bootstrap-terminal")?;
            let supervisor = RelayBootstrapSupervisor::new(RelayBootstrapConfig {
                node_name: "relay-1".into(),
                timeouts: ClientTimeouts::default(),
            })?;
            let attempts = Arc::new(AtomicUsize::new(0));
            let observed = attempts.clone();
            let exit = supervisor
                .run_with(
                    &RelayIdentityStore::new(&dir),
                    CancellationToken::new(),
                    move || {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        async move { Err(class) }
                    },
                    || 0,
                )
                .await?;
            assert!(matches!(
                exit,
                RelayBootstrapExit::Terminal(actual) if actual == class
            ));
            assert_eq!(observed.load(Ordering::SeqCst), 1);
            cleanup(&dir)?;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_retry_wait_is_cancellable() -> TestResult {
        let dir = temp_dir("bootstrap-cancel")?;
        let supervisor = RelayBootstrapSupervisor::new(RelayBootstrapConfig {
            node_name: "relay-1".into(),
            timeouts: ClientTimeouts::default(),
        })?;
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (attempt_tx, mut attempt_rx) = mpsc::channel(1);
        let task_dir = dir.clone();
        let task = tokio::spawn(async move {
            supervisor
                .run_with(
                    &RelayIdentityStore::new(&task_dir),
                    shutdown,
                    move || {
                        let attempt_tx = attempt_tx.clone();
                        async move {
                            attempt_tx
                                .send(())
                                .await
                                .map_err(|_| FailureClass::Transient)?;
                            Err(FailureClass::Transient)
                        }
                    },
                    || u64::MAX,
                )
                .await
        });
        required(attempt_rx.recv().await, "bootstrap attempt")?;
        cancel.cancel();
        assert!(matches!(task.await??, RelayBootstrapExit::Shutdown));
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn durable_publication_retains_only_active_and_prior_generations() -> TestResult {
        let ca = test_ca("test", b"relay-store-key").await?;
        let dir = temp_dir("store")?;
        let store = RelayIdentityStore::new(&dir);
        for generation in 1..=3 {
            store.save(&relay_identity(&ca, generation, Duration::from_secs(600)).await?)?;
        }
        let generation_dirs = std::fs::read_dir(&dir)?
            .filter_map(std::result::Result::ok)
            .filter(|entry| {
                entry.path().is_dir()
                    && entry.file_name().to_string_lossy().starts_with("identity-")
            })
            .count();
        assert_eq!(generation_dirs, 2);
        let loaded = required(store.load()?, "active relay identity")?;
        assert_eq!(
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&loaded.cert_pem)?)?.generation,
            Some(3)
        );
        let active = required(store.active_directory()?, "active generation")?;
        std::fs::remove_file(active.join(super::KEY_FILE))?;
        assert_eq!(store.public_certificate()?, loaded.cert_pem);
        std::fs::write(active.join(super::CERT_FILE), loaded.cert_pem + &loaded.key_pem)?;
        assert!(store.public_certificate().is_err(), "never print a bundled private key");
        cleanup(&dir)?;
        Ok(())
    }
}

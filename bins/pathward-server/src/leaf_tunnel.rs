//! Leaf-side trusted-cluster tunnel dialer (specs/trusted-clusters; Requirements 3, 5, 7).
//!
//! When this server is a *leaf* (it has enabled `TrustedCluster` records), it dials out to each root
//! and maintains a persistent reverse tunnel. Root serves SSH over the mutually authenticated
//! transport; leaf receives forwarded channels as its client. Each channel must carry a currently
//! root-signed, exact-destination app credential and a live root session guard. Leaf independently
//! applies its role mapping, target policy, MFA, locks, lifetime and connection limits, durably
//! admits the request, and issues a bounded local credential. Only that credential reaches a local
//! destination adapter. Root cancellation and leaf-local revocation both stop the joined session.
//!
//! Dialers are reconciled against the `/trusted_clusters/` keyspace: enabling/adding a root starts a
//! dialer; disabling/deleting one cancels it (Requirement 7.1, 7.4).

use futures::{stream::FuturesUnordered, StreamExt};
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{
    authority::{AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch},
    Backend, Condition, Event, Item,
};
use pw_ca::{Issuer, TlsCertReq};
use pw_errs::{Error, Result};
use pw_federation::{TrustStore, TrustedCluster, TRUSTED_PREFIX};
use pw_identity::{parse_cert_der, AuthContext};
use pw_rbac::{BackendRoleStore, RoleStore};
use pw_session::guard::{SessionGuard, SessionRuntime};
use pw_tunnel::connection::RelaySession;
use pw_tunnel::{generate_host_key, RelayPool};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, RwLock,
};
use std::time::{Duration, SystemTime};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const REISSUE_TTL: Duration = Duration::from_secs(300);
pub const DEFAULT_MAX_USER_CONNECTIONS: usize = 64;
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// How often a leaf refreshes each root's finite trust view (Requirement 9.1).
const CA_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Inputs for a startup federation join, read from the environment (so a leaf can be configured to
/// trust a root declaratively via Helm/config without an admin call).
pub struct BootstrapJoin {
    pub name: String,
    pub root_proxy_addr: String,
    pub tunnel_addr: String,
    pub token: String,
    /// Normal HTTPS server-verification anchor. This is distinct from recovery mTLS.
    pub root_ca_pem: String,
    /// Independent recovery CA pin used only for enrollment/recovery.
    pub root_recovery_ca_pem: String,
    pub role_map: pw_federation::RoleMap,
}

/// Parse a role map of the form `remote=local1,local2;remote2=local3` into a [`RoleMap`].
pub fn parse_role_map(s: &str) -> pw_federation::RoleMap {
    let entries = s
        .split(';')
        .filter_map(|pair| {
            let (remote, locals) = pair.split_once('=')?;
            let remote = remote.trim();
            if remote.is_empty() {
                return None;
            }
            let local: Vec<String> = locals
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
            Some(pw_federation::RoleMapEntry {
                remote: remote.to_string(),
                local,
            })
        })
        .collect();
    pw_federation::RoleMap(entries)
}

/// Perform the leaf-side handshake at startup. Existing trust is reused only when it remains
/// enabled and matches the declared root endpoint and role mapping; it is never overwritten.
pub async fn bootstrap_join(
    ca: &Arc<dyn Issuer>,
    trust: &Arc<TrustStore>,
    audit: &Arc<dyn Log>,
    leaf_cluster: &str,
    join: BootstrapJoin,
) -> Result<()> {
    if let Some(existing) = trust.get_trusted(&join.name).await? {
        if !existing.enabled
            || existing.root_proxy_addr != join.root_proxy_addr
            || existing.tunnel_addr != join.tunnel_addr
            || existing.role_map != join.role_map
            || existing.root_recovery_ca_pem != join.root_recovery_ca_pem
        {
            return Err(Error::already_exists(
                "existing federation trust differs from bootstrap configuration",
            ));
        }
        tracing::info!(root = %join.name, "federation: trust already established; skipping bootstrap join");
        return Ok(());
    }
    if join.root_ca_pem.trim().is_empty() {
        return Err(Error::bad_parameter("root CA anchor is required"));
    }
    if join.root_recovery_ca_pem.trim().is_empty() {
        return Err(Error::bad_parameter("root recovery CA anchor is required"));
    }
    // The configured independent root recovery anchor is mandatory; never fetch trust over an
    // unverified channel.
    let client =
        pw_authclient::Client::new(&join.root_proxy_addr, None, join.root_ca_pem.as_bytes())?;
    let leaf_trust = ca.trust_view(pw_ca::CaType::Tls).await?;
    let leaf_recovery_ca_pem = ca.recovery_anchor().await?;
    let join_req = pw_federation::JoinRequest {
        leaf_name: leaf_cluster.to_string(),
        leaf_trust: leaf_trust.into_signed(),
        leaf_recovery_ca_pem,
    };
    let body = serde_json::to_vec(&join_req)
        .map_err(|e| Error::internal(format!("join req encode: {e}")))?;
    let resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/federation/join",
            &body,
            &[
                ("x-federation-token", join.token.as_str()),
                ("content-type", "application/json"),
            ],
        )
        .await?;
    let accepted: pw_federation::JoinAccepted = serde_json::from_slice(&resp.into_result()?)
        .map_err(|e| Error::internal(format!("join accepted decode: {e}")))?;

    // 3. Persist the local trusted-cluster record.
    let operation_id = format!("bootstrap-federation:{}", join.name);
    pw_federation::complete_trusted(
        trust,
        pw_federation::TrustedClusterInput {
            name: join.name.clone(),
            root_proxy_addr: join.root_proxy_addr,
            tunnel_addr: join.tunnel_addr,
            role_map: join.role_map,
            root_recovery_ca_pem: join.root_recovery_ca_pem,
        },
        accepted,
        SystemTime::now(),
        audit.clone(),
        AuditIntent::new(
            AuditEvent::new("federation.joined").for_operation(&operation_id, "commit"),
            Vec::new(),
            None,
        ),
    )
    .await?;
    tracing::info!(root = %join.name, "federation: trust established via bootstrap join");
    Ok(())
}

#[derive(Default)]
struct RootHealth {
    connected: AtomicBool,
    refreshed: AtomicBool,
    trust: RwLock<Option<(pw_ca::TrustView, SystemTime)>>,
}

#[derive(Clone, Default)]
pub struct LeafHealth {
    status: AuthorityStatus,
    reconciled: Arc<AtomicBool>,
    roots: Arc<RwLock<Vec<Arc<RootHealth>>>>,
}

impl LeafHealth {
    pub fn is_ready(&self) -> bool {
        self.reconciled.load(Ordering::Acquire)
            && matches!(
                self.status.state(),
                pw_backend::authority::CacheState::Consistent { .. }
            )
            && self.roots.read().is_ok_and(|roots| {
                roots.iter().all(|root| {
                    root.connected.load(Ordering::Acquire)
                        && root.refreshed.load(Ordering::Acquire)
                        && root.trust.read().is_ok_and(|held| {
                            held.as_ref().is_some_and(|(view, source_expiry)| {
                                let now = SystemTime::now();
                                now < *source_expiry && view.check(now).is_ok()
                            })
                        })
                })
            })
    }
}

struct ConnectedRoot(Arc<RootHealth>);

impl Drop for ConnectedRoot {
    fn drop(&mut self) {
        self.0.connected.store(false, Ordering::Release);
    }
}

struct RefreshedRoot<'a>(&'a AtomicBool);

impl Drop for RefreshedRoot<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Shared dependencies for the leaf tunnel subsystem.
pub struct LeafTunnels {
    pub ca: Arc<dyn Issuer>,
    pub roles: Arc<BackendRoleStore>,
    pub enforcement: pw_proxy::Enforcement,
    pub app_ttl: Duration,
    pub user_connections: Arc<pw_app::ConnLimiter>,
    pub trust: Arc<TrustStore>,
    /// The leaf's own local relay pool (where its apps/hosts are registered).
    pub pool: Arc<RelayPool>,
    pub backend: Arc<dyn Backend>,
    /// This (leaf) cluster's name.
    pub cluster: String,
    pub health: LeafHealth,
}

#[derive(PartialEq)]
struct RootConfiguration {
    proxy_addr: String,
    tunnel_addr: String,
    role_map: pw_federation::RoleMap,
    recovery_anchor: String,
}

impl From<TrustedCluster> for RootConfiguration {
    fn from(trusted: TrustedCluster) -> Self {
        Self {
            proxy_addr: trusted.root_proxy_addr,
            tunnel_addr: trusted.tunnel_addr,
            role_map: trusted.role_map,
            recovery_anchor: trusted.root_recovery_ca_pem,
        }
    }
}

struct RootTasks {
    revision: String,
    configuration: RootConfiguration,
    dialer: AuthorityTask,
    refresh: AuthorityTask,
    health: Arc<RootHealth>,
}

impl LeafTunnels {
    /// Run the leaf tunnel manager as an owned service.
    pub async fn run(self: Arc<Self>, shutdown: CancellationToken) -> Result<()> {
        self.manage(shutdown).await
    }

    async fn manage(&self, shutdown: CancellationToken) -> Result<()> {
        let status = &self.health.status;
        loop {
            let result = self.manage_generation(&shutdown, status).await;
            self.health.reconciled.store(false, Ordering::Release);
            match result {
                Err(Error::Unavailable(_)) | Err(Error::HistoryUnavailable(_)) => {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
                result => return result,
            }
        }
    }

    async fn manage_generation(
        &self,
        shutdown: &CancellationToken,
        status: &AuthorityStatus,
    ) -> Result<()> {
        let generation = shutdown.child_token();
        let _cancel = generation.clone().drop_guard();
        let (mut watch, snapshot) = AuthorityWatch::open(
            self.backend.clone(),
            TRUSTED_PREFIX,
            status.clone(),
            Vec::new(),
        )
        .await?;
        for item in &snapshot.items {
            decode_trusted(item)?;
        }
        watch.applied()?;
        let mut running = HashMap::new();
        if let Err(error) = self.reconcile(&mut running, status, &generation).await {
            let cleanup = self.stop_all(&mut running, &generation).await;
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup) => Err(Error::internal(format!(
                    "{error}; child cleanup failed: {cleanup}"
                ))),
            };
        }
        loop {
            let result = tokio::select! {
                biased;
                _ = async {
                    let mut completions = FuturesUnordered::new();
                    for tasks in running.values() {
                        completions.push(tasks.dialer.stopped());
                        completions.push(tasks.refresh.stopped());
                    }
                    completions.next().await;
                }, if !running.is_empty() => {
                    Err(Error::internal("leaf maintenance child stopped unexpectedly"))
                }
                _ = shutdown.cancelled() => {
                    self.stop_all(&mut running, &generation).await
                }
                change = watch.next() => {
                    async {
                        let event = change?.event;
                        if let Event::Put(item) = event {
                            decode_trusted(&item)?;
                        }
                        watch.applied()?;
                        self.reconcile(&mut running, status, &generation).await
                    }.await
                }
            };
            if let Err(error) = result {
                let cleanup = self.stop_all(&mut running, &generation).await;
                return match cleanup {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(Error::internal(format!(
                        "{error}; child cleanup failed: {cleanup}"
                    ))),
                };
            }
            if shutdown.is_cancelled() {
                return Ok(());
            }
        }
    }

    /// Replace dialers on any trust revision change, including CA and role-map edits.
    async fn reconcile(
        &self,
        running: &mut HashMap<String, RootTasks>,
        status: &AuthorityStatus,
        generation: &CancellationToken,
    ) -> Result<()> {
        self.health.reconciled.store(false, Ordering::Release);
        let mut enabled = HashMap::new();
        let end = format!("{}0", TRUSTED_PREFIX.trim_end_matches('/'));
        for item in self.backend.get_range(TRUSTED_PREFIX, &end, 0).await? {
            let trusted = decode_trusted(&item)?;
            if trusted.enabled {
                enabled.insert(
                    trusted.name.clone(),
                    (item.revision, RootConfiguration::from(trusted)),
                );
            }
        }
        let removed: Vec<String> = running
            .iter()
            .filter_map(|(name, tasks)| {
                enabled
                    .get(name)
                    .is_none_or(|(_, configuration)| configuration != &tasks.configuration)
                    .then_some(name.clone())
            })
            .collect();
        for name in removed {
            if let Some(tasks) = running.remove(&name) {
                self.stop_root(tasks, generation).await?;
            }
        }
        for (name, (revision, configuration)) in enabled {
            if running
                .get(&name)
                .is_some_and(|tasks| tasks.revision == revision)
            {
                continue;
            }
            if let Some(mut tasks) = running.remove(&name) {
                // A view installation must not cancel the worker before its authenticated ACK.
                // Only the old serving connection is replaced; configuration edits replace both.
                tasks.dialer.cancel();
                if let Err(error) = tasks.dialer.supervise(generation.clone()).await {
                    tasks.refresh.cancel();
                    return match tasks.refresh.supervise(generation.clone()).await {
                        Ok(()) => Err(error),
                        Err(cleanup) => Err(Error::internal(format!(
                            "{error}; refresh cleanup failed: {cleanup}"
                        ))),
                    };
                }
                tasks.dialer = self.spawn_dialer(&name, status, tasks.health.clone());
                tasks.revision = revision;
                running.insert(name, tasks);
                continue;
            }
            let health = Arc::new(RootHealth::default());
            let dial_task = self.spawn_dialer(&name, status, health.clone());
            let trust = self.trust.clone();
            let refresh_health = health.clone();
            let root_name = name.clone();
            let refresh_ca = self.ca.clone();
            let refresh_cluster = self.cluster.clone();
            let refresh_task =
                AuthorityTask::spawn("leaf tunnel CA refresh", move |cancel| async move {
                    run_ca_refresh(
                        trust,
                        refresh_ca,
                        refresh_cluster,
                        root_name,
                        cancel,
                        refresh_health,
                    )
                    .await
                });
            running.insert(
                name.clone(),
                RootTasks {
                    revision,
                    configuration,
                    dialer: dial_task,
                    refresh: refresh_task,
                    health,
                },
            );
            tracing::info!(root = %name, "federation: starting leaf tunnel dialer");
        }
        *self
            .health
            .roots
            .write()
            .map_err(|_| Error::internal("leaf health lock poisoned"))? =
            running.values().map(|tasks| tasks.health.clone()).collect();
        self.health.reconciled.store(true, Ordering::Release);
        Ok(())
    }

    fn spawn_dialer(
        &self,
        name: &str,
        status: &AuthorityStatus,
        health: Arc<RootHealth>,
    ) -> AuthorityTask {
        let dialer = Dialer {
            ca: self.ca.clone(),
            roles: self.roles.clone(),
            enforcement: self.enforcement.clone(),
            app_ttl: self.app_ttl,
            user_connections: self.user_connections.clone(),
            pool: self.pool.clone(),
            cluster: self.cluster.clone(),
            backend: self.backend.clone(),
            status: status.clone(),
            trust_key: format!("{TRUSTED_PREFIX}{name}"),
            health,
        };
        AuthorityTask::spawn("leaf tunnel dialer", move |cancel| async move {
            dialer.run(cancel).await
        })
    }

    async fn stop_root(&self, tasks: RootTasks, generation: &CancellationToken) -> Result<()> {
        tasks.dialer.cancel();
        tasks.refresh.cancel();
        let (dial, refresh) = tokio::join!(
            tasks.dialer.supervise(generation.clone()),
            tasks.refresh.supervise(generation.clone()),
        );
        dial.and(refresh)
    }

    async fn stop_all(
        &self,
        running: &mut HashMap<String, RootTasks>,
        generation: &CancellationToken,
    ) -> Result<()> {
        self.health.reconciled.store(false, Ordering::Release);
        let results = futures::future::join_all(
            running
                .drain()
                .map(|(_, tasks)| self.stop_root(tasks, generation)),
        )
        .await;
        let mut failure = None;
        for result in results {
            if let Err(error) = result {
                tracing::error!(%error, "leaf child shutdown failed");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

fn decode_trusted(item: &Item) -> Result<TrustedCluster> {
    let trusted: TrustedCluster = serde_json::from_slice(&item.value)
        .map_err(|error| Error::bad_parameter(format!("trusted cluster decode: {error}")))?;
    if item.key != format!("{TRUSTED_PREFIX}{}", trusted.name) {
        return Err(Error::bad_parameter("trusted cluster key/name mismatch"));
    }
    Ok(trusted)
}

/// One root's dialer: maintains a single outbound tunnel with bounded exponential backoff.
struct Dialer {
    ca: Arc<dyn Issuer>,
    roles: Arc<BackendRoleStore>,
    enforcement: pw_proxy::Enforcement,
    app_ttl: Duration,
    user_connections: Arc<pw_app::ConnLimiter>,
    pool: Arc<RelayPool>,
    cluster: String,
    backend: Arc<dyn Backend>,
    status: AuthorityStatus,
    trust_key: String,
    health: Arc<RootHealth>,
}

impl Dialer {
    async fn run(&self, task_cancel: CancellationToken) -> Result<()> {
        let retry = pw_lifecycle::RetryPolicy::new(
            BACKOFF_START,
            BACKOFF_MAX,
            None,
            pw_lifecycle::Jitter::Full,
        )
        .map_err(|error| Error::internal(format!("invalid leaf tunnel retry policy: {error}")))?;
        pw_tunnel::run_reconnecting(task_cancel.clone(), retry, || {
            self.dial_and_serve(&task_cancel)
        })
        .await
    }

    /// Issue a leaf tunnel cert, dial the root, and run the leaf SSH server until the tunnel ends.
    async fn dial_and_serve(&self, shutdown: &CancellationToken) -> Result<()> {
        while !self.health.refreshed.load(Ordering::Acquire) {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }
        let lease = self.status.lease()?;
        let prepare = async {
            let item = lease.guard(self.backend.get(&self.trust_key)).await?;
            let trusted = decode_trusted(&item)?;
            let trust_view = trusted.live_trust(SystemTime::now())?;
            trust_view.check(SystemTime::now())?;
            if !trusted.enabled {
                return Err(Error::access_denied("trusted cluster is disabled"));
            }
            let admission = AdmissionChecks::new(
                vec![Condition::Revision {
                    key: item.key.clone(),
                    revision: item.revision.clone(),
                }],
                lease.clone(),
            );
            let held_view = &trust_view;
            let (tls, handler, source_expiry, deadline) = admission
                .commit(|conditions| async move {
                    let tunnel_cert = self
                        .ca
                        .issue_tls(TlsCertReq {
                            operation_id: format!(
                                "federation-tunnel:{}:{}",
                                self.cluster,
                                uuid::Uuid::new_v4()
                            ),
                            username: self.cluster.clone(),
                            roles: vec!["leaf".to_string()],
                            traits: Default::default(),
                            cluster: self.cluster.clone(),
                            ttl: Duration::from_secs(24 * 3600),
                            renewable: false,
                            bot_name: None,
                            pinned_ip: None,
                            route_to_app: None,
                            route_to_cluster: None,
                            bot_instance: None,
                            host_binding: None,
                            generation: None,
                            mfa_verified: false,
                            route_to_database: None,
                            actor: "system".into(),
                            expires: None,
                            checks: conditions.clone(),
                        })
                        .await?;
                    let source_expiry =
                        parse_cert_der(&pw_ca::pem_to_der(&tunnel_cert.cert_pem)?)?.not_after;
                    let cutoff = source_expiry.min(held_view.valid_until());
                    let remaining = cutoff
                        .duration_since(SystemTime::now())
                        .map_err(|_| Error::unauthenticated("leaf source or root trust expired"))?;
                    let deadline = tokio::time::Instant::now()
                        .checked_add(remaining)
                        .ok_or_else(|| {
                            Error::unauthenticated("leaf deadline exceeds clock range")
                        })?;
                    let config = build_client_config(
                        held_view.public_keys(),
                        &tunnel_cert.cert_pem,
                        &tunnel_cert.key_pem,
                    )?;
                    let (host, _) = split_host_port(&trusted.tunnel_addr);
                    let server_name = ServerName::try_from(host.to_string()).map_err(|error| {
                        Error::bad_parameter(format!("tunnel server name: {error}"))
                    })?;
                    let connect = async {
                        let tcp =
                            TcpStream::connect(&trusted.tunnel_addr)
                                .await
                                .map_err(|error| {
                                    Error::unavailable(format!(
                                        "dial {}: {error}",
                                        trusted.tunnel_addr
                                    ))
                                })?;
                        let tls = TlsConnector::from(Arc::new(config))
                            .connect(server_name, tcp)
                            .await
                            .map_err(pw_tls::transport_error)?;
                        self.backend.watermark(&conditions).await?;
                        let mut enforcement = self.enforcement.clone();
                        enforcement.session_runtime =
                            Some(Arc::new(SessionRuntime::new(self.backend.clone())));
                        let handler = Arc::new(LeafChannelHandler {
                            ca: self.ca.clone(),
                            roles: self.roles.clone(),
                            enforcement,
                            app_ttl: self.app_ttl,
                            user_connections: self.user_connections.clone(),
                            pool: self.pool.clone(),
                            cluster: self.cluster.clone(),
                            backend: self.backend.clone(),
                            status: self.status.clone(),
                            trust_key: item.key,
                            trust_revision: item.revision,
                        });
                        Ok::<_, Error>((tls, handler))
                    };
                    let handshake_deadline =
                        deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
                    let (tls, handler) = tokio::time::timeout_at(handshake_deadline, connect)
                        .await
                        .map_err(|_| {
                            Error::unavailable("leaf tunnel establishment deadline exceeded")
                        })??;
                    held_view.check(SystemTime::now())?;
                    Ok((tls, handler, source_expiry, deadline))
                })
                .await?;
            Ok::<_, Error>((tls, handler, lease, trust_view, source_expiry, deadline))
        };
        let (tls, handler, lease, trust_view, source_expiry, deadline) = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            result = prepare => result?,
        };
        let handshake_deadline = deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
        let establish = pw_identity::forwarded::establish(
            tls,
            generate_host_key()?,
            trust_view.public_keys(),
            handler,
        );
        let mut session = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            _ = lease.cancelled() => return Err(Error::unavailable("leaf trust continuity lost during establishment")),
            result = tokio::time::timeout_at(handshake_deadline, establish) => {
                result.map_err(|_| Error::unavailable("leaf session establishment deadline exceeded"))??
            }
        };
        let installed = match self.health.trust.write() {
            Ok(mut held) => {
                *held = Some((trust_view.clone(), source_expiry));
                Ok(())
            }
            Err(_) => Err(Error::internal("leaf trust health lock poisoned")),
        };
        let _connected = ConnectedRoot(self.health.clone());
        let result = match installed {
            Err(error) => Err(error),
            Ok(()) => {
                self.health.connected.store(true, Ordering::Release);
                let mut clock = tokio::time::interval(Duration::from_millis(100));
                let closed = session.wait_closed();
                let expired = tokio::time::sleep_until(deadline);
                let lost = lease.cancelled();
                tokio::pin!(closed, expired, lost);
                clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break Ok(()),
                        _ = &mut lost => break Err(Error::unavailable("leaf trust continuity lost")),
                        _ = &mut expired => break Ok(()),
                        _ = clock.tick() => {
                            let now = SystemTime::now();
                            if let Err(error) = trust_view.check(now) {
                                break Err(error);
                            }
                            if now >= source_expiry {
                                break Ok(());
                            }
                        }
                        result = &mut closed => break result,
                    }
                }
            }
        };
        self.health.connected.store(false, Ordering::Release);
        result.and(Box::new(session).close().await)
    }
}

/// Periodically publish this leaf's current TLS view, then fetch and install the root's view over
/// the independently pinned recovery transport.
async fn run_ca_refresh(
    trust: Arc<TrustStore>,
    ca: Arc<dyn Issuer>,
    leaf_cluster: String,
    root_name: String,
    shutdown: CancellationToken,
    health: Arc<RootHealth>,
) -> Result<()> {
    let _readiness = RefreshedRoot(&health.refreshed);
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            result = tokio::time::timeout(
                Duration::from_secs(3),
                refresh_root_trust(&trust, &ca, &leaf_cluster, &root_name),
            ) => result.unwrap_or_else(|_| Err(Error::unavailable("leaf CA refresh deadline exceeded")))
        };
        match result {
            Ok(Some(deadline)) => {
                health.refreshed.store(true, Ordering::Release);
                delay = (deadline
                    .duration_since(SystemTime::now())
                    .unwrap_or_default()
                    / 2)
                .min(CA_REFRESH_INTERVAL);
            }
            Ok(None) => {
                health.refreshed.store(false, Ordering::Release);
                delay = Duration::from_secs(1);
            }
            Err(Error::Unavailable(_) | Error::HistoryUnavailable(_)) => {
                health.refreshed.store(false, Ordering::Release);
                delay = Duration::from_secs(1);
            }
            Err(error) => {
                return Err(error);
            }
        }
    }
}

async fn refresh_root_trust(
    trust: &TrustStore,
    ca: &Arc<dyn Issuer>,
    leaf_cluster: &str,
    root_name: &str,
) -> Result<Option<SystemTime>> {
    let operation_id = uuid::Uuid::new_v4().to_string();
    let tc = match trust.get_trusted(root_name).await? {
        Some(tc) => tc,
        None => return Ok(None),
    };
    let recovery_cert = ca
        .issue_recovery_tls(pw_ca::RecoveryTlsReq {
            operation_id: format!("federation-recovery-refresh:{root_name}:{operation_id}"),
            actor: "system".into(),
            name: leaf_cluster.into(),
            dns_names: vec![leaf_cluster.to_string()],
            ttl: Duration::from_secs(5 * 60),
            checks: Vec::new(),
        })
        .await?;
    let recovery = pw_authclient::RecoveryClient::new(
        &tc.root_proxy_addr,
        &tc.root_recovery_ca_pem,
        &recovery_cert.cert_pem,
        &recovery_cert.key_pem,
        root_name,
    )?;
    // Peer publication precedes root retrieval so the root can fence its outbound trust record.
    let local_view = ca.trust_view(pw_ca::CaType::Tls).await?;
    recovery.publish(&local_view).await?;
    let root_view = recovery.trust_view(pw_ca::CaType::Tls).await?;
    let changed = trust
        .install_root_view(root_name, root_view.clone().into_signed())
        .await?;
    recovery.acknowledge(&root_view).await?;
    let deadline = local_view.valid_until().min(root_view.valid_until());
    if deadline <= SystemTime::now() {
        return Err(Error::unavailable(
            "leaf trust expired during authenticated refresh",
        ));
    }
    if changed {
        tracing::info!(root = %root_name, "federation: installed refreshed root trust view");
    }
    Ok(Some(deadline))
}

/// Per-channel handler on the leaf side of a root↔leaf tunnel.
struct LeafChannelHandler {
    ca: Arc<dyn Issuer>,
    roles: Arc<BackendRoleStore>,
    enforcement: pw_proxy::Enforcement,
    app_ttl: Duration,
    user_connections: Arc<pw_app::ConnLimiter>,
    pool: Arc<RelayPool>,
    cluster: String,
    backend: Arc<dyn Backend>,
    status: AuthorityStatus,
    trust_key: String,
    trust_revision: String,
}

/// Counts live forwarded user channels, including admission. Cancellation drops the channel's
/// permit; physical destination cleanup remains owned separately by the composed session guard.
struct LeafConnection {
    limits: Arc<pw_app::ConnLimiter>,
    source: AuthContext,
}

impl Drop for LeafConnection {
    fn drop(&mut self) {
        self.limits.release(&self.source.identity().username);
    }
}

impl LeafChannelHandler {
    fn runtime(&self) -> Result<&SessionRuntime> {
        self.enforcement
            .session_runtime
            .as_deref()
            .ok_or_else(|| Error::unavailable("leaf session runtime is not configured"))
    }

    async fn admit(
        &self,
        source: &AuthContext,
        root_session: &str,
        root_expires_at: SystemTime,
    ) -> Result<(SessionGuard, AdmissionChecks, String, LeafConnection)> {
        let lease = self.status.lease()?;
        let item = lease.guard(self.backend.get(&self.trust_key)).await?;
        let trusted = decode_trusted(&item)?;
        if item.revision != self.trust_revision {
            return Err(Error::access_denied(
                "tunnel trust revision is no longer current",
            ));
        }
        let local = pw_federation::leaf_policy_identity(&trusted, source, &self.cluster)?;
        let route = local
            .route_to_app
            .as_ref()
            .ok_or_else(|| Error::access_denied("leaf application route is required"))?;
        let relay_id = self.pool.relay_for_target(&route.name).ok_or_else(|| {
            Error::not_found(format!("leaf has no relay serving target '{}'", route.name))
        })?;
        let resolver = self
            .enforcement
            .resolver
            .as_ref()
            .ok_or_else(|| Error::unavailable("leaf target authority is not configured"))?;
        let locks = self
            .enforcement
            .locks
            .as_ref()
            .ok_or_else(|| Error::unavailable("leaf lock authority is not configured"))?;
        let audit = self
            .enforcement
            .audit
            .as_ref()
            .ok_or_else(|| Error::unavailable("leaf admission audit is not configured"))?;
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable(
                "leaf audit and authority must share a backend",
            ));
        }
        let authority = lease
            .guard(self.roles.authority(&local.identity.roles))
            .await?;
        let mut ttl = self.app_ttl.min(REISSUE_TTL);
        for name in &local.identity.roles {
            let role = authority.roles.get(name).ok_or_else(|| {
                Error::access_denied(format!("role '{name}' is no longer authoritative"))
            })?;
            if role.role.require_mfa && !local.identity.mfa_verified {
                return Err(Error::access_denied(
                    "leaf role policy requires verified MFA",
                ));
            }
            if let Some(cap) = role.role.session_ttl {
                ttl = ttl.min(Duration::from_secs(cap));
            }
        }
        if ttl.is_zero() {
            return Err(Error::access_denied(
                "leaf session lifetime limit is exhausted",
            ));
        }
        let target = lease
            .guard(resolver.authorize_target(&relay_id, &route.name, &local))
            .await?;
        let locked = lease
            .guard(locks.check_guarded(&local.identity.username))
            .await?;
        let local_trust = lease.guard(self.ca.trust_view(pw_ca::CaType::Tls)).await?;
        let expires_at = local
            .not_after
            .min(root_expires_at)
            .min(local_trust.valid_until())
            .min(SystemTime::now().checked_add(ttl).ok_or_else(|| {
                Error::access_denied("leaf session lifetime exceeds clock range")
            })?);
        let mut admission = AdmissionChecks::new(
            vec![Condition::Revision {
                key: item.key,
                revision: item.revision,
            }],
            lease,
        );
        admission.extend(authority.checks);
        admission.extend(target);
        admission.extend(locked);
        if !self.user_connections.acquire(&local.identity.username) {
            return Err(Error::access_denied("leaf user connection limit reached"));
        }
        let connection = LeafConnection {
            limits: self.user_connections.clone(),
            source: source.clone(),
        };
        let operation_id = format!("federation:{root_session}");
        let root_fingerprint = source
            .certificate_fingerprint()
            .ok_or_else(|| Error::unauthenticated("forwarded root certificate proof is absent"))?;
        let event = AuditEvent::new("federation.local.admitted")
            .for_operation(&operation_id, "admission")
            .with("root_cluster", &trusted.name)
            .with("root_certificate", root_fingerprint)
            .with("root_session", root_session)
            .with("app_session", &route.session_id)
            .with("user", &local.identity.username)
            .with("local_roles", local.identity.roles.join(","))
            .with("leaf_cluster", &self.cluster)
            .with("target", &route.name);
        let request = TlsCertReq {
            username: local.identity.username.clone(),
            roles: local.identity.roles.clone(),
            traits: local.identity.traits.clone(),
            cluster: self.cluster.clone(),
            ttl,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: local.route_to_app,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            host_binding: None,
            generation: None,
            mfa_verified: local.identity.mfa_verified,
            operation_id: operation_id.clone(),
            actor: local.identity.username,
            expires: Some(expires_at),
            checks: Vec::new(),
        };
        let reissued = admission
            .clone()
            .commit(|conditions| async move {
                audit
                    .commit(
                        AuditIntent::new(event, conditions.clone(), Some(expires_at)),
                        pw_backend::Batch {
                            operation_id: request.operation_id.clone(),
                            checks: Vec::new(),
                            writes: Vec::new(),
                        },
                    )
                    .await?;
                self.ca
                    .issue_tls(TlsCertReq {
                        checks: conditions,
                        ..request
                    })
                    .await
            })
            .await?;
        let local_der = pw_ca::pem_to_der(&reissued.cert_pem)?;
        let context = source.for_destination_certificate(&local_der, local_trust.public_keys())?;
        let guard =
            SessionGuard::admit(self.runtime()?, context, admission.clone(), expires_at).await?;
        let target_event = AuditEvent::new("federation.target.admitted")
            .for_operation(&operation_id, "target")
            .with("root_certificate", root_fingerprint)
            .with("root_session", root_session)
            .with("leaf_session", guard.id())
            .with(
                "leaf_certificate",
                pw_identity::certificate_fingerprint(&local_der),
            )
            .with("relay", &relay_id);
        admission
            .clone()
            .commit(|conditions| async move {
                audit
                    .commit(
                        AuditIntent::new(target_event, conditions, Some(expires_at)),
                        pw_backend::Batch {
                            operation_id,
                            checks: Vec::new(),
                            writes: Vec::new(),
                        },
                    )
                    .await?;
                Ok(())
            })
            .await?;
        Ok((guard, admission, relay_id, connection))
    }
}

impl pw_identity::forwarded::ForwardedHandler for LeafChannelHandler {
    async fn handle(&self, channel: pw_identity::forwarded::ForwardedChannel) -> Result<()> {
        pw_session::forwarded::serve(self.runtime()?, channel, |parent, stream, request| async move {
            if request.protocol != pw_session::forwarded::Protocol::App
                || request.app_assertion.is_some()
            {
                return Err(Error::access_denied("leaf federation supports only locally asserted app sessions"));
            }
            let remaining = parent.expires_at().duration_since(SystemTime::now())
                .map_err(|_| Error::unauthenticated("root session expired before leaf admission"))?;
            let cancelled = parent.cancellation_token();
            let (guard, admission, relay_id, _connection) = tokio::select! {
                biased;
                _ = cancelled.cancelled() => return Err(Error::access_denied("root session authority stopped")),
                result = tokio::time::timeout(remaining, self.admit(parent.context(), parent.id(), parent.expires_at())) => {
                    result.map_err(|_| Error::unauthenticated("root session expired during leaf admission"))??
                }
            };
            let guard = guard.require_authority(parent)?;
            pw_proxy::serve_application(
                self.pool.clone(), relay_id, guard, stream, admission, &self.enforcement,
            ).await
        }).await
    }

    async fn shutdown(&self) -> Result<()> {
        self.runtime()?.shutdown().await
    }
}

/// Build a rustls client config: trust the root host CA(s) for the server cert; present the leaf
/// tunnel cert for client auth; offer the tunnel ALPN.
fn build_client_config(
    trust_pems: &[String],
    leaf_cert_pem: &str,
    leaf_key_pem: &str,
) -> Result<ClientConfig> {
    // The shared client-config builder rejects an empty trust store fail-closed.
    pw_tls::client_config(
        trust_pems,
        Some((leaf_cert_pem, leaf_key_pem)),
        &[pw_mux::ALPN_TUNNEL_TLS],
    )
}

/// Split a `host:port` (or bare host) into its host and optional port.
fn split_host_port(addr: &str) -> (&str, Option<&str>) {
    match addr.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h, Some(p)),
        _ => (addr, None),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_ca::{CertAuthority, Encryptor};
    use pw_locks::BackendLockStore;
    use pw_rbac::BackendRoleStore;
    use tokio_util::task::AbortOnDropHandle;

    struct RecoveryRoot {
        ca: Arc<CertAuthority>,
        trust: Arc<TrustStore>,
        locks: Arc<BackendLockStore>,
        audit: Arc<dyn Log>,
        stall_recovery: Arc<AtomicBool>,
        addr: String,
        task: AuthorityTask,
    }

    fn test_tls_request(cluster: &str, username: &str) -> TlsCertReq {
        TlsCertReq {
            operation_id: uuid::Uuid::new_v4().to_string(),
            username: username.into(),
            roles: vec!["proxy".into()],
            traits: Default::default(),
            cluster: cluster.into(),
            ttl: Duration::from_secs(60),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            host_binding: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
            actor: "test".into(),
            expires: None,
            checks: Vec::new(),
        }
    }

    impl RecoveryRoot {
        async fn start(leaf: &dyn Issuer, policy: pw_ca::RotationPolicy) -> Result<Self> {
            let backend = MemoryBackend::new();
            let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
            let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
            let ca = Arc::new(
                CertAuthority::load_or_init_with_policy(
                    "root",
                    Encryptor::from_master(b"recovery-root")?,
                    backend.clone(),
                    audit.clone(),
                    policy,
                )
                .await?,
            );
            let trust = Arc::new(TrustStore::new(backend.clone()));
            let leaf_view = leaf.trust_view(pw_ca::CaType::Tls).await?;
            let leaf_anchor = leaf.recovery_anchor().await?;
            trust
                .create_remote(pw_federation::RemoteCluster {
                    name: leaf_view.cluster().into(),
                    leaf_trust: leaf_view.into_signed(),
                    leaf_recovery_ca_pem: leaf_anchor.clone(),
                    enabled: true,
                    created_at: SystemTime::now(),
                })
                .await?;
            let live_view = ca.trust_view(pw_ca::CaType::Tls).await?;
            let live = ca.issue_tls(test_tls_request("root", "localhost")).await?;
            let ingress = Arc::new(pw_proxy::Ingress::from_pem(
                &live.cert_pem,
                &live.key_pem,
                live_view.public_keys(),
            )?);
            ingress.reload_ca_trust(&live_view, Vec::new())?;
            let recovery = ca
                .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    actor: "test".into(),
                    name: "localhost".into(),
                    dns_names: vec!["localhost".into()],
                    ttl: Duration::from_secs(60),
                    checks: Vec::new(),
                })
                .await?;
            ingress.reload_recovery(
                &recovery.cert_pem,
                &recovery.key_pem,
                &[leaf_anchor, ca.recovery_anchor().await?],
                Vec::new(),
                SystemTime::now() + Duration::from_secs(60),
            )?;
            let router = pw_auth::ca_recovery::router(pw_auth::ca_recovery::RecoveryState {
                ca: ca.clone(),
                trust: trust.clone(),
                locks: locks.clone(),
                backend,
                cluster: "root".into(),
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|error| Error::unavailable(format!("recovery listen: {error}")))?;
            let addr = format!(
                "localhost:{}",
                listener
                    .local_addr()
                    .map_err(|error| Error::unavailable(format!("recovery address: {error}")))?
                    .port()
            );
            let stall_recovery = Arc::new(AtomicBool::new(false));
            let accept_stall = stall_recovery.clone();
            let task = AuthorityTask::spawn("test recovery root", move |shutdown| async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        result = connections.join_next(), if !connections.is_empty() => {
                            match result {
                                Some(Ok(Ok(()))) | None => {}
                                Some(Ok(Err(error))) => tracing::debug!(%error, "recovery connection rejected"),
                                Some(Err(error)) => return Err(Error::unavailable(format!("recovery task: {error}"))),
                            }
                        }
                        connection = listener.accept() => {
                            let (tcp, _) = connection
                                .map_err(|error| Error::unavailable(format!("recovery accept: {error}")))?;
                            let ingress = ingress.clone();
                            let router = router.clone();
                            let stalled = accept_stall.load(Ordering::Acquire);
                            let connection_shutdown = shutdown.clone();
                            connections.spawn(async move {
                                if stalled {
                                    connection_shutdown.cancelled().await;
                                    return Ok(());
                                }
                                let accepted = ingress.accept(tcp).await?;
                                if accepted.alpn() != Some(pw_mux::ALPN_CA_RECOVERY) {
                                    return Err(Error::access_denied("recovery listener requires its dedicated ALPN"));
                                }
                                let context = accepted.transport_context().clone();
                                pw_proxy::web::serve_web(accepted.stream, Some(router), context).await
                            });
                        }
                    }
                }
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                Ok(())
            });
            Ok(Self {
                ca,
                trust,
                locks,
                audit,
                stall_recovery,
                addr,
                task,
            })
        }

        async fn workload_identity(
            &self,
            name: &str,
            role: &str,
        ) -> Result<(pw_ca::CertPair, pw_authclient::TrustEnrollment)> {
            let mut request = test_tls_request("root", name);
            request.roles = vec![role.into()];
            request.renewable = true;
            request.bot_name = Some(name.into());
            request.bot_instance = Some(format!("{name}-instance"));
            request.generation = Some(1);
            let pair = self.ca.issue_tls(request).await?;
            let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
                self.ca.as_ref(),
                &pair.cert_pem,
                &uuid::Uuid::new_v4().to_string(),
            )
            .await?;
            Ok((pair, trust))
        }

        async fn close(self) -> Result<()> {
            self.task.cancel();
            self.task.supervise(CancellationToken::new()).await
        }
    }

    #[tokio::test]
    async fn refresh_owner_renews_short_views_before_expiry_and_withdraws_on_stop(
    ) -> pw_test_support::TestResult {
        let policy = pw_ca::RotationPolicy {
            overlap: Duration::from_secs(6),
            cleanup: Duration::from_secs(1),
            trust_view_ttl: Duration::from_secs(2),
        };
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let ca: Arc<dyn Issuer> = Arc::new(
            CertAuthority::load_or_init_with_policy(
                "leaf",
                Encryptor::from_master(b"refresh-owner")?,
                backend.clone(),
                audit.clone(),
                policy,
            )
            .await?,
        );
        let root = RecoveryRoot::start(ca.as_ref(), policy).await?;
        let trust = Arc::new(TrustStore::new(backend));
        trust
            .create_trusted(
                TrustedCluster {
                    name: "root".into(),
                    root_proxy_addr: root.addr.clone(),
                    tunnel_addr: root.addr.clone(),
                    enabled: true,
                    role_map: Default::default(),
                    root_trust: root.ca.trust_view(pw_ca::CaType::Tls).await?.into_signed(),
                    root_recovery_ca_pem: root.ca.recovery_anchor().await?,
                    created_at: SystemTime::now(),
                },
                audit,
                AuditIntent::new(
                    AuditEvent::new("trusted_cluster.created")
                        .for_operation("refresh-owner", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await?;
        let health = Arc::new(RootHealth::default());
        let worker_health = health.clone();
        let worker_trust = trust.clone();
        let worker = AuthorityTask::spawn("test finite leaf refresh", move |cancel| async move {
            run_ca_refresh(
                worker_trust,
                ca,
                "leaf".into(),
                "root".into(),
                cancel,
                worker_health,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !health.refreshed.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let first = pw_test_support::required(trust.get_trusted("root").await?, "initial root")?;
        let cutoff = first.live_trust(SystemTime::now())?.valid_until();
        tokio::time::sleep(cutoff.duration_since(SystemTime::now())? + Duration::from_millis(50))
            .await;
        let renewed = pw_test_support::required(trust.get_trusted("root").await?, "renewed root")?;
        let live = renewed.live_trust(SystemTime::now());
        worker.cancel();
        worker.supervise(CancellationToken::new()).await?;
        root.close().await?;
        assert!(
            live.is_ok(),
            "refresh owner let its finite root view expire: {live:?}"
        );
        assert!(
            !health.refreshed.load(Ordering::Acquire),
            "stopped refresh owner retained readiness"
        );
        Ok(())
    }

    #[tokio::test]
    async fn connector_stalled_refresh_withdraws_readiness_at_view_expiry_and_recovers(
    ) -> pw_test_support::TestResult {
        use pw_connector::supervisor::{
            CredentialPublisher, CredentialSupervisor, CredentialSupervisorConfig, HealthPublisher,
            RenewalPolicy, SupervisorExit,
        };
        use pw_lifecycle::{ConnectionState, CredentialState, LifecycleStatus, ReadinessReason};
        let backend = MemoryBackend::new();
        let leaf = CertAuthority::load_or_init(
            "leaf",
            Encryptor::from_master(b"connector-refresh-leaf")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend)),
        )
        .await?;
        let root = RecoveryRoot::start(
            &leaf,
            pw_ca::RotationPolicy {
                overlap: Duration::from_secs(6),
                cleanup: Duration::from_secs(1),
                trust_view_ttl: Duration::from_secs(2),
            },
        )
        .await?;
        let (pair, trust) = root.workload_identity("bot", "bot").await?;
        let credentials = pw_connector::Credentials {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            trust,
            token_hash: "unchanged-token".into(),
        };
        let dir = std::env::temp_dir().join(format!("connector-refresh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        let store = pw_connector::CredentialStore::new(&dir);
        store.save(&credentials)?;
        let published = CredentialPublisher::new(credentials);
        let (health, mut status) = HealthPublisher::channel(LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Valid,
            ReadinessReason::Starting,
        ));
        let supervisor = CredentialSupervisor::new(
            CredentialSupervisorConfig {
                bot_name: "bot".into(),
                applications: Vec::new(),
                forwards: Vec::new(),
                renewal: RenewalPolicy::new(Duration::from_secs(1800), Duration::from_secs(10))?,
                resilient_sessions: true,
                exit_after_initialization: false,
            },
            store,
            published.clone(),
            health,
        );
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(supervisor.run(
            pw_connector::identity::IdentityClient::new(&root.addr, ""),
            shutdown.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(3), async {
            while !status.borrow().readiness_reason().is_ready() {
                status.changed().await?;
            }
            Ok::<_, tokio::sync::watch::error::RecvError>(())
        })
        .await??;
        root.stall_recovery.store(true, Ordering::Release);
        let cutoff = published
            .load()
            .trust_view("root", SystemTime::now())?
            .valid_until();
        tokio::time::sleep(cutoff.duration_since(SystemTime::now())? + Duration::from_millis(100))
            .await;
        let expired_reason = status.borrow().readiness_reason();
        let alive_during_stall = !task.is_finished();
        root.stall_recovery.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(12), async {
            while !status.borrow().readiness_reason().is_ready() {
                status.changed().await?;
            }
            Ok::<_, tokio::sync::watch::error::RecvError>(())
        })
        .await??;
        let recovered = published
            .load()
            .trust_view("root", SystemTime::now())
            .is_ok();
        shutdown.cancel();
        let result = tokio::time::timeout(Duration::from_secs(3), task).await???;
        root.close().await?;
        std::fs::remove_dir_all(dir)?;
        assert_eq!(
            expired_reason,
            ReadinessReason::StaleCredential,
            "in-flight recovery retained readiness past the finite view deadline"
        );
        assert!(alive_during_stall);
        assert!(recovered);
        assert_eq!(result, SupervisorExit::Shutdown);
        assert_eq!(
            status.borrow().readiness_reason(),
            ReadinessReason::ShuttingDown
        );
        Ok(())
    }

    #[tokio::test]
    async fn relay_refresh_keeps_finite_authority_and_exits_on_recovery_revocation(
    ) -> pw_test_support::TestResult {
        use pw_locks::LockStore;
        use pw_tunnel::identity::{
            RelayIdentity, RelayIdentityClient, RelayIdentityExit, RelayIdentityPublisher,
            RelayIdentityStore, RelayIdentitySupervisor,
        };
        let backend = MemoryBackend::new();
        let leaf = CertAuthority::load_or_init(
            "leaf",
            Encryptor::from_master(b"relay-refresh-leaf")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend)),
        )
        .await?;
        let root = RecoveryRoot::start(
            &leaf,
            pw_ca::RotationPolicy {
                overlap: Duration::from_secs(6),
                cleanup: Duration::from_secs(1),
                trust_view_ttl: Duration::from_secs(2),
            },
        )
        .await?;
        let (pair, trust) = root.workload_identity("relay-1", "node").await?;
        let view = trust.live_view("root", SystemTime::now())?;
        let initial = RelayIdentity {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ca_cert_pem: view.public_keys().concat(),
            trust,
        };
        let dir = std::env::temp_dir().join(format!("relay-refresh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        let store = RelayIdentityStore::new(&dir);
        store.save(&initial)?;
        let published = Arc::new(RelayIdentityPublisher::new(Arc::new(initial)));
        let health = Arc::new(pw_tunnel::health::RelayHealthAdapter::new(
            1,
            Duration::from_secs(30),
        )?);
        let supervisor = RelayIdentitySupervisor::new(
            "relay-1",
            Duration::from_secs(10),
            store,
            published.clone(),
        )?;
        let client = RelayIdentityClient::new(&root.addr, "");
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let worker_health = health.clone();
        let task =
            tokio::spawn(async move { supervisor.run(client, shutdown, worker_health).await });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !health
                .snapshot(std::time::Instant::now())?
                .authority_current
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<(), Error>(())
        })
        .await??;
        let cutoff = published
            .load()
            .live_trust(SystemTime::now())?
            .valid_until();
        tokio::time::sleep(cutoff.duration_since(SystemTime::now())? + Duration::from_millis(50))
            .await;
        let stayed_current = published.load().live_trust(SystemTime::now()).is_ok()
            && health
                .snapshot(std::time::Instant::now())?
                .authority_current;
        root.locks
            .create_audited(
                pw_locks::Lock::new("relay-1", "revoke recovery"),
                root.audit.clone(),
                AuditIntent::new(
                    AuditEvent::new("lock.created").for_operation("relay-refresh-revoke", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await?;
        let result = tokio::time::timeout(Duration::from_secs(5), task).await???;
        cancel.cancel();
        root.close().await?;
        std::fs::remove_dir_all(dir)?;
        assert!(
            stayed_current,
            "relay let its finite trust expire between refreshes"
        );
        assert!(
            matches!(result, RelayIdentityExit::Terminal(class) if !class.is_retryable()),
            "recovery revocation was retried: {result:?}"
        );
        assert!(
            !health
                .snapshot(std::time::Instant::now())?
                .authority_current
        );
        Ok(())
    }

    #[tokio::test]
    async fn offline_leaf_recovers_both_retired_transport_views_over_pinned_recovery(
    ) -> pw_test_support::TestResult {
        let policy = pw_ca::RotationPolicy {
            overlap: Duration::from_secs(6),
            cleanup: Duration::from_secs(1),
            trust_view_ttl: Duration::from_secs(2),
        };
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let ca = Arc::new(
            CertAuthority::load_or_init_with_policy(
                "leaf",
                Encryptor::from_master(b"offline-leaf")?,
                backend.clone(),
                audit.clone(),
                policy,
            )
            .await?,
        );
        let root = RecoveryRoot::start(ca.as_ref(), policy).await?;
        let trust = Arc::new(TrustStore::new(backend));
        let initial = root.ca.trust_view(pw_ca::CaType::Tls).await?;
        trust
            .create_trusted(
                TrustedCluster {
                    name: "root".into(),
                    root_proxy_addr: root.addr.clone(),
                    tunnel_addr: "127.0.0.1:1".into(),
                    enabled: true,
                    role_map: Default::default(),
                    root_trust: initial.clone().into_signed(),
                    root_recovery_ca_pem: root.ca.recovery_anchor().await?,
                    created_at: SystemTime::now(),
                },
                audit,
                AuditIntent::new(
                    AuditEvent::new("trusted_cluster.created")
                        .for_operation("offline-root-enrollment", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await?;
        let issuer: Arc<dyn Issuer> = ca.clone();
        refresh_root_trust(&trust, &issuer, "leaf", "root").await?;
        let saved = pw_test_support::required(trust.get_trusted("root").await?, "enrolled root")?;

        root.ca
            .prepare_rotation(pw_ca::CaType::Tls, "root-offline", "test", Vec::new())
            .await?;
        ca.prepare_rotation(pw_ca::CaType::Tls, "leaf-offline", "test", Vec::new())
            .await?;
        ca.commit_rotation(pw_ca::CaType::Tls, "leaf-offline", "test", Vec::new())
            .await?;
        let expiry = saved.live_trust(SystemTime::now())?.valid_until();
        tokio::time::sleep(expiry.duration_since(SystemTime::now())? + Duration::from_millis(20))
            .await;
        root.ca
            .commit_rotation(pw_ca::CaType::Tls, "root-offline", "test", Vec::new())
            .await?;
        let cutoff = pw_test_support::required(
            ca.rotation_status(pw_ca::CaType::Tls)
                .await?
                .overlap_deadline,
            "leaf cutoff",
        )?
        .max(pw_test_support::required(
            root.ca
                .rotation_status(pw_ca::CaType::Tls)
                .await?
                .overlap_deadline,
            "root cutoff",
        )?);
        tokio::time::sleep(cutoff.duration_since(SystemTime::now())? + Duration::from_millis(20))
            .await;
        assert_eq!(
            root.ca.rotation_status(pw_ca::CaType::Tls).await?.phase,
            pw_ca::RotationPhase::Committed
        );
        assert_eq!(
            ca.rotation_status(pw_ca::CaType::Tls).await?.phase,
            pw_ca::RotationPhase::Committed
        );
        assert!(saved.live_trust(SystemTime::now()).is_err());
        let remote =
            pw_test_support::required(root.trust.get_remote("leaf").await?, "enrolled leaf")?;
        assert!(remote.live_trust(SystemTime::now()).is_err());

        let peer = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: "test".into(),
                name: "leaf".into(),
                dns_names: Vec::new(),
                ttl: Duration::from_secs(60),
                checks: Vec::new(),
            })
            .await?;
        let retired_only = pw_authclient::RecoveryClient::new(
            &root.addr,
            pw_test_support::required(initial.public_keys().first(), "retired root")?,
            &peer.cert_pem,
            &peer.key_pem,
            "root",
        )?;
        assert!(retired_only.trust_view(pw_ca::CaType::Tls).await.is_err());
        refresh_root_trust(&trust, &issuer, "leaf", "root").await?;
        let recovered =
            pw_test_support::required(trust.get_trusted("root").await?, "recovered root")?;
        let recovered_view = recovered.live_trust(SystemTime::now())?;
        assert_eq!(recovered_view.generation(), 2);
        assert_eq!(recovered.root_recovery_ca_pem, saved.root_recovery_ca_pem);
        assert!(!recovered_view
            .public_keys()
            .iter()
            .any(|key| initial.public_keys().contains(key)));
        let peer =
            pw_test_support::required(root.trust.get_remote("leaf").await?, "recovered leaf")?;
        assert_eq!(peer.live_trust(SystemTime::now())?.generation(), 2);
        root.close().await?;
        Ok(())
    }

    #[tokio::test]
    async fn trusted_role_map_revision_replaces_pending_tls_dial(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        use tokio::io::AsyncReadExt;
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let ca: Arc<dyn Issuer> = Arc::new(
            CertAuthority::load_or_init(
                "leaf",
                Encryptor::from_master(b"leaf-revision-test")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let roles = BackendRoleStore::new(backend.clone(), audit.clone(), Vec::new()).await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let root = RecoveryRoot::start(ca.as_ref(), pw_ca::RotationPolicy::default()).await?;
        let root_trust = root.ca.trust_view(pw_ca::CaType::Tls).await?.into_signed();
        let root_recovery_ca_pem = root.ca.recovery_anchor().await?;
        let mut trusted = TrustedCluster {
            name: "root".into(),
            root_proxy_addr: root.addr.clone(),
            tunnel_addr: listener.local_addr()?.to_string(),
            enabled: true,
            role_map: Default::default(),
            root_trust,
            root_recovery_ca_pem,
            created_at: SystemTime::now(),
        };
        let trust = Arc::new(TrustStore::new(backend.clone()));
        trust
            .create_trusted(
                trusted.clone(),
                audit.clone(),
                AuditIntent::new(
                    AuditEvent::new("trusted_cluster.created").for_operation("dial-root", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await?;
        let tunnels = LeafTunnels {
            ca,
            enforcement: pw_proxy::Enforcement {
                backend: Some(backend.clone()),
                checker: Some(roles.checker()),
                locks: Some(Arc::new(BackendLockStore::new(backend.clone()).await?)),
                audit: Some(audit.clone()),
                ..Default::default()
            },
            roles,
            app_ttl: REISSUE_TTL,
            user_connections: Arc::new(pw_app::ConnLimiter::new(DEFAULT_MAX_USER_CONNECTIONS)),
            trust,
            pool: Arc::new(RelayPool::new()),
            backend: backend.clone(),
            cluster: "leaf".into(),
            health: LeafHealth::default(),
        };
        let shutdown = CancellationToken::new();
        let mut manager = AbortOnDropHandle::new(tokio::spawn({
            let shutdown = shutdown.clone();
            let tunnels = Arc::new(tunnels);
            async move { tunnels.run(shutdown).await }
        }));
        let (mut old, _) = tokio::select! {
            result = &mut manager => return Err(Error::internal(format!("leaf manager ended before initial dial: {result:?}")).into()),
            result = tokio::time::timeout(Duration::from_secs(3), listener.accept()) => {
                result.map_err(|_| Error::unavailable("initial leaf TLS dial did not start"))??
            }
        };
        let mut hello = [0; 1];
        tokio::time::timeout(Duration::from_secs(1), old.read_exact(&mut hello)).await??;
        // The root intentionally withholds its TLS response. Only a trust-generation change,
        // not handshake completion or a disconnected peer, can release this old dial.
        let key = format!("{TRUSTED_PREFIX}{}", trusted.name);
        let item = backend.get(&key).await?;
        trusted = serde_json::from_slice(&item.value)?;
        trusted.role_map = parse_role_map("*=viewer");
        audit
            .commit(
                AuditIntent::new(
                    AuditEvent::new("trusted_cluster.updated")
                        .for_operation("edit-root-map", "commit"),
                    Vec::new(),
                    None,
                ),
                pw_backend::Batch {
                    operation_id: "edit-root-map".into(),
                    checks: vec![Condition::Revision {
                        key: key.clone(),
                        revision: item.revision,
                    }],
                    writes: vec![pw_backend::Mutation::Put(Item::new(
                        key,
                        serde_json::to_vec(&trusted)?,
                    ))],
                },
            )
            .await?;
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::io::copy(&mut old, &mut tokio::io::sink()),
        )
        .await??;
        let (mut replacement, _) = tokio::select! {
            result = &mut manager => return Err(Error::internal(format!("leaf manager ended before replacement dial: {result:?}")).into()),
            result = tokio::time::timeout(Duration::from_secs(3), listener.accept()) => {
                result.map_err(|_| Error::unavailable("replacement leaf TLS dial did not start"))??
            }
        };
        tokio::time::timeout(Duration::from_secs(1), replacement.read_exact(&mut hello)).await??;
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(1), manager).await???;
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::io::copy(&mut replacement, &mut tokio::io::sink()),
        )
        .await??;
        root.close().await?;
        Ok(())
    }

    #[test]
    fn split_host_port_parses() {
        assert_eq!(
            split_host_port("root.example.com:443"),
            ("root.example.com", Some("443"))
        );
        assert_eq!(
            split_host_port("root.example.com"),
            ("root.example.com", None)
        );
    }

    #[test]
    fn parse_role_map_handles_multiple_entries() {
        let rm = parse_role_map("admin=readonly,auditor;dev=viewer");
        assert_eq!(rm.0.len(), 2);
        assert_eq!(rm.0[0].remote, "admin");
        assert_eq!(
            rm.0[0].local,
            vec!["readonly".to_string(), "auditor".to_string()]
        );
        assert_eq!(rm.0[1].remote, "dev");
        assert_eq!(rm.0[1].local, vec!["viewer".to_string()]);
        // Empty input yields an empty map; malformed entries are skipped.
        assert!(parse_role_map("").0.is_empty());
        assert!(parse_role_map("noequals").0.is_empty());
    }

    #[test]
    fn build_client_config_requires_root_ca() {
        // No root host CA -> refuse (cannot verify the root proxy).
        let err = build_client_config(&[], "x", "y");
        assert!(matches!(err, Err(Error::BadParameter(_))));
    }
}

#[cfg(test)]
mod admission_tests;

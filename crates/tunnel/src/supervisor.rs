//! Unified relay bootstrap, renewal, tunnel, heartbeat, and shutdown ownership.

use crate::connection::{
    validate_desired_state, EndpointResolver, RelayConnectionManager, RelayDialDeadlines,
    RelayEndpointDialer,
};
use crate::health::{InventoryHeartbeat, RelayHealthAdapter, RelayHeartbeatObserver, RelayState};
use crate::identity::{
    RelayBootstrapConfig, RelayBootstrapExit, RelayBootstrapSupervisor, RelayIdentityClient,
    RelayIdentityExit, RelayIdentityPublisher, RelayIdentityStore, RelayIdentitySupervisor,
};
use pw_authclient::ClientTimeouts;
use pw_errs::{Error, Result};
use pw_lifecycle::FailureClass;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct RelaySupervisorConfig {
    pub node_name: String,
    pub endpoints: Vec<String>,
    pub bootstrap_timeouts: ClientTimeouts,
    pub dial_deadlines: RelayDialDeadlines,
    pub renewal_margin: Duration,
    /// On a requested maintenance rollout, renew the restored identity using its own credential.
    pub renew_on_restore: bool,
    pub heartbeat_lease: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelaySupervisorExit {
    Shutdown,
    Terminal(FailureClass),
}

enum RelayBootstrapSource {
    Token(String),
    Context(pw_join::JoinCtx),
    KubernetesFile(std::path::PathBuf),
}
pub struct RelaySupervisor {
    config: RelaySupervisorConfig,
    store: RelayIdentityStore,
    identity_client: RelayIdentityClient,
    resolver: Arc<dyn EndpointResolver>,
    dialer: Arc<dyn RelayEndpointDialer>,
    heartbeat: Arc<dyn InventoryHeartbeat>,
    health: Arc<RelayHealthAdapter>,
}

impl RelaySupervisor {
    pub fn new(
        config: RelaySupervisorConfig,
        store: RelayIdentityStore,
        identity_client: RelayIdentityClient,
        resolver: Arc<dyn EndpointResolver>,
        dialer: Arc<dyn RelayEndpointDialer>,
        heartbeat: Arc<dyn InventoryHeartbeat>,
        health: Arc<RelayHealthAdapter>,
    ) -> Result<Self> {
        RelayBootstrapSupervisor::new(RelayBootstrapConfig {
            node_name: config.node_name.clone(),
            timeouts: config.bootstrap_timeouts,
        })?;
        validate_desired_state(&config.endpoints, config.dial_deadlines)?;
        if config.renewal_margin.is_zero() || config.heartbeat_lease.is_zero() {
            return Err(Error::bad_parameter(
                "relay renewal margin and heartbeat lease must be positive",
            ));
        }
        Ok(Self {
            config,
            store,
            identity_client,
            resolver,
            dialer,
            heartbeat,
            health,
        })
    }

    pub fn health(&self) -> &Arc<RelayHealthAdapter> {
        &self.health
    }

    pub async fn run(
        &self,
        join_token: &str,
        shutdown: CancellationToken,
    ) -> Result<RelaySupervisorExit> {
        let result = self
            .run_inner(RelayBootstrapSource::Token(join_token.to_owned()), shutdown)
            .await;
        if result.is_err() {
            self.health.transition(RelayState::Terminal)?;
        }
        result
    }

    /// Run with a typed bootstrap join request. The request is not retained
    /// after bootstrap and is never written to the identity store.
    pub async fn run_join(
        &self,
        ctx: pw_join::JoinCtx,
        shutdown: CancellationToken,
    ) -> Result<RelaySupervisorExit> {
        let result = self.run_inner(RelayBootstrapSource::Context(ctx), shutdown).await;
        if result.is_err() {
            self.health.transition(RelayState::Terminal)?;
        }
        result
    }
    pub async fn run_kubernetes_file(
        &self,
        path: std::path::PathBuf,
        shutdown: CancellationToken,
    ) -> Result<RelaySupervisorExit> {
        let result = self
            .run_inner(RelayBootstrapSource::KubernetesFile(path), shutdown)
            .await;
        if result.is_err() {
            self.health.transition(RelayState::Terminal)?;
        }
        result
    }

    async fn run_inner(
        &self,
        source: RelayBootstrapSource,
        shutdown: CancellationToken,
    ) -> Result<RelaySupervisorExit> {

        self.health.transition(RelayState::Bootstrapping)?;
        let stored = self.store.load()?;
        let renew_on_restore = stored.is_some() && self.config.renew_on_restore;
        let initial = match stored {
            Some(identity) => {
                match self
                    .identity_client
                    .restore(identity, &self.config.node_name, shutdown.child_token())
                    .await?
                {
                    RelayBootstrapExit::Ready(identity) => {
                        self.store.save(&identity)?;
                        identity
                    }
                    RelayBootstrapExit::Shutdown => {
                        self.health.transition(RelayState::Stopping)?;
                        return Ok(RelaySupervisorExit::Shutdown);
                    }
                    RelayBootstrapExit::Terminal(class) => {
                        self.health.transition(RelayState::Terminal)?;
                        return Ok(RelaySupervisorExit::Terminal(class));
                    }
                }
            }
            None => {
                self.health.transition(RelayState::Joining)?;
                let bootstrap = RelayBootstrapSupervisor::new(RelayBootstrapConfig {
                    node_name: self.config.node_name.clone(),
                    timeouts: self.config.bootstrap_timeouts,
                })?;
                let result = match &source {
                    RelayBootstrapSource::Context(ctx) => {
                        bootstrap
                            .run_join(
                                self.identity_client.clone(),
                                &self.store,
                                ctx.clone(),
                                shutdown.child_token(),
                            )
                            .await?
                    }
                    RelayBootstrapSource::KubernetesFile(path) => {
                        bootstrap
                            .run_kubernetes_file(
                                self.identity_client.clone(),
                                &self.store,
                                path.clone(),
                                shutdown.child_token(),
                            )
                            .await?
                    }
                    RelayBootstrapSource::Token(token) => {
                        bootstrap
                            .run(
                                self.identity_client.clone(),
                                &self.store,
                                token,
                                shutdown.child_token(),
                            )
                            .await?
                    }
                };
                match result {
                    RelayBootstrapExit::Ready(identity) => identity,
                    RelayBootstrapExit::Shutdown => {
                        self.health.transition(RelayState::Stopping)?;
                        return Ok(RelaySupervisorExit::Shutdown);
                    }
                    RelayBootstrapExit::Terminal(class) => {
                        self.health.transition(RelayState::Terminal)?;
                        return Ok(RelaySupervisorExit::Terminal(class));
                    }
                }
            }
        };

        let identities = Arc::new(RelayIdentityPublisher::new(initial));
        if renew_on_restore {
            identities.renew_after_restore();
        }
        let renewal = RelayIdentitySupervisor::new(
            self.config.node_name.clone(),
            self.config.renewal_margin,
            self.store.clone(),
            identities.clone(),
        )?;
        let connections = RelayConnectionManager::new(
            self.config.endpoints.clone(),
            self.config.dial_deadlines,
            identities.clone(),
        )?;
        let observer = Arc::new(RelayHeartbeatObserver::new(
            self.health.clone(),
            self.heartbeat.clone(),
        ));
        let workers_shutdown = shutdown.child_token();
        let renewal_shutdown = workers_shutdown.child_token();
        let connection_shutdown = workers_shutdown.child_token();
        let heartbeat_shutdown = workers_shutdown.child_token();
        let identity_client = self.identity_client.clone();
        let resolver = self.resolver.clone();
        let dialer = self.dialer.clone();
        let identity_health = self.health.clone();
        let mut workers = tokio::task::JoinSet::new();
        let mut names = std::collections::HashMap::new();
        let task = workers.spawn(async move {
            let result = renewal
                .run(identity_client, renewal_shutdown.clone(), identity_health)
                .await;
            match result {
                Ok(RelayIdentityExit::Shutdown) => {
                    normal_shutdown(Ok(()), renewal_shutdown.is_cancelled())
                }
                Ok(RelayIdentityExit::Expired) => Ok(RelaySupervisorExit::Terminal(
                    FailureClass::PermanentIdentity(pw_lifecycle::IdentityFailure::Expired),
                )),
                Ok(RelayIdentityExit::Terminal(class)) => Ok(RelaySupervisorExit::Terminal(class)),
                Err(error) => Err(error),
            }
        });
        names.insert(task.id(), "relay identity renewal");
        let task = workers.spawn(async move {
            let result = connections
                .run_with_observer(resolver, dialer, observer, connection_shutdown.clone())
                .await;
            normal_shutdown(result, connection_shutdown.is_cancelled())
        });
        names.insert(task.id(), "relay endpoint connections");
        let heartbeat = self.heartbeat.clone();
        let health = self.health.clone();
        let interval = (self.config.heartbeat_lease / 2).max(Duration::from_millis(1));
        let task = workers.spawn(async move {
            let result = periodic_heartbeat(
                heartbeat,
                health,
                identities,
                interval,
                heartbeat_shutdown.clone(),
            )
            .await;
            normal_shutdown(result, heartbeat_shutdown.is_cancelled())
        });
        names.insert(task.id(), "relay inventory heartbeat");

        let mut exit = Ok(RelaySupervisorExit::Shutdown);
        let mut deadline = None;
        while !workers.is_empty() {
            let joined = if let Some(deadline) = deadline {
                match tokio::time::timeout_at(deadline, workers.join_next_with_id()).await {
                    Ok(result) => result,
                    Err(_) => {
                        let mut pending = names.values().copied().collect::<Vec<_>>();
                        pending.sort_unstable();
                        let error = Error::internal(format!(
                            "relay shutdown deadline exceeded: {}",
                            pending.join(", ")
                        ));
                        tracing::error!(%error, "relay cleanup failed");
                        if matches!(exit, Ok(RelaySupervisorExit::Shutdown)) {
                            exit = Err(error);
                        }
                        if let Err(error) = self.health.transition(RelayState::Terminal) {
                            tracing::error!(%error, "relay terminal health publication failed");
                        }
                        workers.abort_all();
                        while let Some(result) = workers.join_next().await {
                            if let Err(error) = result {
                                if !error.is_cancelled() {
                                    tracing::error!("relay worker panicked during forced shutdown");
                                }
                            }
                        }
                        break;
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    result = workers.join_next_with_id() => result,
                    _ = shutdown.cancelled() => {
                        if let Err(error) = self.health.transition(RelayState::Stopping) {
                            exit = Err(error);
                        }
                        workers_shutdown.cancel();
                        deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
                        continue;
                    }
                }
            };
            let Some(joined) = joined else { break };
            let (id, result) = match joined {
                Ok((id, result)) => (id, result),
                Err(error) => (
                    error.id(),
                    Err(Error::internal(if error.is_panic() {
                        "owned relay worker panicked"
                    } else {
                        "owned relay worker was aborted unexpectedly"
                    })),
                ),
            };
            let name = names.remove(&id).unwrap_or("untracked relay worker");
            match result {
                Ok(RelaySupervisorExit::Shutdown) => {}
                Ok(RelaySupervisorExit::Terminal(class)) => {
                    tracing::error!(owner = name, ?class, "relay identity became terminal");
                    if matches!(exit, Ok(RelaySupervisorExit::Shutdown)) {
                        exit = Ok(RelaySupervisorExit::Terminal(class));
                    }
                }
                Err(error) => {
                    let error = Error::internal(format!("owned task {name} failed: {error}"));
                    tracing::error!(%error, "relay worker failed");
                    if matches!(exit, Ok(RelaySupervisorExit::Shutdown)) {
                        exit = Err(error);
                    }
                }
            }
            let state = if matches!(exit, Ok(RelaySupervisorExit::Shutdown)) {
                RelayState::Stopping
            } else {
                RelayState::Terminal
            };
            if let Err(error) = self.health.transition(state) {
                tracing::error!(%error, "relay health publication failed");
                if matches!(exit, Ok(RelaySupervisorExit::Shutdown)) {
                    exit = Err(error);
                }
            }
            workers_shutdown.cancel();
            deadline.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(30));
        }
        exit
    }
}

async fn periodic_heartbeat(
    heartbeat: Arc<dyn InventoryHeartbeat>,
    health: Arc<RelayHealthAdapter>,
    identities: Arc<RelayIdentityPublisher>,
    interval: Duration,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut delay = interval;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
        if health.snapshot(Instant::now())?.connected_endpoints == 0 {
            continue;
        }
        let identity = identities.load();
        let remaining = identity
            .not_after()?
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        if remaining.is_zero() {
            health.heartbeat_failed()?;
            return Err(Error::access_denied("relay heartbeat credential expired"));
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(remaining) => Err(Error::access_denied("relay heartbeat credential expired")),
            result = tokio::time::timeout(interval, heartbeat.heartbeat(identity)) => {
                result.unwrap_or_else(|_| Err(Error::unavailable("relay heartbeat deadline exceeded")))
            }
        };
        match result {
            Ok(()) => {
                health.heartbeat_succeeded(Instant::now())?;
                delay = interval;
            }
            Err(Error::Unavailable(_) | Error::HistoryUnavailable(_)) => {
                health.heartbeat_failed()?;
                delay = interval.min(Duration::from_secs(1));
            }
            Err(error) => {
                health.heartbeat_failed()?;
                return Err(error);
            }
        }
    }
}

fn normal_shutdown(result: Result<()>, cancelled: bool) -> Result<RelaySupervisorExit> {
    result?;
    if cancelled {
        Ok(RelaySupervisorExit::Shutdown)
    } else {
        Err(Error::internal(
            "owned relay worker returned before cancellation",
        ))
    }
}

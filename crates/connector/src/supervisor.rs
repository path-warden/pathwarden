//! Connector credential lifecycle ownership.

use crate::applications::{
    run_application_slots, ApplicationSlot, ApplicationSupervisorExit, ApplicationTarget,
};
use crate::forward::{run_forward_listeners, ForwardTarget};
use crate::identity::IdentityClient;
use crate::{CredentialStore, Credentials};
use arc_swap::ArcSwap;
use pw_errs::{Error, Result};
use pw_lifecycle::{
    ConnectionState, CredentialState, FailureClass, IdentityFailure, LifecycleStatus,
    ReadinessReason, RetryPolicy,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Bot-renewal scheduling policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenewalPolicy {
    interval: Duration,
    before_expiry: Duration,
}

impl RenewalPolicy {
    pub fn new(interval: Duration, before_expiry: Duration) -> Result<Self> {
        if interval.is_zero() {
            return Err(Error::bad_parameter(
                "renewal interval must be greater than zero",
            ));
        }
        Ok(Self {
            interval,
            before_expiry,
        })
    }

    pub const fn interval(self) -> Duration {
        self.interval
    }

    pub const fn before_expiry(self) -> Duration {
        self.before_expiry
    }

    /// Choose the earlier of the configured interval and the expiry safety boundary.
    pub fn next_renewal(self, now: SystemTime, not_after: SystemTime) -> SystemTime {
        let configured = now.checked_add(self.interval).unwrap_or(not_after);
        let expiry_boundary = not_after
            .checked_sub(self.before_expiry)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        configured.min(expiry_boundary).max(now)
    }
}

/// One required local-forward binding resolved by connector configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardBinding {
    pub application: String,
    pub listen_addr: String,
    pub proxy_addr: String,
    pub proxy_sni: String,
}

/// Static connector configuration owned by the credential supervisor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialSupervisorConfig {
    pub bot_name: String,
    pub applications: Vec<ApplicationTarget>,
    pub forwards: Vec<ForwardBinding>,
    pub renewal: RenewalPolicy,
    pub resilient_sessions: bool,
    pub exit_after_initialization: bool,
}

/// Credential operation named in a terminal supervisor outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    BotRenewal,
    ApplicationIssuance,
    CredentialPublication,
    ForwardListener,
}

/// Observable terminal outcome from the bot credential state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorExit {
    Shutdown,
    RetryExhausted {
        operation: Operation,
        attempts: u8,
    },
    PermanentFailure {
        operation: Operation,
        failure: FailureClass,
    },
}

/// Classified renewal failure produced by the authentication protocol adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenewalFailure {
    class: FailureClass,
}

impl RenewalFailure {
    pub const fn new(class: FailureClass) -> Self {
        Self { class }
    }

    pub const fn class(self) -> FailureClass {
        self.class
    }
}

/// Atomic, immutable credential snapshots for concurrent application workers.
#[derive(Clone)]
pub struct CredentialPublisher {
    current: Arc<ArcSwap<Credentials>>,
    generation: Arc<tokio::sync::RwLock<()>>,
}

impl CredentialPublisher {
    pub fn new(initial: Credentials) -> Self {
        Self {
            current: Arc::new(ArcSwap::from_pointee(initial)),
            generation: Arc::new(tokio::sync::RwLock::new(())),
        }
    }

    pub fn load(&self) -> Arc<Credentials> {
        self.current.load_full()
    }

    /// Pin the published source through an application's issuance and durable publication.
    pub(super) async fn pin_generation(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.generation.read().await
    }

    fn publish(&self, replacement: Credentials) {
        self.current.store(Arc::new(replacement));
    }

    /// Refresh the finite TLS trust snapshot through the independently enrolled recovery path.
    pub(crate) async fn refresh_trust(
        &self,
        proxy_addr: &str,
        store: &CredentialStore,
    ) -> Result<(pw_ca::TrustView, SystemTime)> {
        let _writer = self.generation.write().await;
        let current = self.load();
        let identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&current.cert_pem)?)?;
        let started = SystemTime::now();
        let remaining = identity
            .not_after
            .duration_since(started)
            .map_err(|_| Error::unauthenticated("trust refresh source expired"))?;
        let observed = std::sync::Mutex::new(started);
        let check_source = || -> Result<()> {
            let mut observed = observed
                .lock()
                .map_err(|_| Error::unavailable("trust refresh clock unavailable"))?;
            let now = SystemTime::now();
            if now < *observed || now >= identity.not_after {
                return Err(Error::unauthenticated(
                    "trust refresh source expired or clock moved backward",
                ));
            }
            *observed = now;
            Ok(())
        };
        let refresh = async {
            let recovery = current
                .trust
                .recovery_client(proxy_addr, &identity.cluster)?;
            let view = recovery.trust_view(pw_ca::CaType::Tls).await?;
            let mut updated = current.trust.clone();
            updated.install_view(view.clone())?;
            let replacement = Credentials {
                cert_pem: current.cert_pem.clone(),
                key_pem: current.key_pem.clone(),
                trust: updated,
                token_hash: current.token_hash.clone(),
            };
            check_source()?;
            verify_credential_issuer(&replacement.cert_pem, &view, SystemTime::now())?;
            recovery.acknowledge(&view).await?;
            check_source()?;
            view.check(SystemTime::now())?;
            store.save(&replacement)?;
            check_source()?;
            self.publish(replacement);
            Ok::<_, Error>((view, identity.not_after))
        };
        tokio::pin!(refresh);
        let expiry = tokio::time::sleep(remaining);
        tokio::pin!(expiry);
        let mut clock = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                biased;
                _ = &mut expiry => return Err(Error::unauthenticated("trust refresh source expired")),
                _ = clock.tick() => check_source()?,
                result = &mut refresh => return result,
            }
        }
    }
}

/// Cloneable publisher for the latest secret-free lifecycle snapshot.
#[derive(Clone)]
pub struct HealthPublisher {
    sender: watch::Sender<LifecycleStatus>,
}

impl HealthPublisher {
    pub fn channel(initial: LifecycleStatus) -> (Self, watch::Receiver<LifecycleStatus>) {
        let (sender, receiver) = watch::channel(initial);
        (Self { sender }, receiver)
    }

    pub fn publish(&self, status: LifecycleStatus) {
        self.sender.send_replace(status);
    }
}

/// Single owner of connector bot renewal, validation, publication, retry, and cancellation.
pub struct CredentialSupervisor {
    config: CredentialSupervisorConfig,
    store: CredentialStore,
    credentials: CredentialPublisher,
    health: HealthPublisher,
}

impl CredentialSupervisor {
    pub fn new(
        config: CredentialSupervisorConfig,
        store: CredentialStore,
        credentials: CredentialPublisher,
        health: HealthPublisher,
    ) -> Self {
        Self {
            config,
            store,
            credentials,
            health,
        }
    }

    /// Run bot renewal, application issuance, and every required listener under one cancellation
    /// tree. The external health publisher is updated only with aggregate, secret-free readiness.
    pub async fn run(
        self,
        identity: IdentityClient,
        shutdown: CancellationToken,
    ) -> Result<SupervisorExit> {
        let child_shutdown = shutdown.child_token();
        let config = self.config.clone();
        let credentials = self.credentials.clone();
        let external_health = self.health.clone();
        if let Err(error) = validate_restored_bot_credentials(
            &credentials.load(),
            &config.bot_name,
            SystemTime::now(),
        ) {
            publish_terminal_health(&external_health);
            return Err(error);
        }

        let mut slots_by_name = BTreeMap::new();
        for application in &config.applications {
            if slots_by_name
                .insert(
                    application.name.clone(),
                    ApplicationSlot::new(application.clone()),
                )
                .is_some()
            {
                return Err(Error::bad_parameter(format!(
                    "duplicate application {}",
                    application.name
                )));
            }
        }
        let slots: Vec<_> = slots_by_name.values().cloned().collect();
        let mut forwards = Vec::with_capacity(config.forwards.len());
        for binding in &config.forwards {
            let application = slots_by_name.get(&binding.application).ok_or_else(|| {
                Error::bad_parameter(format!(
                    "forward references unknown application {}",
                    binding.application
                ))
            })?;
            forwards.push(ForwardTarget {
                listen_addr: binding.listen_addr.clone(),
                proxy_addr: binding.proxy_addr.clone(),
                proxy_sni: binding.proxy_sni.clone(),
                application: application.clone(),
            });
        }
        let bot_initial = LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Valid,
            ReadinessReason::Starting,
        );
        let (bot_health, bot_status) = HealthPublisher::channel(bot_initial);
        let (recovery_health, recovery_status) = HealthPublisher::channel(bot_initial);
        let recovery_status_for_worker = recovery_health.clone();
        let recovery_store = self.store.clone();
        let bot = Self::new(config.clone(), self.store, credentials.clone(), bot_health);
        let bot_identity = identity.clone();
        let bot_shutdown = child_shutdown.clone();
        let mut workers = tokio::task::JoinSet::new();
        let mut names = std::collections::HashMap::new();
        let mut trust_retry = RetryPolicy::connector_bot().schedule();
        let mut trust_attempts = 0_u8;
        let initial_authority = loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    publish_shutting_down(&external_health);
                    return Ok(SupervisorExit::Shutdown);
                }
                result = credentials.refresh_trust(identity.proxy_addr(), &recovery_store) => {
                    match result {
                        Ok(authority) => {
                            recovery_health.publish(LifecycleStatus::new(
                                ConnectionState::Connected,
                                CredentialState::Valid,
                                ReadinessReason::Ready,
                            ));
                            break authority;
                        }
                        Err(error) => {
                            let class = FailureClass::from_error(error);
                            if !class.is_retryable() {
                                publish_terminal_health(&external_health);
                                return Ok(SupervisorExit::PermanentFailure {
                                    operation: Operation::CredentialPublication,
                                    failure: class,
                                });
                            }
                            let Some(delay) = trust_retry.next_delay(class, 0) else {
                                publish_terminal_health(&external_health);
                                return Ok(SupervisorExit::RetryExhausted {
                                    operation: Operation::CredentialPublication,
                                    attempts: trust_attempts,
                                });
                            };
                            trust_attempts = trust_attempts.saturating_add(1);
                            let retrying = LifecycleStatus::new(
                                ConnectionState::Authenticating,
                                CredentialState::Renewing,
                                ReadinessReason::Retrying,
                            ).with_recovery(u64::from(trust_attempts), Some(delay));
                            recovery_health.publish(retrying);
                            external_health.publish(retrying);
                            tokio::select! {
                                biased;
                                _ = shutdown.cancelled() => {
                                    publish_shutting_down(&external_health);
                                    return Ok(SupervisorExit::Shutdown);
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                        }
                    }
                }
            }
        };
        let initial_delay = trust_refresh_delay(&initial_authority);
        let (authority_tx, authority_status) = watch::channel(Some(initial_authority));
        let task = workers.spawn(async move {
            let result = bot
                .run_with_clock(
                    bot_shutdown.clone(),
                    move |current| {
                        let identity = bot_identity.clone();
                        async move { identity.renew(current).await }
                    },
                    SystemTime::now,
                )
                .await;
            if matches!(result, Ok(SupervisorExit::Shutdown)) && !bot_shutdown.is_cancelled() {
                Err(Error::internal(
                    "bot supervisor returned before cancellation",
                ))
            } else {
                result
            }
        });
        names.insert(task.id(), "connector bot renewal");
        let recovery_credentials = credentials.clone();
        let recovery_identity = identity.clone();
        let recovery_shutdown = child_shutdown.clone();
        let task = workers.spawn(async move {
            let mut delay = initial_delay;
            let mut retry = RetryPolicy::connector_bot().schedule();
            let mut failures = 0_u8;
            loop {
                tokio::select! {
                    biased;
                    _ = recovery_shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                    _ = tokio::time::sleep(delay) => {}
                }
                let refreshed = tokio::select! {
                    biased;
                    _ = recovery_shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                    result = recovery_credentials.refresh_trust(
                        recovery_identity.proxy_addr(), &recovery_store,
                    ) => result,
                };
                match refreshed {
                    Ok(authority) => {
                        retry.reset();
                        failures = 0;
                        delay = trust_refresh_delay(&authority);
                        let _ = authority_tx.send_replace(Some(authority));
                        recovery_status_for_worker.publish(LifecycleStatus::new(
                            ConnectionState::Connected,
                            CredentialState::Valid,
                            ReadinessReason::Ready,
                        ));
                    }
                    Err(error) => {
                        let _ = authority_tx.send_replace(None);
                        let class = FailureClass::from_error(error);
                        if !class.is_retryable() {
                            publish_terminal_health(&recovery_status_for_worker);
                            return Ok(SupervisorExit::PermanentFailure {
                                operation: Operation::CredentialPublication,
                                failure: class,
                            });
                        }
                        let Some(next) = retry.next_delay(class, 0) else {
                            publish_terminal_health(&recovery_status_for_worker);
                            return Ok(SupervisorExit::RetryExhausted {
                                operation: Operation::CredentialPublication,
                                attempts: failures,
                            });
                        };
                        failures = failures.saturating_add(1);
                        delay = next;
                        recovery_status_for_worker.publish(
                            LifecycleStatus::new(
                                ConnectionState::Retrying,
                                CredentialState::Renewing,
                                ReadinessReason::Retrying,
                            )
                            .with_recovery(u64::from(failures), Some(delay)),
                        );
                    }
                }
            }
        });
        names.insert(task.id(), "connector finite trust refresh");

        let application_identity = identity.clone();
        let application_shutdown = child_shutdown.clone();
        let application_credentials = credentials.clone();
        let application_statuses = slots
            .iter()
            .map(ApplicationSlot::subscribe)
            .collect::<Vec<_>>();
        let resilient_sessions = config.resilient_sessions;
        let mut startup_bot_status = bot_status.clone();
        let task = workers.spawn(async move {
            // A fresh join may already be inside its renewal window. Do not start an
            // application journal on that generation while its replacement is pending.
            tokio::select! {
                biased;
                _ = application_shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                ready = startup_bot_status.wait_for(|status| status.is_ready()) => {
                    if ready.is_err() {
                        // The bot worker owns the terminal result.
                        return Ok(SupervisorExit::Shutdown);
                    }
                }
            }
            match run_application_slots(
                slots,
                application_credentials,
                resilient_sessions,
                application_shutdown.clone(),
                move |target, current| {
                    let identity = application_identity.clone();
                    async move { identity.issue_application(target, current).await }
                },
            )
            .await?
            {
                ApplicationSupervisorExit::Shutdown if application_shutdown.is_cancelled() => {
                    Ok(SupervisorExit::Shutdown)
                }
                ApplicationSupervisorExit::Shutdown => Err(Error::internal(
                    "application supervisor returned before cancellation",
                )),
                ApplicationSupervisorExit::Terminal { failure, .. } => {
                    Ok(SupervisorExit::PermanentFailure {
                        operation: Operation::ApplicationIssuance,
                        failure,
                    })
                }
            }
        });
        names.insert(task.id(), "connector application issuance");

        let forward_initial = LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Valid,
            ReadinessReason::Starting,
        );
        let (forward_health, forward_status) = HealthPublisher::channel(forward_initial);
        let forward_shutdown = child_shutdown.clone();
        let task = workers.spawn(async move {
            run_forward_listeners(
                forwards,
                credentials,
                forward_health,
                forward_shutdown.clone(),
            )
            .await?;
            if forward_shutdown.is_cancelled() {
                Ok(SupervisorExit::Shutdown)
            } else {
                Err(Error::internal(
                    "forward supervisor returned before cancellation",
                ))
            }
        });
        names.insert(task.id(), "connector forward listeners");
        let mut readiness_tick = tokio::time::interval(Duration::from_millis(25));
        let mut exit = Ok(SupervisorExit::Shutdown);
        let mut deadline = None;

        while !workers.is_empty() {
            let joined = if let Some(deadline) = deadline {
                match tokio::time::timeout_at(deadline, workers.join_next_with_id()).await {
                    Ok(result) => result,
                    Err(_) => {
                        let mut pending = names.values().copied().collect::<Vec<_>>();
                        pending.sort_unstable();
                        let error = Error::internal(format!(
                            "connector shutdown deadline exceeded: {}",
                            pending.join(", ")
                        ));
                        tracing::error!(%error, "connector cleanup failed");
                        if matches!(exit, Ok(SupervisorExit::Shutdown)) {
                            exit = Err(error);
                        }
                        publish_terminal_health(&external_health);
                        workers.abort_all();
                        while let Some(result) = workers.join_next().await {
                            if let Err(error) = result {
                                if !error.is_cancelled() {
                                    tracing::error!(
                                        "connector worker panicked during forced shutdown"
                                    );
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
                        publish_shutting_down(&external_health);
                        child_shutdown.cancel();
                        deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
                        continue;
                    }
                    _ = readiness_tick.tick() => {
                        let unavailable = std::iter::once(*bot_status.borrow())
                            .chain(std::iter::once(*recovery_status.borrow()))
                            .chain(application_statuses.iter().map(|status| *status.borrow()))
                            .chain(std::iter::once(*forward_status.borrow()))
                            .find(|status| !status.readiness_reason().is_ready());
                        if let Some(status) = unavailable {
                            external_health.publish(status);
                        } else if !authority_status.borrow().as_ref().is_some_and(|(view, expiry)| {
                            let now = SystemTime::now();
                            now < *expiry && view.check(now).is_ok()
                        }) {
                            external_health.publish(LifecycleStatus::new(
                                ConnectionState::Retrying,
                                CredentialState::Renewing,
                                ReadinessReason::StaleCredential,
                            ));
                        } else {
                            external_health.publish(LifecycleStatus::new(
                                ConnectionState::Connected,
                                CredentialState::Valid,
                                ReadinessReason::Ready,
                            ));
                            if config.exit_after_initialization {
                                publish_shutting_down(&external_health);
                                child_shutdown.cancel();
                                deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
                            }
                        }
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
                        "owned connector worker panicked"
                    } else {
                        "owned connector worker was aborted unexpectedly"
                    })),
                ),
            };
            let name = names.remove(&id).unwrap_or("untracked connector worker");
            match result {
                Ok(SupervisorExit::Shutdown) => {}
                Ok(outcome) => {
                    tracing::error!(owner = name, ?outcome, "connector identity became terminal");
                    if matches!(exit, Ok(SupervisorExit::Shutdown)) {
                        exit = Ok(outcome);
                    }
                }
                Err(error) => {
                    let error = Error::internal(format!("owned task {name} failed: {error}"));
                    tracing::error!(%error, "connector worker failed");
                    if matches!(exit, Ok(SupervisorExit::Shutdown)) {
                        exit = Err(error);
                    }
                }
            }
            if matches!(exit, Ok(SupervisorExit::Shutdown)) {
                publish_shutting_down(&external_health);
            } else {
                publish_terminal_health(&external_health);
            }
            child_shutdown.cancel();
            deadline.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(30));
        }
        exit
    }

    async fn run_with_clock<R, Fut, C>(
        self,
        shutdown: CancellationToken,
        mut renew: R,
        mut now: C,
    ) -> Result<SupervisorExit>
    where
        R: FnMut(Arc<Credentials>) -> Fut,
        Fut: Future<Output = std::result::Result<Credentials, RenewalFailure>>,
        C: FnMut() -> SystemTime,
    {
        let mut retry = RetryPolicy::connector_bot().schedule();
        let mut failures = 0_u64;

        loop {
            let current = self.credentials.load();
            let current_identity = source_bot_identity(&current, &self.config.bot_name, now())?;
            let current_time = now();
            if current_time >= current_identity.not_after {
                return Ok(expired_supervisor_exit(&self.health));
            }
            let renewal_at = self
                .config
                .renewal
                .next_renewal(current_time, current_identity.not_after);
            if renewal_at > current_time {
                self.health.publish(status_for(
                    ConnectionState::Connected,
                    CredentialState::Valid,
                    ReadinessReason::Ready,
                    failures,
                    None,
                    Some(current_time),
                    Some(current_identity.not_after),
                ));
            }
            let renewal_wait = renewal_at.duration_since(current_time).unwrap_or_default();
            let expiry_wait = current_identity
                .not_after
                .duration_since(current_time)
                .unwrap_or_default();
            let expires_at = tokio::time::Instant::now() + expiry_wait;
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                _ = tokio::time::sleep_until(expires_at) => {
                    return Ok(expired_supervisor_exit(&self.health));
                }
                _ = tokio::time::sleep(renewal_wait) => {}
            }

            self.health.publish(status_for(
                ConnectionState::Authenticating,
                CredentialState::Renewing,
                ReadinessReason::Retrying,
                failures,
                None,
                None,
                Some(current_identity.not_after),
            ));

            loop {
                if shutdown.is_cancelled() {
                    return Ok(SupervisorExit::Shutdown);
                }
                if now() >= current_identity.not_after {
                    return Ok(expired_supervisor_exit(&self.health));
                }
                let writer = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                    _ = tokio::time::sleep_until(expires_at) => {
                        return Ok(expired_supervisor_exit(&self.health));
                    }
                    writer = self.credentials.generation.write() => writer,
                };
                // Refresh and source renewal share one persistence/publication order.
                // Reload after the wait so renewal never reuses an expired cached trust view.
                let current = self.credentials.load();
                let candidate = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                    _ = tokio::time::sleep_until(expires_at) => {
                        return Ok(expired_supervisor_exit(&self.health));
                    }
                    result = async { renew(current.clone()).await } => result,
                };
                match candidate {
                    Ok(candidate) => {
                        let validation_time = now();
                        if validation_time >= current_identity.not_after {
                            return Ok(expired_supervisor_exit(&self.health));
                        }
                        if let Err(error) = validate_replacement(
                            &current,
                            &candidate,
                            &self.config.bot_name,
                            validation_time,
                        ) {
                            tracing::warn!("credential replacement rejected: {error}");
                            return Ok(SupervisorExit::PermanentFailure {
                                operation: Operation::BotRenewal,
                                failure: FailureClass::ProtocolViolation,
                            });
                        }
                        if let Err(error) = self.store.save(&candidate) {
                            tracing::error!("credential publication failed: {error}");
                            return Ok(SupervisorExit::PermanentFailure {
                                operation: Operation::CredentialPublication,
                                failure: FailureClass::PermanentConfiguration,
                            });
                        }
                        self.credentials.publish(candidate);
                        retry.reset();
                        failures = 0;
                        break;
                    }
                    Err(error) if !error.class().is_retryable() => {
                        return Ok(SupervisorExit::PermanentFailure {
                            operation: Operation::BotRenewal,
                            failure: error.class(),
                        });
                    }
                    Err(_) => {
                        drop(writer);
                        failures = failures.saturating_add(1);
                        // Bot delays are fixed even when Auth supplies Retry-After.
                        let Some(delay) = retry.next_delay(FailureClass::Transient, 0) else {
                            return Ok(SupervisorExit::RetryExhausted {
                                operation: Operation::BotRenewal,
                                attempts: u8::try_from(failures).unwrap_or(u8::MAX),
                            });
                        };
                        self.health.publish(status_for(
                            ConnectionState::Retrying,
                            CredentialState::Expiring,
                            ReadinessReason::Retrying,
                            failures,
                            Some(delay),
                            None,
                            Some(current_identity.not_after),
                        ));
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(SupervisorExit::Shutdown),
                            _ = tokio::time::sleep_until(expires_at) => {
                                return Ok(expired_supervisor_exit(&self.health));
                            }
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
        }
    }
}
fn expired_supervisor_exit(health: &HealthPublisher) -> SupervisorExit {
    health.publish(LifecycleStatus::new(
        ConnectionState::Stopped,
        CredentialState::Expired,
        ReadinessReason::StaleCredential,
    ));
    SupervisorExit::PermanentFailure {
        operation: Operation::BotRenewal,
        failure: FailureClass::PermanentIdentity(IdentityFailure::Expired),
    }
}

fn publish_terminal_health(health: &HealthPublisher) {
    health.publish(LifecycleStatus::new(
        ConnectionState::Stopped,
        CredentialState::Rejected,
        ReadinessReason::TerminalFailure,
    ));
}

fn publish_shutting_down(health: &HealthPublisher) {
    health.publish(LifecycleStatus::new(
        ConnectionState::Stopped,
        CredentialState::Valid,
        ReadinessReason::ShuttingDown,
    ));
}

fn trust_refresh_delay(authority: &(pw_ca::TrustView, SystemTime)) -> Duration {
    let deadline = authority.0.valid_until().min(authority.1);
    (deadline
        .duration_since(SystemTime::now())
        .unwrap_or_default()
        / 2)
    .min(Duration::from_secs(60))
}

/// Validate a startup credential before it is persisted or exposed to concurrent workers.
pub fn validate_initial_bot_credentials(
    credentials: &Credentials,
    bot_name: &str,
    now: SystemTime,
) -> Result<()> {
    validated_bot_identity(credentials, bot_name, now).map(|_| ())
}

/// Inspect a persisted source for recovery, without treating its cached view as live authority.
fn validate_restored_bot_credentials(
    credentials: &Credentials,
    bot_name: &str,
    now: SystemTime,
) -> Result<()> {
    pw_tls::validate_client_identity(&credentials.cert_pem, &credentials.key_pem)?;
    source_bot_identity(credentials, bot_name, now).map(|_| ())
}

fn status_for(
    connection: ConnectionState,
    credential: CredentialState,
    readiness: ReadinessReason,
    failures: u64,
    next_retry: Option<Duration>,
    last_authentication: Option<SystemTime>,
    expiry: Option<SystemTime>,
) -> LifecycleStatus {
    let now = SystemTime::now();
    LifecycleStatus::new(connection, credential, readiness)
        .with_recovery(failures, next_retry)
        .with_last_successful_authentication(last_authentication.and_then(unix_seconds))
        .with_certificate_time_to_expiry(expiry.map(|value| signed_seconds_between(now, value)))
}

fn unix_seconds(value: SystemTime) -> Option<u64> {
    value
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|value| value.as_secs())
}

fn signed_seconds_between(now: SystemTime, later: SystemTime) -> i64 {
    match later.duration_since(now) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn validated_bot_identity(
    credentials: &Credentials,
    bot_name: &str,
    now: SystemTime,
) -> Result<pw_identity::CertIdentity> {
    validate_credential_material(credentials)?;
    source_bot_identity(credentials, bot_name, now)
}

fn source_bot_identity(
    credentials: &Credentials,
    bot_name: &str,
    now: SystemTime,
) -> Result<pw_identity::CertIdentity> {
    let identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&credentials.cert_pem)?)?;
    if identity.is_expired(now) {
        return Err(Error::access_denied("bot credential is expired"));
    }
    if !identity.renewable || identity.bot_name.as_deref() != Some(bot_name) {
        return Err(Error::access_denied(
            "credential identity does not match configured bot",
        ));
    }
    if identity.bot_instance.is_none() || identity.generation.is_none() {
        return Err(Error::access_denied(
            "renewable bot credential lacks generation binding",
        ));
    }
    Ok(identity)
}

fn validate_replacement(
    current: &Credentials,
    replacement: &Credentials,
    bot_name: &str,
    now: SystemTime,
) -> Result<()> {
    if replacement.trust.recovery_anchor() != current.trust.recovery_anchor() {
        return Err(Error::access_denied("replacement recovery anchor changed"));
    }
    let current_identity = source_bot_identity(current, bot_name, now)?;
    let replacement_identity = validated_bot_identity(replacement, bot_name, now)?;
    if replacement_identity.bot_instance != current_identity.bot_instance {
        return Err(Error::access_denied("replacement bot instance changed"));
    }
    let expected_generation = current_identity
        .generation
        .and_then(|generation| generation.checked_add(1))
        .ok_or_else(|| Error::access_denied("invalid current credential generation"))?;
    if replacement_identity.generation != Some(expected_generation) {
        return Err(Error::access_denied(
            "replacement credential generation mismatch",
        ));
    }
    if replacement.token_hash != current.token_hash {
        return Err(Error::access_denied("replacement token binding changed"));
    }
    Ok(())
}

fn validate_credential_material(credentials: &Credentials) -> Result<()> {
    let leaf_der = pw_ca::pem_to_der(&credentials.cert_pem)?;
    let identity = pw_identity::parse_cert_der(&leaf_der)?;
    let view = credentials.trust_view(&identity.cluster, SystemTime::now())?;
    verify_credential_issuer(&credentials.cert_pem, &view, SystemTime::now())?;
    pw_tls::client_config(
        view.public_keys(),
        Some((&credentials.cert_pem, &credentials.key_pem)),
        &[],
    )?;
    Ok(())
}

fn verify_credential_issuer(
    cert_pem: &str,
    view: &pw_ca::TrustView,
    now: SystemTime,
) -> Result<()> {
    let leaf_der = pw_ca::pem_to_der(cert_pem)?;
    pw_identity::verify_certificate_der_at(&leaf_der, view.public_keys(), now)?;
    Ok(())
}

/// Terminal identity classes used by protocol adapters without inspecting error text.
pub const fn identity_failure(class: IdentityFailure) -> RenewalFailure {
    RenewalFailure::new(FailureClass::PermanentIdentity(class))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::{required, TestResult};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    fn temp_dir(tag: &str) -> TestResult<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())?;
        let dir = std::env::temp_dir().join(format!("pw-supervisor-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn cleanup(dir: &Path) -> TestResult {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn test_ca() -> TestResult<CertAuthority> {
        let backend = MemoryBackend::new();
        Ok(CertAuthority::load_or_init(
            "test",
            Encryptor::from_master(b"supervisor-test-key")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend)),
        )
        .await?)
    }

    async fn bot_credentials(
        ca: &CertAuthority,
        generation: u64,
        ttl: Duration,
    ) -> TestResult<Credentials> {
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: format!("supervisor-bot-generation-{generation}"),
                actor: "system".into(),
                expires: None,
                username: "bot".into(),
                checks: Vec::new(),
                roles: vec!["bot".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl,
                renewable: true,
                bot_name: Some("bot".into()),
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: Some("instance-1".into()),
                generation: Some(generation),
                mfa_verified: false,
                host_binding: None,
                route_to_database: None,
            })
            .await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: format!("supervisor-recovery-{generation}"),
                actor: "system".into(),
                name: "connector".into(),
                dns_names: Vec::new(),
                ttl: Duration::from_secs(3600),
                checks: Vec::new(),
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::new(
            ca.trust_view(CaType::Tls).await?,
            ca.recovery_anchor().await?,
            recovery.cert_pem,
            recovery.key_pem,
        )?;
        Ok(Credentials {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            trust,
            token_hash: "token-hash".into(),
        })
    }

    fn supervisor(
        dir: &Path,
        initial: Credentials,
        renewal: RenewalPolicy,
    ) -> (
        CredentialSupervisor,
        CredentialPublisher,
        watch::Receiver<LifecycleStatus>,
    ) {
        let credentials = CredentialPublisher::new(initial);
        let reader = credentials.clone();
        let initial_health = LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Valid,
            ReadinessReason::Starting,
        );
        let (health, receiver) = HealthPublisher::channel(initial_health);
        (
            CredentialSupervisor::new(
                CredentialSupervisorConfig {
                    bot_name: "bot".into(),
                    applications: Vec::new(),
                    forwards: Vec::new(),
                    renewal,
                    resilient_sessions: true,
                    exit_after_initialization: false,
                },
                CredentialStore::new(dir),
                credentials,
                health,
            ),
            reader,
            receiver,
        )
    }

    #[test]
    fn renewal_deadline_uses_stricter_interval_or_expiry_boundary() -> TestResult {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let expiry = now + Duration::from_secs(100);
        assert_eq!(
            RenewalPolicy::new(Duration::from_secs(20), Duration::from_secs(30))?
                .next_renewal(now, expiry),
            now + Duration::from_secs(20)
        );
        assert_eq!(
            RenewalPolicy::new(Duration::from_secs(200), Duration::from_secs(30))?
                .next_renewal(now, expiry),
            now + Duration::from_secs(70)
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn startup_does_not_admit_apps_on_a_due_generation() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(300)).await?;
        let now = initial.not_after()? - Duration::from_secs(299);
        let replacement = bot_credentials(&ca, 2, Duration::from_secs(3_600)).await?;
        let dir = temp_dir("startup-generation")?;
        let (owner, published, mut health) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(1800), Duration::from_secs(300))?,
        );
        let shutdown = CancellationToken::new();
        let renewed = tokio::sync::Notify::new();
        let worker = owner.run_with_clock(
            shutdown.clone(),
            |_| {
                let replacement = replacement.clone();
                let renewed = &renewed;
                async move {
                    renewed.notified().await;
                    Ok(replacement)
                }
            },
            || now,
        );
        tokio::pin!(worker);
        tokio::select! {
            biased;
            result = &mut worker => panic!("early renewal exit: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert!(
            !health.borrow().is_ready(),
            "generation 1 was advertised before renewal"
        );
        renewed.notify_one();
        tokio::select! {
            result = &mut worker => panic!("early renewal exit: {result:?}"),
            result = health.wait_for(|status| status.is_ready()) => { result?; }
        }
        assert_eq!(
            validated_bot_identity(&published.load(), "bot", now)?.generation,
            Some(2)
        );
        shutdown.cancel();
        assert_eq!(worker.await?, SupervisorExit::Shutdown);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_renewal_waits_for_app_issuance_but_not_its_backoff() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let dir = temp_dir("concurrent-generation")?;
        let (owner, credentials, _) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(300))?,
        );
        let slot = ApplicationSlot::new(ApplicationTarget {
            name: "app".into(),
            roles: vec!["app".into()],
            output_dir: dir.join("app"),
        });
        let started = Arc::new(tokio::sync::Notify::new());
        let finish = Arc::new(tokio::sync::Notify::new());
        let shutdown = CancellationToken::new();
        let apps = tokio::spawn(run_application_slots(
            vec![slot],
            credentials,
            true,
            shutdown.clone(),
            {
                let started = started.clone();
                let finish = finish.clone();
                move |_, _| {
                    let finish = finish.clone();
                    started.notify_one();
                    async move {
                        finish.notified().await;
                        Err(RenewalFailure::new(FailureClass::Transient))
                    }
                }
            },
        ));
        started.notified().await;
        let (renewing, mut attempts) = mpsc::unbounded_channel();
        let bot = tokio::spawn(owner.run_with_clock(
            shutdown.clone(),
            move |_| {
                let _ = renewing.send(());
                std::future::pending()
            },
            SystemTime::now,
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            matches!(attempts.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "renewal overlapped the application's source generation"
        );
        finish.notify_one();
        required(
            tokio::time::timeout(Duration::from_secs(1), attempts.recv()).await?,
            "renewal during two-second application backoff",
        )?;
        shutdown.cancel();
        assert_eq!(bot.await??, SupervisorExit::Shutdown);
        assert_eq!(apps.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_recovers_after_every_documented_retry_delay() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let replacement = bot_credentials(&ca, 2, Duration::from_secs(7_200)).await?;
        let now = initial.not_after()? - Duration::from_secs(3_000);
        let delays = [1_u64, 2, 4, 8, 16, 32, 60];

        for failures_before_success in 1..=delays.len() {
            let dir = temp_dir(&format!("recover-{failures_before_success}"))?;
            let renewal = RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(3_600))?;
            let (supervisor, published, mut health) = supervisor(&dir, initial.clone(), renewal);
            let shutdown = CancellationToken::new();
            let cancel = shutdown.clone();
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempt_count = attempts.clone();
            let candidate = replacement.clone();
            let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
            let task = tokio::spawn(async move {
                supervisor
                    .run_with_clock(
                        shutdown,
                        move |_| {
                            let attempt = attempt_count.fetch_add(1, Ordering::SeqCst) + 1;
                            let _sent = attempt_sender.send(());
                            let result = if attempt <= failures_before_success {
                                Err(RenewalFailure::new(FailureClass::Transient))
                            } else {
                                Ok(candidate.clone())
                            };
                            std::future::ready(result)
                        },
                        move || now,
                    )
                    .await
            });

            required(attempt_receiver.recv().await, "initial renewal attempt")?;
            for delay in delays.iter().take(failures_before_success) {
                tokio::task::yield_now().await;
                assert_eq!(
                    health.borrow().next_retry_in_millis(),
                    Some(delay.saturating_mul(1_000))
                );
                tokio::time::advance(Duration::from_secs(*delay)).await;
                required(attempt_receiver.recv().await, "scheduled renewal retry")?;
            }
            while published.load().cert_pem != replacement.cert_pem {
                health.changed().await?;
            }
            cancel.cancel();
            assert_eq!(task.await??, SupervisorExit::Shutdown);
            assert_eq!(attempts.load(Ordering::SeqCst), failures_before_success + 1);
            assert_eq!(published.load().cert_pem, replacement.cert_pem);
            cleanup(&dir)?;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_exits_after_all_seven_retries_fail() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let now = initial.not_after()? - Duration::from_secs(3_000);
        let dir = temp_dir("retry-exhausted")?;
        let (supervisor, _published, _health) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(3_600))?,
        );
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            supervisor
                .run_with_clock(
                    CancellationToken::new(),
                    move |_| {
                        let _sent = attempt_sender.send(());
                        std::future::ready(Err(RenewalFailure::new(FailureClass::RateLimited {
                            retry_after: Some(Duration::from_secs(60)),
                        })))
                    },
                    move || now,
                )
                .await
        });

        required(attempt_receiver.recv().await, "initial renewal attempt")?;
        let started = tokio::time::Instant::now();
        let mut elapsed = 0;
        for delay in [1_u64, 2, 4, 8, 16, 32, 60] {
            tokio::time::advance(Duration::from_secs(delay)).await;
            required(attempt_receiver.recv().await, "scheduled renewal retry")?;
            elapsed += delay;
            assert_eq!(started.elapsed(), Duration::from_secs(elapsed));
        }
        assert_eq!(
            task.await??,
            SupervisorExit::RetryExhausted {
                operation: Operation::BotRenewal,
                attempts: 8,
            }
        );
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn corrupt_replacement_is_rejected_without_replacing_current() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let mut corrupt = bot_credentials(&ca, 2, Duration::from_secs(3_600)).await?;
        corrupt.key_pem = "not a private key".into();
        let now = initial.not_after()? - Duration::from_secs(3_000);
        let dir = temp_dir("corrupt")?;
        let (supervisor, published, _health) = supervisor(
            &dir,
            initial.clone(),
            RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(3_600))?,
        );
        let exit = supervisor
            .run_with_clock(
                CancellationToken::new(),
                move |_| std::future::ready(Ok(corrupt.clone())),
                move || now,
            )
            .await?;
        assert_eq!(
            exit,
            SupervisorExit::PermanentFailure {
                operation: Operation::BotRenewal,
                failure: FailureClass::ProtocolViolation,
            }
        );
        let retained = validated_bot_identity(&published.load(), "bot", SystemTime::now())?;
        assert_eq!(retained.generation, Some(1));
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn identity_terminal_failures_are_never_retried() -> TestResult {
        let terminal = [
            IdentityFailure::GenerationMismatch,
            IdentityFailure::Revoked,
            IdentityFailure::Locked,
            IdentityFailure::AuthorizationDenied,
        ];
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let now = initial.not_after()? - Duration::from_secs(3_000);

        for identity in terminal {
            let dir = temp_dir(identity.as_label())?;
            let (supervisor, _published, _health) = supervisor(
                &dir,
                initial.clone(),
                RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(3_600))?,
            );
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempt_count = attempts.clone();
            let exit = supervisor
                .run_with_clock(
                    CancellationToken::new(),
                    move |_| {
                        attempt_count.fetch_add(1, Ordering::SeqCst);
                        std::future::ready(Err(identity_failure(identity)))
                    },
                    move || now,
                )
                .await?;
            assert_eq!(
                exit,
                SupervisorExit::PermanentFailure {
                    operation: Operation::BotRenewal,
                    failure: FailureClass::PermanentIdentity(identity),
                }
            );
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            cleanup(&dir)?;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_interrupts_network_operation() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let now = initial.not_after()? - Duration::from_secs(3_000);
        let dir = temp_dir("cancel-network")?;
        let (supervisor, _published, _health) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(3_600))?,
        );
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (started_sender, mut started_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            supervisor
                .run_with_clock(
                    shutdown,
                    move |_| {
                        let _sent = started_sender.send(());
                        std::future::pending()
                    },
                    move || now,
                )
                .await
        });
        required(started_receiver.recv().await, "network operation start")?;
        cancel.cancel();
        assert_eq!(task.await??, SupervisorExit::Shutdown);
        cleanup(&dir)?;
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn renewal_stops_when_source_expires_during_authentication() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let expiry = initial.not_after()?;
        let now = expiry - Duration::from_secs(2);
        let started = tokio::time::Instant::now();
        let dir = temp_dir("expiry-auth")?;
        let (supervisor, _published, health) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(1), Duration::ZERO)?,
        );
        let (started_sender, mut started_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            supervisor
                .run_with_clock(
                    CancellationToken::new(),
                    move |_| {
                        let _sent = started_sender.send(());
                        std::future::pending()
                    },
                    move || now + started.elapsed(),
                )
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        required(started_receiver.recv().await, "renewal start")?;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            task.await??,
            SupervisorExit::PermanentFailure {
                operation: Operation::BotRenewal,
                failure: FailureClass::PermanentIdentity(IdentityFailure::Expired),
            }
        );
        assert_eq!(health.borrow().credential_state(), CredentialState::Expired);
        assert_eq!(
            health.borrow().readiness_reason(),
            ReadinessReason::StaleCredential
        );
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn source_expiry_preempts_bot_retry_without_discarding_valid_lifetime() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(600)).await?;
        let now = initial.not_after()? - Duration::from_millis(500);
        let started = tokio::time::Instant::now();
        let dir = temp_dir("expiry-backoff")?;
        let (supervisor, _published, health) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(1), Duration::from_secs(30))?,
        );
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let result = supervisor
            .run_with_clock(
                CancellationToken::new(),
                move |_| {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err(RenewalFailure::new(FailureClass::Transient)))
                },
                move || now + started.elapsed(),
            )
            .await?;
        assert_eq!(
            result,
            SupervisorExit::PermanentFailure {
                operation: Operation::BotRenewal,
                failure: FailureClass::PermanentIdentity(IdentityFailure::Expired),
            }
        );
        assert_eq!(started.elapsed(), Duration::from_millis(500));
        assert_eq!(observed.load(Ordering::SeqCst), 1);
        assert!(!health.borrow().is_ready());
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_interrupts_scheduled_sleep() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let now = initial.not_after()? - Duration::from_secs(3_000);
        let dir = temp_dir("cancel-sleep")?;
        let (supervisor, _published, _health) = supervisor(
            &dir,
            initial,
            RenewalPolicy::new(Duration::from_secs(600), Duration::from_secs(30))?,
        );
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = tokio::spawn(async move {
            supervisor
                .run_with_clock(shutdown, |_| std::future::pending(), move || now)
                .await
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        assert_eq!(task.await??, SupervisorExit::Shutdown);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn startup_dependency_outage_retries_without_using_cached_trust() -> TestResult {
        let ca = test_ca().await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let dir = temp_dir("startup-recovery-unavailable")?;
        let credentials = CredentialPublisher::new(initial);
        let (health, mut receiver) = HealthPublisher::channel(LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Valid,
            ReadinessReason::Starting,
        ));
        let supervisor = CredentialSupervisor::new(
            CredentialSupervisorConfig {
                bot_name: "bot".into(),
                applications: Vec::new(),
                forwards: Vec::new(),
                renewal: RenewalPolicy::new(Duration::from_secs(1_800), Duration::from_secs(300))?,
                resilient_sessions: true,
                exit_after_initialization: true,
            },
            CredentialStore::new(&dir),
            credentials,
            health,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        drop(listener);
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = tokio::spawn(supervisor.run(IdentityClient::new(address, ""), shutdown));
        tokio::time::timeout(Duration::from_secs(2), async {
            while receiver.borrow().readiness_reason() != ReadinessReason::Retrying {
                assert_ne!(receiver.borrow().readiness_reason(), ReadinessReason::Ready);
                receiver.changed().await?;
            }
            Ok::<(), tokio::sync::watch::error::RecvError>(())
        })
        .await??;
        assert!(
            !task.is_finished(),
            "dependency failure must remain retryable"
        );
        cancel.cancel();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), task).await???,
            SupervisorExit::Shutdown
        );
        assert_eq!(
            receiver.borrow().readiness_reason(),
            ReadinessReason::ShuttingDown
        );
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn expired_view_restart_attempts_recovery_and_cancels_pending_transport() -> TestResult {
        use tokio::io::AsyncReadExt;
        let backend = MemoryBackend::new();
        let ca = CertAuthority::load_or_init_with_policy(
            "test",
            Encryptor::from_master(b"expired-restart")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend)),
            pw_ca::RotationPolicy {
                overlap: Duration::from_secs(6),
                cleanup: Duration::from_secs(1),
                trust_view_ttl: Duration::from_secs(2),
            },
        )
        .await?;
        let initial = bot_credentials(&ca, 1, Duration::from_secs(3_600)).await?;
        let dir = temp_dir("startup-recovery-cancellation")?;
        let store = CredentialStore::new(&dir);
        store.save(&initial)?;
        let cutoff = initial.trust_view("test", SystemTime::now())?.valid_until();
        tokio::time::sleep(cutoff.duration_since(SystemTime::now())? + Duration::from_millis(20))
            .await;
        let initial = required(store.load()?, "persisted source")?;
        assert!(initial.trust_view("test", SystemTime::now()).is_err());
        assert!(validate_initial_bot_credentials(&initial, "bot", SystemTime::now()).is_err());
        let credentials = CredentialPublisher::new(initial);
        let (health, receiver) = HealthPublisher::channel(LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Valid,
            ReadinessReason::Starting,
        ));
        let supervisor = CredentialSupervisor::new(
            CredentialSupervisorConfig {
                bot_name: "bot".into(),
                applications: Vec::new(),
                forwards: Vec::new(),
                renewal: RenewalPolicy::new(Duration::from_secs(1_800), Duration::from_secs(300))?,
                resilient_sessions: true,
                exit_after_initialization: false,
            },
            store,
            credentials,
            health,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = tokio::spawn(supervisor.run(IdentityClient::new(address, ""), shutdown));
        let (mut peer, _) =
            tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
        let mut hello = [0; 4096];
        tokio::time::timeout(Duration::from_secs(2), peer.read(&mut hello)).await??;
        assert_eq!(
            receiver.borrow().readiness_reason(),
            ReadinessReason::Starting
        );
        cancel.cancel();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task).await???,
            SupervisorExit::Shutdown
        );
        let mut remainder = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut remainder)).await??;
        assert_eq!(
            receiver.borrow().readiness_reason(),
            ReadinessReason::ShuttingDown
        );
        cleanup(&dir)?;
        Ok(())
    }
}

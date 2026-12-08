//! Desired-state relay endpoint reconciliation.

use crate::identity::RelayIdentityPublisher;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_lifecycle::{FailureClass, RetryPolicy};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayDialDeadlines {
    pub dns: Duration,
    pub tcp: Duration,
    pub tls: Duration,
    pub ssh: Duration,
}

impl RelayDialDeadlines {
    pub fn validate(self) -> Result<Self> {
        if self.dns.is_zero() || self.tcp.is_zero() || self.tls.is_zero() || self.ssh.is_zero() {
            return Err(Error::bad_parameter(
                "relay DNS, TCP, TLS, and SSH deadlines must be positive",
            ));
        }
        Ok(self)
    }
}

#[async_trait]
pub trait EndpointResolver: Send + Sync {
    async fn resolve(&self, endpoint: &str) -> Result<Vec<SocketAddr>>;
}

pub struct SystemEndpointResolver;

#[async_trait]
impl EndpointResolver for SystemEndpointResolver {
    async fn resolve(&self, endpoint: &str) -> Result<Vec<SocketAddr>> {
        let addresses = tokio::net::lookup_host(endpoint)
            .await
            .map_err(|error| Error::unavailable(format!("resolve relay endpoint: {error}")))?
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            return Err(Error::unavailable(
                "relay endpoint resolved to no addresses",
            ));
        }
        Ok(addresses)
    }
}

#[async_trait]
pub trait RelaySession: Send {
    async fn wait_closed(&mut self) -> Result<()>;
    async fn close(self: Box<Self>) -> Result<()>;
}

#[async_trait]
impl<H: pw_identity::forwarded::ForwardedHandler> RelaySession
    for pw_identity::forwarded::ForwardedSession<H>
{
    async fn wait_closed(&mut self) -> Result<()> {
        pw_identity::forwarded::ForwardedSession::wait_closed(self).await
    }
    async fn close(self: Box<Self>) -> Result<()> {
        pw_identity::forwarded::ForwardedSession::close(*self).await
    }
}

#[async_trait]
pub trait RelayEndpointDialer: Send + Sync {
    /// Establish TCP, TLS, and SSH using the supplied independent deadlines.
    async fn dial(
        &self,
        endpoint: &str,
        address: SocketAddr,
        identity: Arc<crate::identity::RelayIdentity>,
        deadlines: RelayDialDeadlines,
    ) -> Result<Box<dyn RelaySession>>;
}

#[async_trait]
pub trait RelayConnectionObserver: Send + Sync {
    async fn authenticated(
        &self,
        endpoint: &str,
        identity: Arc<crate::identity::RelayIdentity>,
    ) -> Result<()>;
    fn disconnected(&self, endpoint: &str) -> Result<()>;
}

struct NoopObserver;

#[async_trait]
impl RelayConnectionObserver for NoopObserver {
    async fn authenticated(
        &self,
        _endpoint: &str,
        _identity: Arc<crate::identity::RelayIdentity>,
    ) -> Result<()> {
        Ok(())
    }

    fn disconnected(&self, _endpoint: &str) -> Result<()> {
        Ok(())
    }
}

pub struct RelayConnectionManager {
    endpoints: Vec<String>,
    deadlines: RelayDialDeadlines,
    identities: Arc<RelayIdentityPublisher>,
}

impl RelayConnectionManager {
    pub fn new(
        endpoints: Vec<String>,
        deadlines: RelayDialDeadlines,
        identities: Arc<RelayIdentityPublisher>,
    ) -> Result<Self> {
        validate_desired_state(&endpoints, deadlines)?;
        Ok(Self {
            endpoints,
            deadlines: deadlines.validate()?,
            identities,
        })
    }

    pub async fn run(
        &self,
        resolver: Arc<dyn EndpointResolver>,
        dialer: Arc<dyn RelayEndpointDialer>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        self.run_with_observer(resolver, dialer, Arc::new(NoopObserver), shutdown)
            .await
    }

    pub async fn run_with_observer(
        &self,
        resolver: Arc<dyn EndpointResolver>,
        dialer: Arc<dyn RelayEndpointDialer>,
        observer: Arc<dyn RelayConnectionObserver>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let worker_shutdown = shutdown.child_token();
        let mut workers = JoinSet::new();
        let mut names = std::collections::HashMap::new();
        for endpoint in &self.endpoints {
            let worker = EndpointWorker {
                endpoint: endpoint.clone(),
                deadlines: self.deadlines,
                identities: self.identities.clone(),
                resolver: resolver.clone(),
                dialer: dialer.clone(),
                observer: observer.clone(),
                shutdown: worker_shutdown.child_token(),
            };
            let task = workers.spawn(async move {
                let cancelled = worker.shutdown.clone();
                let result = run_endpoint(worker, rand::random::<u64>, SystemTime::now).await;
                if result.is_ok() && !cancelled.is_cancelled() {
                    Err(Error::internal(
                        "relay endpoint returned before cancellation",
                    ))
                } else {
                    result
                }
            });
            names.insert(task.id(), endpoint.clone());
        }
        let mut failure = None;
        let mut deadline = None;
        while !workers.is_empty() {
            let joined = if let Some(deadline) = deadline {
                match tokio::time::timeout_at(deadline, workers.join_next_with_id()).await {
                    Ok(result) => result,
                    Err(_) => {
                        let mut pending = names.values().map(String::as_str).collect::<Vec<_>>();
                        pending.sort_unstable();
                        let error = Error::internal(format!(
                            "relay endpoint shutdown deadline exceeded: {}",
                            pending.join(", ")
                        ));
                        tracing::error!(%error, "relay endpoint cleanup failed");
                        failure.get_or_insert(error);
                        workers.abort_all();
                        while workers.join_next().await.is_some() {}
                        break;
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    result = workers.join_next_with_id() => result,
                    _ = shutdown.cancelled() => {
                        worker_shutdown.cancel();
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
                        "relay endpoint worker panicked"
                    } else {
                        "relay endpoint worker was aborted unexpectedly"
                    })),
                ),
            };
            let name = names
                .remove(&id)
                .unwrap_or_else(|| "untracked endpoint".to_owned());
            if let Err(error) = result {
                let error = Error::internal(format!("relay endpoint {name} failed: {error}"));
                tracing::error!(%error, "relay endpoint failed");
                failure.get_or_insert(error);
                worker_shutdown.cancel();
                deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(30));
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

pub(crate) fn validate_desired_state(
    endpoints: &[String],
    deadlines: RelayDialDeadlines,
) -> Result<()> {
    if endpoints.is_empty() || endpoints.iter().any(|endpoint| endpoint.trim().is_empty()) {
        return Err(Error::bad_parameter(
            "at least one non-empty relay endpoint is required",
        ));
    }
    let mut unique = endpoints.to_vec();
    unique.sort();
    unique.dedup();
    if unique.len() != endpoints.len() {
        return Err(Error::bad_parameter("relay endpoints must be unique"));
    }
    deadlines.validate()?;
    Ok(())
}

struct EndpointWorker {
    endpoint: String,
    deadlines: RelayDialDeadlines,
    identities: Arc<RelayIdentityPublisher>,
    resolver: Arc<dyn EndpointResolver>,
    dialer: Arc<dyn RelayEndpointDialer>,
    observer: Arc<dyn RelayConnectionObserver>,
    shutdown: CancellationToken,
}

async fn run_endpoint<E, C>(worker: EndpointWorker, mut entropy: E, clock: C) -> Result<()>
where
    E: FnMut() -> u64,
    C: Fn() -> SystemTime,
{
    let EndpointWorker {
        endpoint,
        deadlines,
        identities,
        resolver,
        dialer,
        observer,
        shutdown,
    } = worker;
    let mut retry = RetryPolicy::relay().schedule();
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let addresses = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            result = tokio::time::timeout(deadlines.dns, resolver.resolve(&endpoint)) => {
                match result {
                    Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
                    Ok(Ok(_)) | Ok(Err(Error::Unavailable(_) | Error::HistoryUnavailable(_))) | Err(_) => {
                        wait_for_redial(&shutdown, &mut retry, entropy()).await?;
                        continue;
                    }
                    Ok(Err(error)) => return Err(error),
                }
            }
        };

        let mut established = None;
        let mut waiting_for_trust = false;
        for address in addresses {
            let identity = identities.load();
            let now = clock();
            let source_expiry = identity.not_after()?;
            let expiry = match identity.effective_deadline(now) {
                Ok(expiry) => expiry,
                Err(_) if now < source_expiry => {
                    // Keep recovery alive while the independently refreshed view is unavailable.
                    waiting_for_trust = true;
                    break;
                }
                Err(error) => return Err(error),
            };
            if now >= expiry {
                return Err(Error::access_denied("relay dial source or trust expired"));
            }
            let expires_at =
                tokio::time::Instant::now() + expiry.duration_since(now).unwrap_or_default();
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep_until(expires_at) => {
                    if clock() >= source_expiry {
                        return Err(Error::access_denied("relay dial credential expired"));
                    }
                    waiting_for_trust = true;
                    break;
                }
                result = dialer.dial(&endpoint, address, identity.clone(), deadlines) => result,
            };
            match result {
                Ok(session) => {
                    established = Some((session, identity, expires_at));
                    break;
                }
                Err(Error::Unavailable(_) | Error::HistoryUnavailable(_)) => {}
                Err(error) => return Err(error),
            }
        }

        if waiting_for_trust {
            wait_for_redial(&shutdown, &mut retry, entropy()).await?;
            continue;
        }
        let Some((mut session, identity, expires_at)) = established else {
            wait_for_redial(&shutdown, &mut retry, entropy()).await?;
            continue;
        };
        let authenticated = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                let disconnected = observer.disconnected(&endpoint);
                let closed = session.close().await;
                return disconnected.and(closed);
            }
            _ = tokio::time::sleep_until(expires_at) => {
                Err(Error::unavailable("relay authentication credential expired"))
            }
            result = tokio::time::timeout(deadlines.ssh, observer.authenticated(&endpoint, identity.clone())) => {
                result.unwrap_or_else(|_| Err(Error::unavailable("relay authentication observer deadline exceeded")))
            }
        };
        if let Err(error) = authenticated {
            let disconnected = observer.disconnected(&endpoint);
            let closed = session.close().await;
            disconnected.and(closed)?;
            match error {
                Error::Unavailable(_) | Error::HistoryUnavailable(_) => {
                    wait_for_redial(&shutdown, &mut retry, entropy()).await?;
                    continue;
                }
                error => return Err(error),
            }
        }
        retry.reset();
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                let disconnected = observer.disconnected(&endpoint);
                let closed = session.close().await;
                return disconnected.and(closed);
            }
            _ = tokio::time::sleep_until(expires_at) => Ok(()),
            result = session.wait_closed() => result,
        };
        let disconnected = observer.disconnected(&endpoint);
        let closed = session.close().await;
        disconnected.and(closed)?;
        match result {
            Ok(()) | Err(Error::Unavailable(_) | Error::HistoryUnavailable(_)) => {}
            Err(error) => return Err(error),
        }
        wait_for_redial(&shutdown, &mut retry, entropy()).await?;
    }
}

async fn wait_for_redial(
    shutdown: &CancellationToken,
    retry: &mut pw_lifecycle::RetrySchedule,
    entropy: u64,
) -> Result<()> {
    let delay = retry
        .next_delay(FailureClass::Transient, entropy)
        .ok_or_else(|| Error::internal("relay retry policy unexpectedly exhausted"))?;
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => Ok(()),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RelayIdentity;
    use pw_authclient::TrustEnrollment;
    use pw_test_support::{required, TestResult};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{mpsc, Mutex};

    struct ChangingResolver {
        answers: Mutex<VecDeque<Vec<SocketAddr>>>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl EndpointResolver for ChangingResolver {
        async fn resolve(&self, _endpoint: &str) -> Result<Vec<SocketAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.answers
                .lock()
                .await
                .pop_front()
                .ok_or_else(|| Error::unavailable("no DNS answer"))
        }
    }

    struct TestDialer {
        addresses: mpsc::Sender<SocketAddr>,
        closes: Arc<AtomicUsize>,
        hold_open: bool,
    }

    #[async_trait]
    impl RelayEndpointDialer for TestDialer {
        async fn dial(
            &self,
            _endpoint: &str,
            address: SocketAddr,
            _identity: Arc<RelayIdentity>,
            _deadlines: RelayDialDeadlines,
        ) -> Result<Box<dyn RelaySession>> {
            self.addresses
                .send(address)
                .await
                .map_err(|_| Error::unavailable("address observer closed"))?;
            Ok(Box::new(TestSession {
                closes: self.closes.clone(),
                hold_open: self.hold_open,
            }))
        }
    }

    struct TestSession {
        closes: Arc<AtomicUsize>,
        hold_open: bool,
    }

    #[async_trait]
    impl RelaySession for TestSession {
        async fn wait_closed(&mut self) -> Result<()> {
            if self.hold_open {
                return std::future::pending().await;
            }
            Ok(())
        }

        async fn close(self: Box<Self>) -> Result<()> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    async fn identity_publisher() -> TestResult<Arc<RelayIdentityPublisher>> {
        use pw_ca::Issuer;
        let backend = pw_backend::MemoryBackend::new();
        let ca = pw_ca::CertAuthority::load_or_init(
            "test",
            pw_ca::Encryptor::from_master(b"relay-connection-expiry")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
        )
        .await?;
        let pair = ca
            .issue_tls(pw_ca::TlsCertReq {
                operation_id: "relay-connection-identity".into(),
                actor: "system".into(),
                expires: None,
                username: "relay-1".into(),
                roles: vec!["node".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(180),
                renewable: true,
                bot_name: Some("relay-1".into()),
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: Some("instance-1".into()),
                generation: Some(1),
                mfa_verified: false,
                host_binding: None,
                checks: Vec::new(),
                route_to_database: None,
            })
            .await?;
        let view = ca.trust_view(pw_ca::CaType::Tls).await?;
        let recovery_ca_pem = ca.recovery_anchor().await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: "relay-connection-recovery".into(),
                actor: "system".into(),
                name: "relay-1".into(),
                dns_names: vec!["relay-1".into()],
                ttl: Duration::from_secs(600),
                checks: Vec::new(),
            })
            .await?;
        let trust =
            TrustEnrollment::new(view, recovery_ca_pem, recovery.cert_pem, recovery.key_pem)?;
        Ok(Arc::new(RelayIdentityPublisher::new(Arc::new(RelayIdentity {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ca_cert_pem: ca.ca_certs(pw_ca::CaType::Tls).await?.join("\n"),
            trust,
        }))))
    }

    fn deadlines() -> RelayDialDeadlines {
        RelayDialDeadlines {
            dns: Duration::from_secs(5),
            tcp: Duration::from_secs(5),
            tls: Duration::from_secs(5),
            ssh: Duration::from_secs(5),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn resolves_dns_again_after_each_closed_tunnel() -> TestResult {
        let first: SocketAddr = "127.0.0.1:1001".parse()?;
        let second: SocketAddr = "127.0.0.2:1001".parse()?;
        let resolver = Arc::new(ChangingResolver {
            answers: Mutex::new(VecDeque::from([vec![first], vec![second]])),
            calls: AtomicUsize::new(0),
        });
        let (address_tx, mut address_rx) = mpsc::channel(2);
        let closes = Arc::new(AtomicUsize::new(0));
        let dialer = Arc::new(TestDialer {
            addresses: address_tx,
            closes: closes.clone(),
            hold_open: false,
        });
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let resolver_for_task = resolver.clone();
        let task = tokio::spawn(run_endpoint(
            EndpointWorker {
                endpoint: "proxy.example:443".into(),
                deadlines: deadlines(),
                identities: identity_publisher().await?,
                resolver: resolver_for_task,
                dialer,
                observer: Arc::new(NoopObserver),
                shutdown,
            },
            || u64::MAX,
            SystemTime::now,
        ));
        assert_eq!(required(address_rx.recv().await, "first dial")?, first);
        assert_eq!(required(address_rx.recv().await, "second dial")?, second);
        cancel.cancel();
        task.await??;
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
        assert_eq!(closes.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn dns_deadline_and_retry_wait_are_cancellable() -> TestResult {
        struct StalledResolver;
        #[async_trait]
        impl EndpointResolver for StalledResolver {
            async fn resolve(&self, _endpoint: &str) -> Result<Vec<SocketAddr>> {
                std::future::pending().await
            }
        }
        let (address_tx, _address_rx) = mpsc::channel(1);
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = tokio::spawn(run_endpoint(
            EndpointWorker {
                endpoint: "proxy.example:443".into(),
                deadlines: deadlines(),
                identities: identity_publisher().await?,
                resolver: Arc::new(StalledResolver),
                dialer: Arc::new(TestDialer {
                    addresses: address_tx,
                    closes: Arc::new(AtomicUsize::new(0)),
                    hold_open: false,
                }),
                observer: Arc::new(NoopObserver),
                shutdown,
            },
            || 0,
            SystemTime::now,
        ));
        tokio::task::yield_now().await;
        cancel.cancel();
        task.await??;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn session_expiry_withdraws_readiness_closes_and_never_redials_expired_identity(
    ) -> TestResult {
        use crate::health::{InventoryHeartbeat, RelayHealthAdapter, RelayHeartbeatObserver};
        struct Heartbeat;
        #[async_trait]
        impl InventoryHeartbeat for Heartbeat {
            async fn heartbeat(&self, _identity: Arc<RelayIdentity>) -> Result<()> {
                Ok(())
            }
        }
        let identities = identity_publisher().await?;
        let now = identities.load().not_after()? - Duration::from_secs(2);
        let started = tokio::time::Instant::now();
        let address: SocketAddr = "127.0.0.1:1001".parse()?;
        let health = Arc::new(RelayHealthAdapter::new(1, Duration::from_secs(30))?);
        health.set_authority(Some(&identities.load()))?;
        let closes = Arc::new(AtomicUsize::new(0));
        let (addresses_tx, mut addresses_rx) = mpsc::channel(2);
        let task = tokio::spawn(run_endpoint(
            EndpointWorker {
                endpoint: "proxy.example:443".into(),
                deadlines: deadlines(),
                identities,
                resolver: Arc::new(ChangingResolver {
                    answers: Mutex::new(VecDeque::from([vec![address], vec![address]])),
                    calls: AtomicUsize::new(0),
                }),
                dialer: Arc::new(TestDialer {
                    addresses: addresses_tx,
                    closes: closes.clone(),
                    hold_open: true,
                }),
                observer: Arc::new(RelayHeartbeatObserver::new(
                    health.clone(),
                    Arc::new(Heartbeat),
                )),
                shutdown: CancellationToken::new(),
            },
            || 0,
            move || now + started.elapsed(),
        ));
        required(addresses_rx.recv().await, "authenticated dial")?;
        assert!(health.snapshot(std::time::Instant::now())?.is_ready());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(health.snapshot(std::time::Instant::now())?.is_ready());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(task.await?, Err(Error::AccessDenied(_))));
        assert!(!health.snapshot(std::time::Instant::now())?.is_ready());
        assert_eq!(closes.load(Ordering::SeqCst), 1);
        assert!(addresses_rx.recv().await.is_none());
        Ok(())
    }

    #[test]
    fn full_jitter_is_non_identical_and_never_exceeds_exponential_ceiling() -> TestResult {
        let mut low = RetryPolicy::relay().schedule();
        let mut high = RetryPolicy::relay().schedule();
        for expected_ceiling in [1, 2, 4, 8, 16, 32, 60, 60] {
            assert_eq!(
                low.next_delay(FailureClass::Transient, 0),
                Some(Duration::ZERO)
            );
            assert_eq!(
                high.next_delay(FailureClass::Transient, u64::MAX),
                Some(Duration::from_secs(expected_ceiling))
            );
        }
        let mut buckets = [0_usize; 4];
        for quantile in 0..512_u64 {
            let delay = required(
                RetryPolicy::relay()
                    .schedule()
                    .next_delay(FailureClass::Transient, quantile * (u64::MAX / 512)),
                "full-jitter sample",
            )?;
            let bucket = usize::try_from(delay.as_millis() / 250)?.min(3);
            buckets[bucket] += 1;
        }
        assert_eq!(buckets, [128; 4]);
        Ok(())
    }

    #[tokio::test]
    async fn manager_rejects_invalid_desired_state_and_deadlines() -> TestResult {
        assert!(
            RelayConnectionManager::new(Vec::new(), deadlines(), identity_publisher().await?)
                .is_err()
        );
        assert!(RelayConnectionManager::new(
            vec!["same:1".into(), "same:1".into()],
            deadlines(),
            identity_publisher().await?,
        )
        .is_err());
        assert!(RelayDialDeadlines {
            dns: Duration::ZERO,
            ..deadlines()
        }
        .validate()
        .is_err());
        Ok(())
    }
}

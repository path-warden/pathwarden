//! Relay lifecycle and readiness derived from authenticated tunnels and inventory freshness.

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_lifecycle::{ConnectionState, CredentialState, LifecycleStatus, ReadinessReason};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayState {
    Bootstrapping,
    Joining,
    Connected,
    Renewing,
    Backoff,
    Terminal,
    Stopping,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayHealthSnapshot {
    pub state: RelayState,
    pub connected_endpoints: usize,
    pub required_endpoints: usize,
    pub heartbeat_current: bool,
    pub authority_current: bool,
}

impl RelayHealthSnapshot {
    pub fn is_ready(self) -> bool {
        self.connected_endpoints == self.required_endpoints
            && self.required_endpoints != 0
            && self.heartbeat_current
            && self.authority_current
            && matches!(self.state, RelayState::Connected | RelayState::Renewing)
    }

    pub fn is_live(self) -> bool {
        !matches!(self.state, RelayState::Terminal | RelayState::Stopping)
    }

    pub fn lifecycle_status(self) -> LifecycleStatus {
        let connection = match self.state {
            RelayState::Bootstrapping => ConnectionState::Starting,
            RelayState::Joining => ConnectionState::Authenticating,
            RelayState::Connected | RelayState::Renewing => ConnectionState::Connected,
            RelayState::Backoff => ConnectionState::Retrying,
            RelayState::Terminal | RelayState::Stopping => ConnectionState::Stopped,
        };
        let credential = match self.state {
            RelayState::Bootstrapping | RelayState::Joining => CredentialState::Missing,
            RelayState::Renewing => CredentialState::Renewing,
            RelayState::Terminal => CredentialState::Rejected,
            _ => CredentialState::Valid,
        };
        let reason = if self.is_ready() {
            ReadinessReason::Ready
        } else {
            match self.state {
                RelayState::Bootstrapping | RelayState::Joining => ReadinessReason::Starting,
                RelayState::Terminal => ReadinessReason::TerminalFailure,
                RelayState::Stopping => ReadinessReason::ShuttingDown,
                RelayState::Backoff => ReadinessReason::Retrying,
                RelayState::Connected | RelayState::Renewing if !self.authority_current => {
                    ReadinessReason::Retrying
                }
                RelayState::Connected | RelayState::Renewing if self.connected_endpoints == 0 => {
                    ReadinessReason::NoAuthenticatedTunnel
                }
                RelayState::Connected | RelayState::Renewing => ReadinessReason::HeartbeatPending,
            }
        };
        LifecycleStatus::new(connection, credential, reason)
    }
}

#[async_trait]
pub trait InventoryHeartbeat: Send + Sync {
    async fn heartbeat(&self, identity: Arc<crate::identity::RelayIdentity>) -> Result<()>;
}

struct HealthState {
    lifecycle: RelayState,
    connected: BTreeSet<String>,
    last_heartbeat: Option<Instant>,
    authority: Option<(pw_ca::TrustView, SystemTime)>,
}

pub struct RelayHealthAdapter {
    required_endpoints: usize,
    heartbeat_lease: Duration,
    state: Mutex<HealthState>,
}

impl RelayHealthAdapter {
    pub fn new(required_endpoints: usize, heartbeat_lease: Duration) -> Result<Self> {
        if required_endpoints == 0 {
            return Err(Error::bad_parameter("relay requires at least one endpoint"));
        }
        if heartbeat_lease.is_zero() {
            return Err(Error::bad_parameter("heartbeat lease must be positive"));
        }
        Ok(Self {
            required_endpoints,
            heartbeat_lease,
            state: Mutex::new(HealthState {
                lifecycle: RelayState::Bootstrapping,
                connected: BTreeSet::new(),
                last_heartbeat: None,
                authority: None,
            }),
        })
    }

    pub fn transition(&self, lifecycle: RelayState) -> Result<()> {
        let mut state = self.lock()?;
        if state.lifecycle == RelayState::Terminal
            || (state.lifecycle == RelayState::Stopping && lifecycle != RelayState::Terminal)
        {
            return Ok(());
        }
        state.lifecycle = lifecycle;
        if matches!(lifecycle, RelayState::Terminal | RelayState::Stopping) {
            state.connected.clear();
            state.last_heartbeat = None;
            state.authority = None;
        }
        Ok(())
    }

    pub fn authenticated(&self, endpoint: &str) -> Result<()> {
        let mut state = self.lock()?;
        if matches!(state.lifecycle, RelayState::Terminal | RelayState::Stopping) {
            return Err(Error::unavailable("relay is stopping"));
        }
        state.connected.insert(endpoint.to_string());
        state.lifecycle = RelayState::Connected;
        Ok(())
    }

    pub fn disconnected(&self, endpoint: &str) -> Result<()> {
        let mut state = self.lock()?;
        state.connected.remove(endpoint);
        if !matches!(state.lifecycle, RelayState::Terminal | RelayState::Stopping) {
            state.lifecycle = RelayState::Backoff;
        }
        Ok(())
    }

    pub fn heartbeat_succeeded(&self, now: Instant) -> Result<()> {
        let mut state = self.lock()?;
        if matches!(state.lifecycle, RelayState::Terminal | RelayState::Stopping) {
            return Ok(());
        }
        state.last_heartbeat = Some(now);
        Ok(())
    }

    pub fn heartbeat_failed(&self) -> Result<()> {
        self.lock()?.last_heartbeat = None;
        Ok(())
    }

    pub(crate) fn set_authority(
        &self,
        identity: Option<&crate::identity::RelayIdentity>,
    ) -> Result<()> {
        let authority = identity
            .map(|identity| {
                Ok::<_, Error>((
                    identity.live_trust(SystemTime::now())?,
                    identity.not_after()?,
                ))
            })
            .transpose()?;
        let mut state = self.lock()?;
        if !matches!(state.lifecycle, RelayState::Terminal | RelayState::Stopping) {
            state.authority = authority;
        }
        Ok(())
    }

    pub fn snapshot(&self, now: Instant) -> Result<RelayHealthSnapshot> {
        let state = self.lock()?;
        let heartbeat_current = state
            .last_heartbeat
            .is_some_and(|last| now.saturating_duration_since(last) <= self.heartbeat_lease);
        Ok(RelayHealthSnapshot {
            state: state.lifecycle,
            connected_endpoints: state.connected.len(),
            required_endpoints: self.required_endpoints,
            heartbeat_current,
            authority_current: state.authority.as_ref().is_some_and(|(view, expiry)| {
                let now = SystemTime::now();
                now < *expiry && view.check(now).is_ok()
            }),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HealthState>> {
        self.state
            .lock()
            .map_err(|_| Error::internal("relay health state lock poisoned"))
    }
}

/// Connection observer that gates readiness on an immediate successful heartbeat.
pub struct RelayHeartbeatObserver {
    health: Arc<RelayHealthAdapter>,
    heartbeat: Arc<dyn InventoryHeartbeat>,
}

impl RelayHeartbeatObserver {
    pub fn new(health: Arc<RelayHealthAdapter>, heartbeat: Arc<dyn InventoryHeartbeat>) -> Self {
        Self { health, heartbeat }
    }
}

#[async_trait]
impl crate::connection::RelayConnectionObserver for RelayHeartbeatObserver {
    async fn authenticated(
        &self,
        endpoint: &str,
        identity: Arc<crate::identity::RelayIdentity>,
    ) -> Result<()> {
        let deadline = identity.effective_deadline(SystemTime::now())?;
        self.heartbeat.heartbeat(identity).await?;
        if SystemTime::now() >= deadline {
            return Err(Error::access_denied(
                "relay authority expired during heartbeat",
            ));
        }
        self.health.authenticated(endpoint)?;
        self.health.heartbeat_succeeded(Instant::now())
    }

    fn disconnected(&self, endpoint: &str) -> Result<()> {
        self.health.disconnected(endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_authclient::TrustEnrollment;
    use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::TestResult;
    use std::sync::Arc;
    #[tokio::test]
    async fn state_machine_covers_lifecycle_and_readiness_transitions() -> TestResult {
        let health = RelayHealthAdapter::new(1, Duration::from_secs(30))?;
        let identity = test_identity(Duration::from_secs(600)).await?;
        health.set_authority(Some(&identity))?;
        let now = Instant::now();
        assert_eq!(health.snapshot(now)?.state, RelayState::Bootstrapping);
        assert!(health.snapshot(now)?.is_live());
        assert!(!health.snapshot(now)?.is_ready());

        health.transition(RelayState::Joining)?;
        assert_eq!(health.snapshot(now)?.state, RelayState::Joining);
        health.authenticated("proxy:443")?;
        assert_eq!(
            health.snapshot(now)?.lifecycle_status().readiness_reason(),
            ReadinessReason::HeartbeatPending
        );
        health.heartbeat_succeeded(now)?;
        assert!(health.snapshot(now)?.is_ready());

        health.transition(RelayState::Renewing)?;
        assert!(health.snapshot(now)?.is_ready());
        health.disconnected("proxy:443")?;
        let backoff = health.snapshot(now)?;
        assert!(backoff.is_live());
        assert!(!backoff.is_ready());
        assert_eq!(backoff.state, RelayState::Backoff);

        health.transition(RelayState::Terminal)?;
        assert!(!health.snapshot(now)?.is_live());
        assert!(!health.snapshot(now)?.is_ready());
        health.transition(RelayState::Stopping)?;
        assert!(!health.snapshot(now)?.is_live());
        Ok(())
    }

    #[tokio::test]
    async fn connected_tunnel_needs_current_heartbeat_and_all_required_endpoints() -> TestResult {
        let health = RelayHealthAdapter::new(2, Duration::from_secs(30))?;
        let identity = test_identity(Duration::from_secs(600)).await?;
        health.set_authority(Some(&identity))?;
        let now = Instant::now();
        health.authenticated("proxy-a:443")?;
        health.heartbeat_succeeded(now)?;
        assert!(!health.snapshot(now)?.is_ready());
        health.authenticated("proxy-b:443")?;
        assert!(health.snapshot(now)?.is_ready());
        assert!(!health.snapshot(now + Duration::from_secs(31))?.is_ready());
        health.set_authority(None)?;
        health.heartbeat_succeeded(now)?;
        assert!(!health.snapshot(now)?.is_ready());
        assert!(health.snapshot(now)?.is_live());
        health.set_authority(Some(&identity))?;
        assert!(health.snapshot(now)?.is_ready());
        Ok(())
    }

    async fn test_identity(ttl: Duration) -> TestResult<Arc<crate::identity::RelayIdentity>> {
        let backend = pw_backend::MemoryBackend::new();
        let ca = CertAuthority::load_or_init(
            "test",
            Encryptor::from_master(b"relay-health")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
        )
        .await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: "relay-health-identity".into(),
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
                generation: Some(1),
                mfa_verified: false,
                host_binding: None,
                checks: Vec::new(),
                route_to_database: None,
            })
            .await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: "relay-health-recovery".into(),
                actor: "system".into(),
                name: "relay-1".into(),
                dns_names: vec!["relay-1".into()],
                ttl: Duration::from_secs(600),
                checks: Vec::new(),
            })
            .await?;
        let trust = TrustEnrollment::new(
            ca.trust_view(pw_ca::CaType::Tls).await?,
            ca.recovery_anchor().await?,
            recovery.cert_pem,
            recovery.key_pem,
        )?;
        let identity = Arc::new(crate::identity::RelayIdentity {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ca_cert_pem: ca.ca_certs(pw_ca::CaType::Tls).await?.join("\n"),
            trust,
        });
        Ok(identity)
    }

    #[tokio::test]
    async fn tunnel_restoration_forces_heartbeat_before_readiness() -> TestResult {
        struct Heartbeat {
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }
        #[async_trait]
        impl InventoryHeartbeat for Heartbeat {
            async fn heartbeat(
                &self,
                _identity: Arc<crate::identity::RelayIdentity>,
            ) -> Result<()> {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            }
        }
        let identity = test_identity(Duration::from_secs(600)).await?;
        let health = Arc::new(RelayHealthAdapter::new(1, Duration::from_secs(30))?);
        health.set_authority(Some(&identity))?;
        health.authenticated("proxy:443")?;
        health.heartbeat_succeeded(Instant::now())?;
        health.disconnected("proxy:443")?;
        let heartbeat = Arc::new(Heartbeat {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let observer = RelayHeartbeatObserver::new(health.clone(), heartbeat.clone());
        let task = tokio::spawn(async move {
            crate::connection::RelayConnectionObserver::authenticated(
                &observer,
                "proxy:443",
                identity,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), heartbeat.entered.notified()).await?;
        let pending = health.snapshot(Instant::now())?;
        heartbeat.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), task).await???;
        assert!(
            !pending.is_ready(),
            "a previous heartbeat cannot acknowledge a restored tunnel"
        );
        assert!(health.snapshot(Instant::now())?.is_ready());
        Ok(())
    }

    #[tokio::test]
    async fn expired_authority_with_fresh_heartbeat_is_not_ready() -> TestResult {
        let identity = test_identity(Duration::from_secs(2)).await?;
        let health = RelayHealthAdapter::new(1, Duration::from_secs(30))?;
        health.set_authority(Some(&identity))?;
        health.authenticated("proxy:443")?;
        health.heartbeat_succeeded(Instant::now())?;
        assert!(health.snapshot(Instant::now())?.is_ready());
        tokio::time::sleep(
            identity.not_after()?.duration_since(SystemTime::now())? + Duration::from_millis(20),
        )
        .await;
        health.heartbeat_succeeded(Instant::now())?;
        let expired = health.snapshot(Instant::now())?;
        assert!(!expired.is_ready());
        assert!(expired.is_live());
        Ok(())
    }

    #[test]
    fn terminal_identity_failure_is_not_live_after_shutdown_begins() -> TestResult {
        let health = RelayHealthAdapter::new(1, Duration::from_secs(30))?;
        let now = Instant::now();
        health.authenticated("proxy:443")?;
        health.heartbeat_succeeded(now)?;
        health.transition(RelayState::Terminal)?;
        assert!(!health.snapshot(now)?.is_live());
        assert!(health.authenticated("late-proxy:443").is_err());
        health.heartbeat_succeeded(now)?;
        health.disconnected("proxy:443")?;
        health.transition(RelayState::Stopping)?;
        assert!(!health.snapshot(now)?.is_live());
        assert!(!health.snapshot(now)?.is_ready());
        assert_eq!(health.snapshot(now)?.state, RelayState::Terminal);
        Ok(())
    }
}

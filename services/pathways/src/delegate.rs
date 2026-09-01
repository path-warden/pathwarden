//! The default [`Delegator`] for the co-located orchestrator (design.md §3.8; Requirement 9).
//!
//! The orchestrator runs in the same process as the auth service, so rather than self-calling the
//! `POST /auth/v1/issue/tls/delegated` HTTP route it mints directly through the CA [`Issuer`] — the
//! same `TlsCertReq` the route builds, with the same guarantees: **non-renewable**, **no bot_name**,
//! bound to the Pathway via `route_to_app`. The HTTP route exists for external/out-of-process
//! callers; this is the in-process fast path.
//!
//! Security invariants enforced here (defense in depth — the orchestrator also pre-constrains roles
//! against the role policy before calling):
//! - `roles ⊆ owner.roles` — a delegated identity never exceeds its owner (Requirement 9.2, 9.5);
//! - the owner must not be locked — a locked owner gets no fresh identity (fail-closed);
//! - the credential is non-renewable and bot-name-less so it cannot recurse into impersonation.

use async_trait::async_trait;
use pw_ca::{CaType, Issuer, TlsCertReq};
use pw_errs::{Error, Result};
use pw_identity::CertIdentity;
use pw_locks::LockStore;
use pw_pathways::{DelegatedCreds, Delegator};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

/// The default maximum lifetime of a delegated identity, regardless of the Pathway TTL.
pub const DEFAULT_MAX_DELEGATED_TTL: Duration = Duration::from_secs(24 * 3600);

/// Roles a delegated identity may never carry, so a Pathway cannot escalate to control-plane
/// authority even if its owner holds these roles.
const DENIED_DELEGATED_ROLES: &[&str] = &["admin", "bot", "pathways-orchestrator", "proxy"];

/// A [`Delegator`] backed by the in-process CA and lock store.
pub struct CaDelegator {
    ca: Arc<dyn Issuer>,
    locks: Arc<dyn LockStore>,
    cluster: String,
    /// Upper bound on the delegated cert lifetime (the Pathway TTL is clamped to this).
    max_ttl: Duration,
}

impl CaDelegator {
    pub fn new(ca: Arc<dyn Issuer>, locks: Arc<dyn LockStore>, cluster: impl Into<String>) -> Self {
        Self::with_max_ttl(ca, locks, cluster, DEFAULT_MAX_DELEGATED_TTL)
    }

    /// Construct with an explicit maximum delegated-cert lifetime.
    pub fn with_max_ttl(
        ca: Arc<dyn Issuer>,
        locks: Arc<dyn LockStore>,
        cluster: impl Into<String>,
        max_ttl: Duration,
    ) -> Self {
        CaDelegator {
            ca,
            locks,
            cluster: cluster.into(),
            max_ttl,
        }
    }
}

#[async_trait]
impl Delegator for CaDelegator {
    async fn delegate(
        &self,
        owner: &CertIdentity,
        roles: Vec<String>,
        pathway_id: &str,
        ttl: Duration,
    ) -> Result<DelegatedCreds> {
        // roles ⊆ owner.roles (Requirement 9.2/9.5).
        let owned: HashSet<&String> = owner.identity.roles.iter().collect();
        if let Some(extra) = roles.iter().find(|r| !owned.contains(r)) {
            return Err(Error::access_denied(format!(
                "cannot delegate role '{extra}' the owner does not hold"
            )));
        }
        // A delegated identity may never carry control-plane authority, even if the owner holds it.
        if let Some(privileged) = roles
            .iter()
            .find(|r| DENIED_DELEGATED_ROLES.contains(&r.as_str()))
        {
            return Err(Error::access_denied(format!(
                "role '{privileged}' may not be delegated into a Pathway"
            )));
        }
        // A locked owner cannot obtain a delegated identity (fail-closed).
        self.locks.check(&owner.identity.username).await?;

        // Clamp the lifetime so a long-TTL Pathway cannot mint a long-lived non-renewable cert.
        let ttl = ttl.min(self.max_ttl);

        let route = pw_identity::RouteToApp {
            name: format!("pathway/{pathway_id}"),
            session_id: pathway_id.to_string(),
            target_port: 0,
            cluster: self.cluster.clone(),
        };
        let pair = self
            .ca
            .issue_tls(TlsCertReq {
                username: owner.identity.username.clone(),
                roles,
                traits: owner.identity.traits.clone(),
                cluster: self.cluster.clone(),
                ttl,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: Some(route),
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
            })
            .await?;
        let ca_pem = self
            .ca
            .ca_certs(CaType::Tls)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::internal("no TLS CA certificate available"))?;
        Ok(DelegatedCreds {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ca_pem,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_ca::{CertAuthority, Encryptor};
    use pw_identity::{parse_cert_der, Identity};
    use pw_locks::{BackendLockStore, Lock};
    use std::time::SystemTime;

    fn owner(roles: &[&str]) -> CertIdentity {
        CertIdentity {
            identity: Identity {
                username: "alice".into(),
                roles: roles.iter().map(|s| s.to_string()).collect(),
                traits: Default::default(),
                mfa_verified: false,
            },
            cluster: "test".into(),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            not_after: SystemTime::now() + Duration::from_secs(3600),
        }
    }

    fn delegator() -> (CaDelegator, Arc<BackendLockStore>) {
        let backend = MemoryBackend::new();
        let ca =
            Arc::new(CertAuthority::new("test", Encryptor::from_master(b"k").unwrap()).unwrap());
        let locks = Arc::new(BackendLockStore::new(backend));
        (CaDelegator::new(ca, locks.clone(), "test"), locks)
    }

    #[tokio::test]
    async fn delegate_mints_owner_scoped_nonrenewable_cert() {
        let (d, _locks) = delegator();
        let creds = d
            .delegate(
                &owner(&["viewer", "dev"]),
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(600),
            )
            .await
            .unwrap();
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&creds.cert_pem).unwrap()).unwrap();
        assert_eq!(parsed.identity.username, "alice");
        assert_eq!(parsed.identity.roles, vec!["viewer"]);
        assert!(!parsed.renewable);
        assert_eq!(parsed.bot_name, None);
        assert_eq!(parsed.route_to_app.unwrap().name, "pathway/pw-1");
        assert!(!creds.ca_pem.is_empty());
    }

    #[tokio::test]
    async fn delegate_rejects_role_owner_lacks() {
        let (d, _locks) = delegator();
        let r = d
            .delegate(
                &owner(&["viewer"]),
                vec!["admin".into()],
                "pw-1",
                Duration::from_secs(600),
            )
            .await;
        assert!(matches!(r, Err(Error::AccessDenied(_))));
    }

    #[tokio::test]
    async fn delegate_refuses_privileged_roles_even_if_owned() {
        let (d, _locks) = delegator();
        // The owner holds admin, but admin must never be delegated into a Pathway.
        for role in ["admin", "bot", "pathways-orchestrator", "proxy"] {
            let r = d
                .delegate(
                    &owner(&[role]),
                    vec![role.into()],
                    "pw-1",
                    Duration::from_secs(600),
                )
                .await;
            assert!(
                matches!(r, Err(Error::AccessDenied(_))),
                "{role} must be denied"
            );
        }
    }

    #[tokio::test]
    async fn delegate_clamps_ttl_to_max() {
        let backend = MemoryBackend::new();
        let ca =
            Arc::new(CertAuthority::new("test", Encryptor::from_master(b"k").unwrap()).unwrap());
        let locks = Arc::new(BackendLockStore::new(backend));
        let d = CaDelegator::with_max_ttl(ca, locks, "test", Duration::from_secs(60));
        // Request a 10-hour Pathway; the cert must be clamped to ~60s.
        let creds = d
            .delegate(
                &owner(&["viewer"]),
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(36_000),
            )
            .await
            .unwrap();
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&creds.cert_pem).unwrap()).unwrap();
        let remaining = parsed
            .not_after
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        assert!(
            remaining <= Duration::from_secs(300),
            "delegated cert TTL must be clamped to the max, got {remaining:?}"
        );
    }

    #[tokio::test]
    async fn delegate_refuses_locked_owner() {
        let (d, locks) = delegator();
        locks
            .create(Lock {
                target: "alice".into(),
                reason: "t".into(),
                expires_at: None,
            })
            .await
            .unwrap();
        let r = d
            .delegate(
                &owner(&["viewer"]),
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(600),
            )
            .await;
        assert!(r.is_err());
    }
}

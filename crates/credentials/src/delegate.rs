//! The co-located Pathways caller uses the same authority as HTTP credential derivation.

use crate::CredentialAuthority;
use async_trait::async_trait;
use pw_errs::Result;
use pw_identity::AuthContext;
use pw_pathways::{DelegatedCreds, Delegator};
use std::time::Duration;

#[async_trait]
impl Delegator for CredentialAuthority {
    async fn delegate(
        &self,
        owner: &AuthContext,
        roles: Vec<String>,
        pathway_id: &str,
        ttl: Duration,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<DelegatedCreds> {
        self.bind(owner)?
            .delegate(roles, pathway_id, ttl, operation_id, checks)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CredentialAuthorityDeps, TtlCaps};
    use pw_audit::{AuditEvent, AuditIntent, BackendLog};
    use pw_backend::MemoryBackend;
    use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_errs::Error;
    use pw_identity::parse_cert_der;
    use pw_locks::{BackendLockStore, Lock, LockStore};
    use pw_rbac::{BackendRoleStore, Role};
    use pw_test_support::{certificate_transport, required, TestResult};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    fn role(name: &str) -> Role {
        Role {
            name: name.into(),
            allow: Vec::new(),
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }
    }

    async fn fixture(
        parent_roles: &[&str],
        parent_ttl: Duration,
        caps: TtlCaps,
    ) -> TestResult<(
        CredentialAuthority,
        Arc<dyn Issuer>,
        Arc<BackendLockStore>,
        Arc<BackendLog>,
        pw_ca::CertPair,
    )> {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let ca = Arc::new(
            CertAuthority::load_or_init(
                "test",
                Encryptor::from_master(b"k")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
        let roles = BackendRoleStore::new(
            backend.clone(),
            audit.clone(),
            vec![role("viewer"), role("dev")],
        )
        .await?;
        let authority = CredentialAuthority::new(CredentialAuthorityDeps {
            ca: ca.clone(),
            backend: backend.clone(),
            audit: audit.clone(),
            locks: locks.clone(),
            web_sessions: None,
            checker: roles.checker(),
            roles,
            trust: Arc::new(pw_federation::TrustStore::new(backend)),
            cluster: "test".into(),
            caps,
        })?;
        let parent = ca
            .issue_tls(TlsCertReq {
                operation_id: "delegate-parent".into(),
                actor: "test".into(),
                username: "alice".into(),
                roles: parent_roles.iter().map(|role| (*role).into()).collect(),
                traits: Default::default(),
                cluster: "test".into(),
                ttl: parent_ttl,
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
        Ok((authority, ca, locks, audit, parent))
    }

    async fn owner(ca: &dyn Issuer, parent: &pw_ca::CertPair) -> TestResult<AuthContext> {
        let transport = certificate_transport(ca, parent).await?;
        Ok(required(
            transport.auth_context().cloned(),
            "parent auth context",
        )?)
    }

    #[tokio::test]
    async fn delegate_mints_owner_scoped_nonrenewable_cert() -> TestResult {
        let (authority, ca, _locks, _audit, parent) = fixture(
            &["viewer", "dev"],
            Duration::from_secs(3600),
            TtlCaps::default(),
        )
        .await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let creds = authority
            .delegate(
                &auth,
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(600),
                "delegate-mint",
                Vec::new(),
            )
            .await?;
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&creds.cert_pem)?)?;
        assert_eq!(parsed.identity.username, "alice");
        assert_eq!(parsed.identity.roles, vec!["viewer"]);
        assert!(!parsed.renewable);
        assert_eq!(
            parsed
                .route_to_app
                .as_ref()
                .map(|route| route.name.as_str()),
            Some("pathway/pw-1")
        );
        Ok(())
    }

    #[tokio::test]
    async fn delegate_rejects_role_owner_lacks() -> TestResult {
        let (authority, ca, _locks, _audit, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), TtlCaps::default()).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let result = authority
            .delegate(
                &auth,
                vec!["dev".into()],
                "pw-1",
                Duration::from_secs(600),
                "delegate-denied-role",
                Vec::new(),
            )
            .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn delegate_refuses_privileged_roles_even_if_owned() -> TestResult {
        let (authority, ca, _locks, _audit, parent) =
            fixture(&["admin"], Duration::from_secs(3600), TtlCaps::default()).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        for privileged in ["admin", "bot", "pathways-orchestrator", "proxy"] {
            let result = authority
                .delegate(
                    &auth,
                    vec![privileged.into()],
                    "pw-1",
                    Duration::from_secs(600),
                    "delegate-denied-privileged",
                    Vec::new(),
                )
                .await;
            assert!(
                matches!(result, Err(Error::AccessDenied(_))),
                "{privileged} must be denied"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn delegate_clamps_ttl_to_configured_cap() -> TestResult {
        let mut caps = TtlCaps::default();
        caps.pathway = Duration::from_secs(60);
        let (authority, ca, _locks, _audit, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), caps).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let creds = authority
            .delegate(
                &auth,
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(36_000),
                "delegate-clamp",
                Vec::new(),
            )
            .await?;
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&creds.cert_pem)?)?;
        let remaining = parsed
            .not_after
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        assert!(remaining <= Duration::from_secs(60));
        Ok(())
    }

    #[tokio::test]
    async fn delegate_refuses_locked_owner() -> TestResult {
        let (authority, ca, locks, audit, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), TtlCaps::default()).await?;
        locks
            .create_audited(
                Lock {
                    target: "alice".into(),
                    reason: "test".into(),
                    expires_at: None,
                },
                audit.clone(),
                AuditIntent::new(
                    AuditEvent::new("test.lock_created").for_operation("delegate-lock", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let result = authority
            .delegate(
                &auth,
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(600),
                "delegate-locked",
                Vec::new(),
            )
            .await;
        assert!(result.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn pathway_scoped_credential_cannot_delegate_again() -> TestResult {
        let (authority, ca, _locks, _audit, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), TtlCaps::default()).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let creds = authority
            .delegate(
                &auth,
                vec!["viewer".into()],
                "pw-1",
                Duration::from_secs(600),
                "delegate-scoped",
                Vec::new(),
            )
            .await?;
        let scoped_pair = pw_ca::CertPair {
            cert_pem: creds.cert_pem,
            key_pem: creds.key_pem,
            release_ref: pw_audit::ReleaseRef {
                operation_id: "delegate-scoped".into(),
                phase: "outcome".into(),
            },
        };
        let scoped = owner(ca.as_ref(), &scoped_pair).await?;
        let result = authority
            .delegate(
                &scoped,
                vec!["viewer".into()],
                "pw-2",
                Duration::from_secs(600),
                "delegate-nested",
                Vec::new(),
            )
            .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn parent_expiry_bounds_requested_ttl() -> TestResult {
        let (authority, ca, _locks, _audit, parent) =
            fixture(&["viewer"], Duration::from_secs(30), TtlCaps::default()).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let creds = authority
            .delegate(
                &auth,
                vec!["viewer".into()],
                "pw-expiry",
                Duration::from_secs(300),
                "delegate-expiry",
                Vec::new(),
            )
            .await?;
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&creds.cert_pem)?)?;
        assert!(parsed.not_after <= auth.expires_at());
        Ok(())
    }

    fn unscoped_request(source: &AuthContext, operation_id: &str) -> TlsCertReq {
        TlsCertReq {
            operation_id: operation_id.into(),
            actor: source.identity().username.clone(),
            username: source.identity().username.clone(),
            roles: source.identity().roles.clone(),
            traits: source.identity().traits.clone(),
            cluster: "test".into(),
            ttl: Duration::from_secs(86400),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: source.identity().mfa_verified,
            host_binding: None,
            checks: Vec::new(),
        }
    }

    #[tokio::test]
    async fn direct_tls_derivation_enforces_configured_cap() -> TestResult {
        let caps = TtlCaps {
            renewal: Duration::from_secs(60),
            ..TtlCaps::default()
        };
        let (authority, ca, _, _, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), caps).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let before = SystemTime::now();
        let child = authority
            .bind(&auth)?
            .derive_tls(
                crate::Purpose::Tls,
                unscoped_request(&auth, "bounded-direct-tls"),
            )
            .await?;
        let child = parse_cert_der(&pw_ca::pem_to_der(&child.cert_pem)?)?;
        assert!(child.not_after <= before + Duration::from_secs(60));
        Ok(())
    }

    #[tokio::test]
    async fn refreshed_transport_replays_without_extending_derived_authority() -> TestResult {
        let (authority, ca, _, _, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), TtlCaps::default()).await?;
        let source = owner(ca.as_ref(), &parent).await?;
        let now = SystemTime::now();
        let first_view = source.shorten_deadline(now + Duration::from_secs(120));
        let refreshed_view = source.shorten_deadline(now + Duration::from_secs(240));
        let first = authority
            .bind(&first_view)?
            .derive_tls(
                crate::Purpose::Kubernetes,
                unscoped_request(&first_view, "recovered-kube"),
            )
            .await?;
        let replay = authority
            .bind(&refreshed_view)?
            .derive_tls(
                crate::Purpose::Kubernetes,
                unscoped_request(&refreshed_view, "recovered-kube"),
            )
            .await;
        assert!(
            matches!(replay, Err(pw_errs::Error::Indeterminate(operation)) if operation == "recovered-kube")
        );
        let status = ca
            .operation_status("recovered-kube", &source.identity().username)
            .await?;
        assert_eq!(
            status.public_certificate.as_deref(),
            Some(first.cert_pem.as_str())
        );
        let child = parse_cert_der(&pw_ca::pem_to_der(&first.cert_pem)?)?;
        assert!(child.not_after <= first_view.expires_at());
        Ok(())
    }

    #[tokio::test]
    async fn current_mfa_policy_blocks_previously_unverified_source() -> TestResult {
        let (authority, ca, _, _, parent) =
            fixture(&["step-up"], Duration::from_secs(3600), TtlCaps::default()).await?;
        pw_adminops::roles::put(
            &authority.deps.roles,
            &authority.deps.audit,
            "admin",
            role("step-up"),
            "initial-mfa-policy",
            Vec::new(),
        )
        .await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        authority
            .bind(&auth)?
            .derive_tls(
                crate::Purpose::Tls,
                unscoped_request(&auth, "before-mfa-policy-change"),
            )
            .await?;
        pw_adminops::roles::put(
            &authority.deps.roles,
            &authority.deps.audit,
            "admin",
            Role {
                require_mfa: true,
                ..role("step-up")
            },
            "require-current-mfa",
            Vec::new(),
        )
        .await?;
        let result = authority
            .bind(&auth)?
            .derive_tls(
                crate::Purpose::Tls,
                unscoped_request(&auth, "unverified-direct-tls"),
            )
            .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        assert!(matches!(
            ca.operation_status("unverified-direct-tls", "alice").await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn verified_tls_without_accepted_parent_outcome_cannot_start_signing() -> TestResult {
        let (authority, ca, _, _, parent) =
            fixture(&["viewer"], Duration::from_secs(3600), TtlCaps::default()).await?;
        let auth = owner(ca.as_ref(), &parent).await?;
        let fingerprint = required(auth.certificate_fingerprint(), "verified leaf fingerprint")?;
        authority
            .deps
            .backend
            .delete(&format!("/ca/credential-origins/{fingerprint}"))
            .await?;
        let result = authority
            .bind(&auth)?
            .derive_tls(
                crate::Purpose::Tls,
                unscoped_request(&auth, "missing-parent-outcome"),
            )
            .await;
        assert!(result.is_err());
        assert!(matches!(
            ca.operation_status("missing-parent-outcome", "alice").await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }
}

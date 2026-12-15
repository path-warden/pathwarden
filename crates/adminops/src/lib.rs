//! Shared admin command cores (specs/resources-console; Requirement 9).
//!
//! Operations reachable from *both* the CLI (`pathwardctl` → the auth service) and the web console
//! (the SPA → the webadmin service) live here exactly once, so the two front doors can never drift in
//! behavior, validation, or audit. Each service keeps only a thin handler doing its own
//! authentication/authorization and presentation projection, delegating the operation itself to a
//! function in this crate.
//!
//! The first module, [`relays`], is the relay-provisioning core (the "Add Relay" flow); later modules
//! migrate the existing duplicated operations (roles, locks, audit, federation, pathways).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod accounts;
pub mod audit_ops;
pub mod database_resources;
pub mod federation;
pub mod leaf_admin;
pub mod locks;
pub mod relays;
pub mod roles;
pub mod okta;
pub mod actions;
pub mod sso;
pub mod sso_command;
pub mod workforce;
pub mod telemetry;
mod sso_secret_policy;
pub mod upgrades;

use pw_backend::Condition;
use pw_errs::{Error, Result};

/// Audit operation metadata shared by mutating admin operations.
pub struct OperationContext {
    pub operation_id: String,
    pub checks: Vec<Condition>,
}
/// Generate a random 256-bit token secret as hex. The single definition shared by every minting flow
/// (Requirement 9.4), replacing the copies previously duplicated in both services.
pub fn random_token() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 32];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| Error::internal("rng failure"))?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    use pw_audit::{BackendLog, Log};
    use pw_backend::MemoryBackend;
    use pw_locks::{BackendLockStore, LockStore};
    use pw_rbac::{BackendRoleStore, Role, RoleStore};
    use pw_test_support::TestResult;
    use std::sync::Arc;

    #[test]
    fn random_token_is_64_hex_chars() -> TestResult {
        let t = random_token()?;
        assert_eq!(t.len(), 64, "256 bits = 32 bytes = 64 hex chars");
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
        // Two draws differ (overwhelmingly).
        assert_ne!(t, random_token()?);
        Ok(())
    }

    #[tokio::test]
    async fn roles_create_list_delete_with_audit() -> TestResult {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let store: Arc<dyn RoleStore> =
            BackendRoleStore::new(backend, audit.clone(), Vec::new()).await?;
        let role = Role {
            name: "echo".into(),
            allow: vec![],
            deny: vec![],
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        roles::create(
            &store,
            &audit,
            "admin",
            role.clone(),
            "role-create",
            Vec::new(),
        )
        .await?;
        assert!(store.get("echo").await?.is_some());
        assert!(roles::list(&store)
            .await?
            .iter()
            .any(|r| r.role.name == "echo"));
        // Duplicate is rejected.
        assert!(matches!(
            roles::create(&store, &audit, "admin", role, "role-duplicate", Vec::new()).await,
            Err(Error::AlreadyExists(_))
        ));
        roles::delete(&store, &audit, "admin", "echo", "role-delete", Vec::new()).await?;
        assert!(store.get("echo").await?.is_none());
        // Both create and delete were audited with the actor.
        let created = audit.search(Some("role.created".into()), 10).await?;
        assert_eq!(created.len(), 1);
        assert_eq!(
            created[0].fields.get("actor").map(|s| s.as_str()),
            Some("admin")
        );
        Ok(())
    }

    #[tokio::test]
    async fn locks_create_supports_ttl_from_either_door() -> TestResult {
        let backend = MemoryBackend::new();
        let locks: Arc<dyn LockStore> = Arc::new(BackendLockStore::new(backend.clone()).await?);
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        // No TTL.
        locks::create(
            &locks,
            &audit,
            "admin",
            "user-a",
            "",
            0,
            OperationContext {
                operation_id: "lock-create-a".to_owned(),
                checks: Vec::new(),
            },
        )
        .await?;
        // With TTL (the converged behavior available from both doors now).
        locks::create(
            &locks,
            &audit,
            "admin",
            "user-b",
            "abuse",
            60,
            OperationContext {
                operation_id: "lock-create-b".to_owned(),
                checks: Vec::new(),
            },
        )
        .await?;
        let all = locks::list(&locks).await?;
        assert_eq!(all.len(), 2);
        // Empty target rejected.
        assert!(matches!(
            locks::create(
                &locks,
                &audit,
                "admin",
                "  ",
                "",
                0,
                OperationContext {
                    operation_id: "lock-invalid".to_owned(),
                    checks: Vec::new(),
                }
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        locks::delete(&locks, &audit, "admin", "user-a", "lock-delete", Vec::new()).await?;
        assert_eq!(locks::list(&locks).await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn federation_mint_gated_on_persistent_ca() -> TestResult {
        let backend = MemoryBackend::new();
        let fed = Arc::new(pw_federation::FederationTokens::new(backend.clone()));
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        assert!(matches!(
            federation::mint_token(
                &fed,
                &audit,
                "admin",
                false,
                0,
                "federation-rejected",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        // Minted (default TTL) with a persistent CA.
        let token = federation::mint_token(
            &fed,
            &audit,
            "admin",
            true,
            0,
            "federation-mint",
            Vec::new(),
        )
        .await?;
        assert_eq!(token.len(), 64);
        Ok(())
    }

    #[tokio::test]
    async fn database_resource_operations_share_validation_and_audit() -> TestResult {
        let backend = MemoryBackend::new();
        let store = pw_database::DatabaseResourceStore::new(backend.clone());
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        let resource = pw_database::DatabaseResource {
            name: "payments".into(),
            enabled: true,
            protocol: pw_database::DatabaseProtocol::PostgreSql,
            relay_selector: pw_database::RelaySelector::Named("relay-a".into()),
            upstream: pw_database::UpstreamEndpoint {
                host: "postgres.internal".into(),
                port: 5432,
            },
            tls: pw_database::TlsPolicy {
                server_name: "postgres.internal".into(),
                ca_bundle_ref: "payments-ca".into(),
            },
            identity_mapping: pw_database::IdentityMapping::Fixed("reader".into()),
            database_policy: pw_database::DatabaseNamePolicy::Exact(["payments".into()].into()),
            credential_provider: "payments-client-ca".into(),
            session_policy: pw_database::SessionPolicy {
                max_ttl_secs: 60,
                terminate_existing_on_security_change: true,
            },
            capture_policy: pw_database::CapturePolicy::default(),
        };
        let created =
            database_resources::create(&store, &audit, "admin", resource, "db-create", Vec::new())
                .await?;
        let disabled = database_resources::disable(
            &store,
            &audit,
            "admin",
            "payments",
            &created.revision,
            "db-disable",
            Vec::new(),
        )
        .await?;
        database_resources::delete(
            &store,
            &audit,
            "admin",
            "payments",
            &disabled.revision,
            "db-delete",
            Vec::new(),
        )
        .await?;
        assert!(store.get("payments").await.is_err());
        assert_eq!(
            audit
                .search(Some("database_resource.created".into()), 10)
                .await?
                .len(),
            1
        );
        assert_eq!(
            audit
                .search(Some("database_resource.deleted".into()), 10)
                .await?
                .len(),
            1
        );
        Ok(())
    }
}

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

pub mod audit_ops;
pub mod federation;
pub mod leaf_admin;
pub mod locks;
pub mod relays;
pub mod roles;
pub mod sso;
pub mod upgrades;

use pw_errs::{Error, Result};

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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use pw_audit::{BufferLog, Log};
    use pw_backend::MemoryBackend;
    use pw_locks::{BackendLockStore, LockStore};
    use pw_rbac::{BackendRoleStore, Role, RoleStore};
    use std::sync::Arc;

    #[test]
    fn random_token_is_64_hex_chars() {
        let t = random_token().unwrap();
        assert_eq!(t.len(), 64, "256 bits = 32 bytes = 64 hex chars");
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
        // Two draws differ (overwhelmingly).
        assert_ne!(t, random_token().unwrap());
    }

    #[tokio::test]
    async fn roles_create_list_delete_with_audit() {
        let backend = MemoryBackend::new();
        let store: Arc<dyn RoleStore> =
            BackendRoleStore::new(backend.clone(), Vec::new()).await.unwrap();
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
        let role = Role {
            name: "echo".into(),
            allow: vec![],
            deny: vec![],
        session_ttl: None,
        require_mfa: false,
        };
        roles::create(&store, &audit, "admin", role.clone()).await.unwrap();
        assert!(store.get("echo").await.unwrap().is_some());
        assert!(roles::list(&store).await.unwrap().iter().any(|r| r.role.name == "echo"));
        // Duplicate is rejected.
        let err = roles::create(&store, &audit, "admin", role).await.unwrap_err();
        assert!(matches!(err, Error::AlreadyExists(_)));
        roles::delete(&store, &audit, "admin", "echo").await.unwrap();
        assert!(store.get("echo").await.unwrap().is_none());
        // Both create and delete were audited with the actor.
        let created = audit.search(Some("role.created".into()), 10).await.unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].fields.get("actor").map(|s| s.as_str()), Some("admin"));
    }

    #[tokio::test]
    async fn locks_create_supports_ttl_from_either_door() {
        let backend = MemoryBackend::new();
        let locks: Arc<dyn LockStore> = Arc::new(BackendLockStore::new(backend));
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
        // No TTL.
        locks::create(&locks, &audit, "admin", "user-a", "", 0).await.unwrap();
        // With TTL (the converged behavior available from both doors now).
        locks::create(&locks, &audit, "admin", "user-b", "abuse", 60).await.unwrap();
        let all = locks::list(&locks).await.unwrap();
        assert_eq!(all.len(), 2);
        // Empty target rejected.
        assert!(matches!(
            locks::create(&locks, &audit, "admin", "  ", "", 0).await,
            Err(Error::BadParameter(_))
        ));
        locks::delete(&locks, &audit, "admin", "user-a").await.unwrap();
        assert_eq!(locks::list(&locks).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn federation_mint_gated_on_persistent_ca() {
        let backend = MemoryBackend::new();
        let fed = Arc::new(pw_federation::FederationTokens::new(backend));
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
        // Refused without a persistent CA.
        assert!(matches!(
            federation::mint_token(&fed, &audit, "admin", false, 0).await,
            Err(Error::BadParameter(_))
        ));
        // Minted (default TTL) with a persistent CA.
        let token = federation::mint_token(&fed, &audit, "admin", true, 0).await.unwrap();
        assert_eq!(token.len(), 64);
    }
}

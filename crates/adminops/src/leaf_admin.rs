//! Leaf-side executor for root→leaf administrative operations (Requirement 16).
//!
//! When a root delivers an admin op to a leaf over the trusted-cluster tunnel, the leaf runs it here:
//! it first [`authorize_root_admin`](pw_federation::admin::authorize_root_admin)s the request
//! fail-closed (accept only from the enabled trusted root), then executes it against the leaf's OWN
//! role/lock stores via the same [`crate::roles`]/[`crate::locks`] cores a local admin uses — so the
//! behavior, validation, and audit trail are identical, and the root can never reach past these
//! vetted operations into arbitrary leaf state. The audit actor is `root:<cluster>` for provenance.

use crate::{locks, roles, sso};
use pw_audit::Log;
use pw_backend::Backend;
use pw_errs::{Error, Result};
use pw_federation::admin::{authorize_root_admin, LeafAdminOp, LeafAdminRequest};
use pw_federation::TrustedCluster;
use pw_locks::LockStore;
use pw_rbac::{Role, RoleStore, Rule};
use std::sync::Arc;

/// Authorize (fail-closed) then execute a root-originated admin op against the leaf's own stores.
/// Requirement 16.1-16.2 (roles/locks) and 17.1 (SSO connectors). A denied authorization returns
/// before any store mutation.
pub async fn execute_leaf_admin(
    req: &LeafAdminRequest,
    trusted_root: Option<&TrustedCluster>,
    backend: &Arc<dyn Backend>,
    roles_store: &Arc<dyn RoleStore>,
    locks_store: &Arc<dyn LockStore>,
    audit: &Arc<dyn Log>,
) -> Result<()> {
    authorize_root_admin(trusted_root, &req.from_cluster)?;
    let actor = format!("root:{}", req.from_cluster);
    match &req.op {
        LeafAdminOp::PutRole { name, allow_json } => {
            let allow: Vec<Rule> = serde_json::from_str(allow_json)
                .map_err(|e| Error::bad_parameter(format!("allow rules: {e}")))?;
            // Atomic create-or-replace so a re-pushed role from the root is idempotent and cannot
            // race a concurrent push (single backend write, not a get→delete→create dance).
            roles::put(
                roles_store,
                audit,
                &actor,
                Role {
                    name: name.clone(),
                    allow,
                    deny: Vec::new(),
                    session_ttl: None,
                    require_mfa: false,
                },
            )
            .await
        }
        LeafAdminOp::DeleteRole { name } => roles::delete(roles_store, audit, &actor, name).await,
        LeafAdminOp::CreateLock {
            target,
            reason,
            ttl_secs,
        } => locks::create(locks_store, audit, &actor, target, reason, *ttl_secs).await,
        LeafAdminOp::DeleteLock { target } => {
            locks::delete(locks_store, audit, &actor, target).await
        }
        LeafAdminOp::PutSsoConnector { name, config_json } => {
            sso::put_connector(backend, name, config_json).await?;
            audit
                .emit(
                    pw_audit::AuditEvent::new("sso.connector_provisioned")
                        .with("actor", &actor)
                        .with("connector", name),
                )
                .await?;
            Ok(())
        }
        LeafAdminOp::DeleteSsoConnector { name } => {
            sso::delete_connector(backend, name).await?;
            audit
                .emit(
                    pw_audit::AuditEvent::new("sso.connector_removed")
                        .with("actor", &actor)
                        .with("connector", name),
                )
                .await?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BufferLog;
    use pw_backend::MemoryBackend;
    use pw_federation::{admin::LeafAdminRequest, RoleMap};
    use pw_locks::BackendLockStore;
    use pw_rbac::BackendRoleStore;
    use pw_test_support::TestResult;
    use std::time::SystemTime;

    fn trusted(name: &str) -> TrustedCluster {
        TrustedCluster {
            name: name.to_string(),
            root_proxy_addr: "root:443".into(),
            tunnel_addr: "root:3024".into(),
            enabled: true,
            role_map: RoleMap(Vec::new()),
            root_user_ca_pems: Vec::new(),
            root_host_ca_pems: Vec::new(),
            created_at: SystemTime::UNIX_EPOCH,
        }
    }

    async fn stores() -> TestResult<(
        Arc<dyn Backend>,
        Arc<dyn RoleStore>,
        Arc<dyn LockStore>,
        Arc<dyn Log>,
    )> {
        let backend = MemoryBackend::new();
        let roles: Arc<dyn RoleStore> = BackendRoleStore::new(backend.clone(), Vec::new()).await?;
        let locks: Arc<dyn LockStore> = Arc::new(BackendLockStore::new(backend.clone()));
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
        Ok((backend, roles, locks, audit))
    }

    #[tokio::test]
    async fn root_can_put_and_replace_a_role_on_the_leaf() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq");
        let req = LeafAdminRequest {
            from_cluster: "hq".into(),
            op: LeafAdminOp::PutRole {
                name: "svc".into(),
                allow_json: r#"[{"resources":["app"],"actions":["read"]}]"#.into(),
            },
        };
        execute_leaf_admin(&req, Some(&root), &backend, &roles, &locks, &audit).await?;
        assert!(roles.get("svc").await?.is_some());
        // Re-push is idempotent (atomic upsert), not an AlreadyExists error.
        execute_leaf_admin(&req, Some(&root), &backend, &roles, &locks, &audit).await?;
        // Audited with the root as actor.
        let upserted = audit.search(Some("role.upserted".into()), 10).await?;
        assert_eq!(upserted.len(), 2, "both pushes audited");
        assert_eq!(
            upserted[0].fields.get("actor").map(|s| s.as_str()),
            Some("root:hq")
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_foreign_cluster_is_denied_before_any_mutation() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq");
        let req = LeafAdminRequest {
            from_cluster: "evil".into(),
            op: LeafAdminOp::PutRole {
                name: "backdoor".into(),
                allow_json: "[]".into(),
            },
        };
        assert!(
            execute_leaf_admin(&req, Some(&root), &backend, &roles, &locks, &audit)
                .await
                .is_err()
        );
        // Fail-closed: the role was never created.
        assert!(roles.get("backdoor").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn root_can_manage_leaf_locks() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq");
        let lock = LeafAdminRequest {
            from_cluster: "hq".into(),
            op: LeafAdminOp::CreateLock {
                target: "mallory".into(),
                reason: "abuse".into(),
                ttl_secs: 0,
            },
        };
        execute_leaf_admin(&lock, Some(&root), &backend, &roles, &locks, &audit).await?;
        assert_eq!(locks.list().await?.len(), 1);
        let unlock = LeafAdminRequest {
            from_cluster: "hq".into(),
            op: LeafAdminOp::DeleteLock {
                target: "mallory".into(),
            },
        };
        execute_leaf_admin(&unlock, Some(&root), &backend, &roles, &locks, &audit).await?;
        assert_eq!(locks.list().await?.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn root_provisions_an_sso_connector_to_the_leaf() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq");
        let req = LeafAdminRequest {
            from_cluster: "hq".into(),
            op: LeafAdminOp::PutSsoConnector {
                name: "okta".into(),
                config_json: r#"{"issuer":"https://okta.example.com","client_id":"c","client_secret":"s","roles":["viewer"]}"#.into(),
            },
        };
        execute_leaf_admin(&req, Some(&root), &backend, &roles, &locks, &audit).await?;
        assert_eq!(
            crate::sso::list_connectors(&backend).await?,
            vec!["okta".to_string()]
        );
        // A foreign cluster cannot provision an SSO connector.
        let evil = LeafAdminRequest {
            from_cluster: "evil".into(),
            op: LeafAdminOp::DeleteSsoConnector {
                name: "okta".into(),
            },
        };
        assert!(
            execute_leaf_admin(&evil, Some(&root), &backend, &roles, &locks, &audit)
                .await
                .is_err()
        );
        assert_eq!(
            crate::sso::list_connectors(&backend).await?.len(),
            1,
            "foreign delete denied"
        );
        Ok(())
    }
}

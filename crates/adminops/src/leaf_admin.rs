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
use std::collections::BTreeSet;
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
    context: crate::OperationContext,
) -> Result<()> {
    authorize_root_admin(trusted_root, &req.from_cluster)?;
    let actor = format!("root:{}", req.from_cluster);
    let operation_id = &context.operation_id;
    let checks = context.checks;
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
                    delegated_step_up: Vec::new(),
                    require_mfa: false,
                },
                operation_id,
                checks.clone(),
            )
            .await
        }
        LeafAdminOp::DeleteRole { name } => {
            roles::delete(
                roles_store,
                audit,
                &actor,
                name,
                operation_id,
                checks.clone(),
            )
            .await
        }
        LeafAdminOp::CreateLock {
            target,
            reason,
            ttl_secs,
        } => {
            locks::create(
                locks_store,
                audit,
                &actor,
                target,
                reason,
                *ttl_secs,
                crate::OperationContext {
                    operation_id: operation_id.to_owned(),
                    checks: checks.clone(),
                },
            )
            .await
        }
        LeafAdminOp::DeleteLock { target } => {
            locks::delete(
                locks_store,
                audit,
                &actor,
                target,
                operation_id,
                checks.clone(),
            )
            .await
        }
        LeafAdminOp::PutSsoConnector { resource } => {
            let role_names = roles_store
                .list()
                .await?
                .into_iter()
                .map(|stored| stored.role.name)
                .collect::<BTreeSet<_>>();
            sso::put_connector(
                backend,
                resource,
                &role_names,
                audit,
                &actor,
                crate::OperationContext {
                    operation_id: operation_id.to_owned(),
                    checks: checks.clone(),
                },
            )
            .await?;
            Ok(())
        }
        LeafAdminOp::DeleteSsoConnector { name, revision } => {
            let role_names = roles_store
                .list()
                .await?
                .into_iter()
                .map(|stored| stored.role.name)
                .collect::<BTreeSet<_>>();
            sso::delete_connector(
                backend,
                name,
                *revision,
                &role_names,
                audit,
                &actor,
                crate::OperationContext {
                    operation_id: operation_id.to_owned(),
                    checks,
                },
            )
            .await?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_federation::{admin::LeafAdminRequest, RoleMap};
    use pw_locks::BackendLockStore;
    use pw_rbac::BackendRoleStore;
    use pw_test_support::TestResult;
    use std::time::SystemTime;

    async fn trusted(name: &str) -> TestResult<TrustedCluster> {
        let backend = MemoryBackend::new();
        let ca = pw_ca::CertAuthority::load_or_init(
            name,
            pw_ca::Encryptor::from_master(b"leaf-admin")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend)),
        )
        .await?;
        Ok(TrustedCluster {
            name: name.to_string(),
            root_proxy_addr: "root:443".into(),
            tunnel_addr: "root:3024".into(),
            enabled: true,
            role_map: RoleMap(Vec::new()),
            root_trust: ca.trust_view(pw_ca::CaType::Tls).await?.into_signed(),
            root_recovery_ca_pem: ca.recovery_anchor().await?,
            created_at: SystemTime::UNIX_EPOCH,
        })
    }

    async fn stores() -> TestResult<(
        Arc<dyn Backend>,
        Arc<dyn RoleStore>,
        Arc<dyn LockStore>,
        Arc<dyn Log>,
    )> {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let roles: Arc<dyn RoleStore> =
            BackendRoleStore::new(backend.clone(), audit.clone(), Vec::new()).await?;
        let locks: Arc<dyn LockStore> = Arc::new(BackendLockStore::new(backend.clone()).await?);
        Ok((backend, roles, locks, audit))
    }

    #[tokio::test]
    async fn root_role_retries_do_not_reapply_superseded_policy() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq").await?;
        let req = LeafAdminRequest {
            from_cluster: "hq".into(),
            operation_id: "role-put".into(),
            op: LeafAdminOp::PutRole {
                name: "svc".into(),
                allow_json: r#"[{"resources":["app"],"actions":["read"]}]"#.into(),
            },
        };
        execute_leaf_admin(
            &req,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "role-put".into(), checks: Vec::new() },
        )
        .await?;
        assert!(roles.get("svc").await?.is_some());
        // Retrying the same operation reuses its accepted audit evidence.
        execute_leaf_admin(
            &req,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "role-put".into(), checks: Vec::new() },
        )
        .await?;
        // Audited with the root as actor.
        let upserted = audit.search(Some("role.upserted".into()), 10).await?;
        assert_eq!(upserted.len(), 1, "one accepted event per operation");
        assert_eq!(
            upserted[0].fields.get("actor").map(|s| s.as_str()),
            Some("root:hq")
        );
        let mut changed = LeafAdminRequest {
            from_cluster: "hq".into(),
            operation_id: "role-put".into(),
            op: LeafAdminOp::PutRole {
                name: "svc".into(),
                allow_json: "[]".into(),
            },
        };
        assert!(matches!(
            execute_leaf_admin(
                &changed,
                Some(&root),
                &backend,
                &roles,
                &locks,
                &audit,
                crate::OperationContext { operation_id: changed.operation_id.clone(), checks: Vec::new() },
            )
            .await,
            Err(Error::AlreadyExists(_))
        ));
        changed.operation_id = "role-replace".into();
        execute_leaf_admin(
            &changed,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: changed.operation_id.clone(), checks: Vec::new() },
        )
        .await?;
        let replacement = roles.get("svc").await?;
        execute_leaf_admin(
            &req,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: req.operation_id.clone(), checks: Vec::new() },
        )
        .await?;
        assert_eq!(
            roles.get("svc").await?,
            replacement,
            "retry cannot restore old grants"
        );
        roles::delete(&roles, &audit, "root:hq", "svc", "role-delete", Vec::new()).await?;
        roles::delete(&roles, &audit, "root:hq", "svc", "role-delete", Vec::new()).await?;
        assert_eq!(roles.get("svc").await?, None);
        changed.operation_id = "role-recreate".into();
        execute_leaf_admin(
            &changed,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: changed.operation_id.clone(), checks: Vec::new() },
        )
        .await?;
        let recreated = roles.get("svc").await?;
        roles::delete(&roles, &audit, "root:hq", "svc", "role-delete", Vec::new()).await?;
        assert_eq!(
            roles.get("svc").await?,
            recreated,
            "retry cannot delete a later role"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_foreign_cluster_is_denied_before_any_mutation() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq").await?;
        let req = LeafAdminRequest {
            from_cluster: "evil".into(),
            operation_id: "foreign".into(),
            op: LeafAdminOp::PutRole {
                name: "backdoor".into(),
                allow_json: "[]".into(),
            },
        };
        assert!(execute_leaf_admin(
            &req,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "foreign".into(), checks: Vec::new() }
        )
        .await
        .is_err());
        // Fail-closed: the role was never created.
        assert!(roles.get("backdoor").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn root_can_manage_leaf_locks() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        let root = trusted("hq").await?;
        let lock = LeafAdminRequest {
            from_cluster: "hq".into(),
            operation_id: "lock".into(),
            op: LeafAdminOp::CreateLock {
                target: "mallory".into(),
                reason: "abuse".into(),
                ttl_secs: 0,
            },
        };
        execute_leaf_admin(
            &lock,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "lock".into(), checks: Vec::new() }
        )
        .await?;
        assert_eq!(locks.list().await?.len(), 1);
        let unlock = LeafAdminRequest {
            from_cluster: "hq".into(),
            operation_id: "unlock".into(),
            op: LeafAdminOp::DeleteLock {
                target: "mallory".into(),
            },
        };
        execute_leaf_admin(
            &unlock,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "unlock".into(), checks: Vec::new() }
        )
        .await?;
        assert_eq!(locks.list().await?.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn root_provisions_an_sso_connector_to_the_leaf() -> TestResult {
        let (backend, roles, locks, audit) = stores().await?;
        crate::roles::create(
            &roles,
            &audit,
            "fixture",
            Role {
                name: "viewer".into(),
                allow: Vec::new(),
                deny: Vec::new(),
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
            "fixture-viewer",
            Vec::new(),
        )
        .await?;
        let root = trusted("hq").await?;
        let resource: pw_sso::resource::SsoConnectorResource = serde_json::from_str(
            r#"{
                "schema_version":1,
                "name":"okta",
                "revision":0,
                "kind":"oidc",
                "issuer":"https://okta.example.com",
                "client_id":"client",
                "client_secret":"secret/okta",
                "redirect_uri":"https://proxy.example.com/callback",
                "mappings":[{"claim":"groups","value":"readers","roles":["viewer"]}]
            }"#,
        )?;
        let req = LeafAdminRequest {
            from_cluster: "hq".into(),
            operation_id: "sso-put".into(),
            op: LeafAdminOp::PutSsoConnector {
                resource: Box::new(resource),
            },
        };
        execute_leaf_admin(
            &req,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "sso-put".into(), checks: Vec::new() },
        )
        .await?;
        assert_eq!(
            crate::sso::list_connectors(&backend, &audit, &BTreeSet::from(["viewer".into()]))
                .await?
                .len(),
            1
        );
        // A foreign cluster cannot provision an SSO connector.
        let evil = LeafAdminRequest {
            from_cluster: "evil".into(),
            operation_id: "evil".into(),
            op: LeafAdminOp::DeleteSsoConnector {
                name: "okta".into(),
                revision: 1,
            },
        };
        assert!(execute_leaf_admin(
            &evil,
            Some(&root),
            &backend,
            &roles,
            &locks,
            &audit,
            crate::OperationContext { operation_id: "evil".into(), checks: Vec::new() }
        )
        .await
        .is_err());
        assert_eq!(
            crate::sso::list_connectors(&backend, &audit, &BTreeSet::from(["viewer".into()]))
                .await?
                .len(),
            1,
            "foreign delete denied"
        );
        Ok(())
    }
}

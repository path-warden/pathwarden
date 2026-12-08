//! Fail-closed database-session admission at the proxy ingress.
//!
//! This coordinator deliberately owns policy admission only. Protocol forwarding and relay-channel
//! creation stay outside it, so neither can begin until every mandatory gate has passed.

use std::sync::Arc;

use pw_audit::{events, AuditEvent, AuditIntent, Log};
use pw_backend::{authority::AdmissionChecks, Backend, Batch};
use pw_database::{
    DatabaseOpenV1, DatabaseResource, DatabaseResourceStore, StoredDatabaseResource,
    UpstreamCredentialProvider, UpstreamCredentialRequest, UpstreamCredentialV1,
};
use pw_errs::{Error, Result};
use pw_identity::CertIdentity;
use pw_locks::LockStore;
use pw_rbac::{Action, Checker, Labels, ResourceKind};

/// Dependencies required to admit a database connection. There are no optional production
/// defaults: callers that cannot construct this type must reject database ALPN traffic.
pub struct DatabaseSessionCoordinator {
    resources: DatabaseResourceStore,
    checker: Arc<dyn Checker>,
    backend: Arc<dyn Backend>,
    locks: Arc<dyn LockStore>,
    audit: Arc<dyn Log>,
    credentials: Arc<dyn UpstreamCredentialProvider>,
    revocation: Arc<dyn RevocationReadiness>,
}

/// Reports whether the deployment can deliver mandatory session revocation.
#[async_trait::async_trait]
pub trait RevocationReadiness: Send + Sync {
    async fn ready(&self) -> Result<()>;
}

/// A successfully admitted session. Credentials remain process-memory-only and must be moved
/// directly into the authenticated relay channel by the caller.
#[must_use = "carry checks into the authenticated channel admission boundary"]
pub struct DatabaseAdmission {
    pub resource: StoredDatabaseResource,
    pub upstream_username: String,
    pub credential: UpstreamCredentialV1,
    pub checks: AdmissionChecks,
}

impl DatabaseSessionCoordinator {
    pub fn new(
        backend: Arc<dyn Backend>,
        checker: Arc<dyn Checker>,
        locks: Arc<dyn LockStore>,
        audit: Arc<dyn Log>,
        credentials: Arc<dyn UpstreamCredentialProvider>,
        revocation: Arc<dyn RevocationReadiness>,
    ) -> Self {
        Self {
            resources: DatabaseResourceStore::new(backend.clone()),
            backend,
            checker,
            locks,
            audit,
            credentials,
            revocation,
        }
    }

    /// Apply the fixed admission order before any relay channel or upstream dial can occur.
    pub async fn admit(
        &self,
        identity: &CertIdentity,
        open: &DatabaseOpenV1,
    ) -> Result<DatabaseAdmission> {
        self.revocation.ready().await?;
        let route = identity.route_to_database.as_ref().ok_or_else(|| {
            Error::access_denied("database route certificate extension is required")
        })?;
        let protocol = match open.protocol {
            pw_database::DatabaseProtocol::PostgreSql => "postgresql",
            pw_database::DatabaseProtocol::MySql => "mysql",
        };
        if !route.matches(&open.resource, protocol, &open.session_id) {
            return Err(Error::access_denied(
                "database certificate route does not match admission",
            ));
        }
        let stored = self.resources.get(&open.resource).await?;
        verify_resource(&stored, open)?;
        let mut admission = self
            .checker
            .check_access(
                &identity.identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new(),
            )
            .await?;
        admission.extend(
            self.locks
                .check_guarded(&identity.identity.username)
                .await?,
        );
        admission.add_conditions(vec![stored.authority_condition()]);
        let traits: Vec<(&str, &str)> = identity
            .identity
            .traits
            .iter()
            .flat_map(|(name, values)| values.iter().map(|value| (name.as_str(), value.as_str())))
            .collect();
        let upstream_username =
            stored
                .resource
                .resolve_upstream_user(&traits)
                .ok_or_else(|| {
                    Error::access_denied("database identity mapping does not authorize user")
                })?;
        if upstream_username != open.requested_username
            || !stored.resource.allows_database(&open.requested_database)
        {
            return Err(Error::access_denied(
                "requested database startup mapping is not authorized",
            ));
        }
        admission
            .clone()
            .commit(|conditions| async move {
                let operation_id = format!("database-session:{}", open.session_id);
                // This write is mandatory: failure denies the connection before credential issuance.
                self.audit
                    .commit(
                        AuditIntent::new(
                            AuditEvent::new(events::DATABASE_SESSION_START)
                                .for_operation(&operation_id, "admission")
                                .with("user", &identity.identity.username)
                                .with("resource", &stored.resource.name)
                                .with("session", &open.session_id)
                                .with("database", &open.requested_database)
                                .with("upstream_user", &upstream_username),
                            conditions.clone(),
                            Some(identity.not_after),
                        ),
                        Batch {
                            operation_id,
                            checks: Vec::new(),
                            writes: Vec::new(),
                        },
                    )
                    .await?;
                self.backend.watermark(&conditions).await?;
                let credential = self
                    .credentials
                    .issue(UpstreamCredentialRequest {
                        resource: stored.resource.name.clone(),
                        upstream_username: upstream_username.clone(),
                        session_id: open.session_id.clone(),
                        expires_at: identity.not_after,
                    })
                    .await?;
                self.backend.watermark(&conditions).await?;
                Ok(DatabaseAdmission {
                    resource: stored,
                    upstream_username,
                    credential,
                    checks: admission,
                })
            })
            .await
    }
}

fn verify_resource(stored: &StoredDatabaseResource, open: &DatabaseOpenV1) -> Result<()> {
    let resource: &DatabaseResource = &stored.resource;
    if !resource.enabled {
        return Err(Error::access_denied("database resource is disabled"));
    }
    if resource.protocol != open.protocol {
        return Err(Error::access_denied("database resource protocol mismatch"));
    }
    if stored.revision != open.resource_revision {
        return Err(Error::access_denied("database resource revision changed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_database::{DatabaseProtocol, DatabaseResource};
    use pw_identity::{CertIdentity, Identity, RouteToDatabase, Traits};
    use pw_locks::BackendLockStore;
    use pw_rbac::{LabelSelector, Role, Rule};
    use pw_test_support::TestResult;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    struct Ready;

    #[async_trait::async_trait]
    impl RevocationReadiness for Ready {
        async fn ready(&self) -> Result<()> {
            Ok(())
        }
    }

    struct Unready;

    #[async_trait::async_trait]
    impl RevocationReadiness for Unready {
        async fn ready(&self) -> Result<()> {
            Err(Error::unavailable("revocation delivery unavailable"))
        }
    }

    struct CredentialIssuer(AtomicUsize);

    #[async_trait::async_trait]
    impl UpstreamCredentialProvider for CredentialIssuer {
        async fn issue(&self, request: UpstreamCredentialRequest) -> Result<UpstreamCredentialV1> {
            self.0.fetch_add(1, Ordering::Relaxed);
            UpstreamCredentialV1::new(
                request.upstream_username,
                b"certificate".to_vec(),
                b"private-key".to_vec(),
                request.expires_at,
            )
        }
    }

    fn resource() -> TestResult<DatabaseResource> {
        Ok(serde_json::from_value(serde_json::json!({
            "name": "payments",
            "enabled": true,
            "protocol": "postgre_sql",
            "relay_selector": { "named": "relay-a" },
            "upstream": { "host": "postgres.internal", "port": 5432 },
            "tls": { "server_name": "postgres.internal", "ca_bundle_ref": "payments-ca" },
            "identity_mapping": { "fixed": "reader" },
            "database_policy": { "exact": ["payments"] },
            "credential_provider": "payments-client-ca",
            "session_policy": { "max_ttl_secs": 60, "terminate_existing_on_security_change": true },
            "capture_policy": { "enabled": false, "max_statement_bytes": 4096 }
        }))?)
    }

    fn identity(session_id: &str) -> CertIdentity {
        CertIdentity {
            identity: Identity {
                username: "alice".into(),
                roles: vec!["database-user".into()],
                traits: Traits::new(),
                mfa_verified: false,
            },
            cluster: "test".into(),
            renewable: false,
            bot_name: None,
            host_binding: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: Some(RouteToDatabase {
                resource: "payments".into(),
                protocol: "postgresql".into(),
                session_id: session_id.into(),
            }),
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            not_after: SystemTime::now() + Duration::from_secs(60),
            subject_authority: vec![pw_backend::Condition::Absent {
                key: pw_locks::revocation::subject_key("alice"),
            }],
        }
    }

    async fn checker(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
    ) -> TestResult<Arc<dyn Checker>> {
        Ok(pw_rbac::BackendRoleStore::new(
            backend,
            audit,
            vec![Role {
                name: "database-user".into(),
                allow: vec![Rule {
                    resources: vec![ResourceKind::Database],
                    actions: vec![Action::Connect],
                    labels: LabelSelector::default(),
                }],
                deny: vec![],
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            }],
        )
        .await?
        .checker())
    }

    #[tokio::test]
    async fn coordinator_admits_only_after_all_mandatory_gates() -> TestResult {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let stored = DatabaseResourceStore::new(backend.clone())
            .create_audited(
                resource()?,
                audit.clone(),
                "test",
                "proxy-database-resource-create",
                Vec::new(),
            )
            .await?;
        let credentials = Arc::new(CredentialIssuer(AtomicUsize::new(0)));
        let coordinator = DatabaseSessionCoordinator::new(
            backend.clone(),
            checker(backend.clone(), audit.clone()).await?,
            Arc::new(BackendLockStore::new(backend.clone()).await?),
            audit,
            credentials.clone(),
            Arc::new(Ready),
        );
        let open = DatabaseOpenV1::new(
            "payments".into(),
            DatabaseProtocol::PostgreSql,
            "session-1".into(),
            "payments".into(),
            "reader".into(),
            stored.revision,
        )?;
        let admitted = coordinator.admit(&identity("session-1"), &open).await?;
        assert_eq!(admitted.upstream_username, "reader");
        assert_eq!(admitted.credential.username, "reader");
        assert_eq!(credentials.0.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn coordinator_fails_closed_before_resource_or_credential_access_when_unready(
    ) -> TestResult {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let credentials = Arc::new(CredentialIssuer(AtomicUsize::new(0)));
        let coordinator = DatabaseSessionCoordinator::new(
            backend.clone(),
            checker(backend.clone(), audit.clone()).await?,
            Arc::new(BackendLockStore::new(backend.clone()).await?),
            audit,
            credentials.clone(),
            Arc::new(Unready),
        );
        let open = DatabaseOpenV1::new(
            "payments".into(),
            DatabaseProtocol::PostgreSql,
            "session-1".into(),
            "payments".into(),
            "reader".into(),
            "revision".into(),
        )?;
        assert!(coordinator
            .admit(&identity("session-1"), &open)
            .await
            .is_err());
        assert_eq!(credentials.0.load(Ordering::Relaxed), 0);
        Ok(())
    }
}

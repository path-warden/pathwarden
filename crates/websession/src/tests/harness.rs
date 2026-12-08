//! Test-only callers retain their verified context across injected response loss. No production
//! constructor accepts these fixture facts as transport proof.
use crate::device_login::PendingLogin;
use crate::*;
use pw_audit::BackendLog;
use pw_backend::authority::{AdmissionChecks, AuthorityStatus, AuthorityWatch};
use std::collections::HashMap;
use std::ops::Deref;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

struct Policy {
    backend: Arc<dyn Backend>,
    status: AuthorityStatus,
}
#[async_trait]
impl SessionPolicy for Policy {
    fn configuration(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&("fixture-session-policy-v1", 3600u64))
            .map_err(|_| Error::internal("fixture policy configuration encode"))
    }
    async fn resolve(&self, context: &AuthContext, now: SystemTime) -> Result<SessionDecision> {
        let identity = context.source_identity().clone();
        let item = self
            .backend
            .get(&format!("/resilience_policy/{}", identity.username))
            .await?;
        if item.value != b"enabled" {
            return Err(Error::access_denied("fixture policy disabled"));
        }
        let expires_at = now
            .checked_add(Duration::from_secs(3600))
            .ok_or_else(|| Error::internal("fixture expiry overflow"))?
            .min(context.source_expires_at());
        let checks = AdmissionChecks::new(
            vec![Condition::Revision {
                key: item.key,
                revision: item.revision,
            }],
            self.status.lease()?,
        );
        Ok(SessionDecision {
            administrative: identity.roles.iter().any(|role| role == "admin"),
            identity,
            connector_id: context.connector_id().into(),
            expires_at,
            checks,
        })
    }
}
#[derive(Clone)]
struct Flow {
    request: Vec<u8>,
    login: CompletedLogin,
    context: Option<AuthContext>,
}
pub(super) struct Harness {
    manager: Manager,
    issuer: Arc<dyn Issuer>,
    flows: Mutex<HashMap<String, Flow>>,
    sessions: Mutex<HashMap<String, AuthContext>>,
    _watch_task: JoinHandle<()>,
}
impl Deref for Harness {
    type Target = Manager;
    fn deref(&self) -> &Manager {
        &self.manager
    }
}
impl Harness {
    pub(super) async fn new(
        backend: Arc<dyn Backend>,
        issuer: Arc<dyn Issuer>,
        cluster: impl Into<String>,
        audit: Arc<dyn Log>,
    ) -> Result<Self> {
        for user in ["alice", "bob"] {
            backend
                .create(Item::new(
                    format!("/resilience_policy/{user}"),
                    b"enabled".to_vec(),
                ))
                .await?;
        }
        let status = AuthorityStatus::default();
        let (mut watch, _) = AuthorityWatch::open(
            backend.clone(),
            "/resilience_policy/",
            status.clone(),
            Vec::new(),
        )
        .await?;
        watch.applied()?;
        let watch_task = tokio::spawn(async move {
            loop {
                match watch.next().await {
                    Ok(_) if watch.applied().is_ok() => {}
                    _ => break,
                }
            }
        });
        status.wait_ready().await?;
        let cluster = cluster.into();
        let policy: Arc<dyn SessionPolicy> = Arc::new(Policy {
            backend: backend.clone(),
            status,
        });
        let bootstrap = Manager::new(
            backend.clone(),
            issuer.clone(),
            cluster.clone(),
            Arc::new(BackendLog::new(backend.clone())),
            policy.clone(),
        )?;
        bootstrap.activate_remediation(None).await?;
        Ok(Self {
            manager: Manager::new(backend, issuer.clone(), cluster, audit, policy)?,
            issuer,
            flows: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            _watch_task: watch_task,
        })
    }
    async fn login(
        &self,
        operation: &str,
        user: &str,
        mut roles: Vec<String>,
        traits: Traits,
        ttl: Duration,
        connector: &str,
    ) -> Result<CompletedLogin> {
        // Old fault cases did not exercise empty-role authorization. Give those callers the
        // explicit fixture viewer role while preserving each test's failure boundary.
        if roles.is_empty() {
            roles.push("viewer".into());
        }
        let item = self
            .backend
            .get(&format!("/resilience_policy/{user}"))
            .await?;
        Ok(CompletedLogin {
            identity: Identity {
                username: user.into(),
                roles,
                traits,
                mfa_verified: false,
            },
            connector_id: if connector.is_empty() {
                "resilience".into()
            } else {
                connector.into()
            },
            connector_revision: None,
            authentication_methods: vec!["password".into()],
            oidc_subject_binding: None,
            saml_subject_binding: None,
            saml_logout: None,
            source_binding: format!("resilience:{user}"),
            source_ip: None,
            credential_expires_at: SystemTime::now()
                .checked_add(ttl)
                .ok_or_else(|| Error::internal("fixture expiry overflow"))?,
            flow_id: operation.into(),
            checks: vec![Condition::Revision {
                key: item.key,
                revision: item.revision,
            }],
            login_token_id: None,
        })
    }
    pub(super) async fn fixture_complete_device(
        &self,
        operation: &str,
        user: &str,
        pending: &PendingLogin,
    ) -> Result<AuthContext> {
        let mut login = self
            .login(
                operation,
                user,
                vec!["viewer".into()],
                Traits::new(),
                Duration::from_secs(3600),
                "resilience",
            )
            .await?;
        login.login_token_id = Some(pending.token_id.clone());
        self.complete_login(operation, login).await
    }
    pub(super) async fn fixture_tls_status(
        &self,
        operation: &str,
        actor: &str,
    ) -> Result<pw_ca::CaOperationStatus> {
        self.issuer.operation_status(operation, actor).await
    }
    pub(super) async fn fixture_issue(
        &self,
        operation: &str,
        user: &str,
        roles: Vec<String>,
        traits: Traits,
        ttl: Duration,
        connector: &str,
    ) -> Result<(String, Session)> {
        let request = encoded(&(user, &roles, &traits, ttl, connector))?;
        let proposed = self
            .login(
                operation,
                user,
                roles.clone(),
                traits.clone(),
                ttl,
                connector,
            )
            .await?;
        let flow = {
            let mut flows = self.flows.lock().await;
            flows
                .entry(operation.into())
                .or_insert_with(|| Flow {
                    request: request.clone(),
                    login: proposed,
                    context: None,
                })
                .clone()
        };
        if flow.request != request {
            // A separately completed, legitimate flow cannot take over another operation ID.
            // The production manager, not this helper, must reject that changed authority.
            let different = format!(
                "{operation}:changed:{}",
                hex::encode(ring::digest::digest(&ring::digest::SHA256, &request).as_ref())
            );
            let login = self
                .login(&different, user, roles, traits, ttl, connector)
                .await?;
            let context = self.complete_login(&different, login).await?;
            return self.issue(operation, &context).await;
        }
        let context = match flow.context {
            Some(context) => context,
            None => {
                let context = self.complete_login(operation, flow.login).await?;
                if let Some(flow) = self.flows.lock().await.get_mut(operation) {
                    flow.context = Some(context.clone());
                }
                context
            }
        };
        let result = self.issue(operation, &context).await?;
        let accepted =
            grants::read_session_context(&self.backend, &self.audit, &result.1.id).await?;
        self.sessions
            .lock()
            .await
            .insert(result.1.id.clone(), accepted.context);
        Ok(result)
    }
    async fn caller(&self, id: &str) -> Result<AuthContext> {
        if let Some(context) = self.sessions.lock().await.get(id).cloned() {
            return Ok(context);
        }
        self.flows
            .lock()
            .await
            .values()
            .filter_map(|flow| flow.context.as_ref())
            .find(|context| Manager::stable_id(context.flow_id(), "session") == id)
            .cloned()
            .ok_or_else(|| Error::unauthenticated("fixture has no verified caller"))
    }
    pub(super) async fn fixture_renew(
        &self,
        operation: &str,
        id: &str,
    ) -> Result<(String, Session)> {
        let context = self.caller(id).await?;
        // Retain the initiating caller for stable retry fingerprints, including a lost outcome.
        self.renew(operation, &context, id).await
    }
    pub(super) async fn fixture_revoke(&self, id: &str) -> Result<()> {
        self.revoke(&self.caller(id).await?, id).await
    }
    pub(super) async fn fixture_get_by_id(&self, id: &str) -> Result<Session> {
        self.get_by_id(&self.caller(id).await?, id).await
    }
    pub(super) async fn fixture_revoke_all(&self, user: &str) -> Result<()> {
        let context = self
            .sessions
            .lock()
            .await
            .values()
            .find(|context| context.identity().username == user)
            .cloned()
            .ok_or_else(|| Error::unauthenticated("fixture has no verified caller"))?;
        self.revoke_all(&context, user).await
    }
}

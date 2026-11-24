//! Current policy resolution for grant-backed browser sessions. Accepted values retain their
//! same-read backend guards through the manager's final conditional publication.

use pw_backend::{authority::AdmissionChecks, Condition};
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use pw_rbac::RoleStore;
use pw_sso::resource::SsoConnectorResource;
use pw_websession::{SessionDecision, SessionPolicy};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub struct ControlPlaneSessionPolicy {
    pub cluster: String,
    pub roles: Arc<dyn RoleStore>,
    pub locks: Arc<dyn pw_locks::LockStore>,
    pub web_users: Arc<pw_webuser::WebUserStore>,
    pub providers: Arc<pw_sso::registry::ProviderRegistry>,
    pub connectors: pw_sso::registry::ConnectorStore,
    pub scim: pw_scim::ScimStore,
    pub static_connectors: Arc<Vec<SsoConnectorResource>>,
    pub group_role_bindings: BTreeMap<String, Vec<String>>,
    pub max_ttl: Duration,
}

impl ControlPlaneSessionPolicy {
    async fn connector_guard(&self, name: &str) -> Result<AdmissionChecks> {
        let known_roles: BTreeSet<String> = self
            .roles
            .list()
            .await?
            .into_iter()
            .map(|stored| stored.role.name)
            .collect();
        if let Some(current) = self.connectors.get(name, &known_roles).await? {
            if !current.resource.enabled {
                return Err(Error::access_denied("SSO connector is disabled"));
            }
            let installed = self
                .providers
                .provider_authority(name, current.resource.revision)
                .await?;
            if !installed
                .checks
                .conditions()
                .iter()
                .any(|check| check == &current.check)
            {
                return Err(Error::access_denied("SSO provider authority changed"));
            }
            return Ok(installed.checks);
        }
        let configured = self
            .static_connectors
            .iter()
            .find(|resource| resource.name == name && resource.enabled)
            .ok_or_else(|| Error::access_denied("SSO connector is not active"))?;
        configured.validate(&known_roles)?;
        let installed = self
            .providers
            .provider_authority(name, configured.revision)
            .await?;
        if !installed.checks.conditions().contains(&Condition::Absent {
            key: format!("{}{name}", pw_sso::registry::SSO_CONNECTOR_PREFIX),
        }) {
            return Err(Error::access_denied("SSO provider source changed"));
        }
        Ok(installed.checks)
    }
}

#[axum::async_trait]
impl SessionPolicy for ControlPlaneSessionPolicy {
    fn configuration(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "control-plane-session-policy-v1",
            &self.cluster,
            self.max_ttl.as_secs(),
            self.max_ttl.subsec_nanos(),
            self.static_connectors.as_ref(),
            &self.group_role_bindings,
        ))
        .map_err(|_| Error::internal("session policy configuration encode"))
    }
    async fn resolve(&self, context: &AuthContext, now: SystemTime) -> Result<SessionDecision> {
        if context.expires_at() <= now || context.source_binding().is_empty() {
            return Err(Error::access_denied(
                "session source authority expired or unbound",
            ));
        }
        let subject = &context.identity().username;
        if subject.is_empty() {
            return Err(Error::access_denied("session subject is empty"));
        }
        let mut checks = self.locks.check_guarded(subject).await?;
        checks.add_conditions(self.scim.check_active(subject).await?);
        let mut identity = context.source_identity().clone();
        if let Some(certificate) = context.certificate() {
            if certificate.cluster != self.cluster {
                return Err(Error::access_denied(
                    "session caller is not a local cluster identity",
                ));
            }
        } else if context.connector_id() == "local" {
            let account = self
                .web_users
                .authority(subject)
                .await?
                .ok_or_else(|| Error::access_denied("local account no longer exists"))?;
            identity.roles = account.user.roles;
            checks.add_conditions(vec![account.check]);
        } else {
            if context.connector_id().is_empty() {
                return Err(Error::access_denied("completed login connector is missing"));
            }
            checks.extend(self.connector_guard(context.connector_id()).await?);
        }
        let (group_roles, group_checks) = self
            .scim
            .group_roles(subject, &self.group_role_bindings)
            .await?;
        identity.roles = pw_scim::merge_roles(&identity.roles, &group_roles);
        checks.add_conditions(group_checks);
        if context.certificate().is_none() && context.grant_id().is_none() {
            identity
                .roles
                .retain(|role| context.identity().roles.contains(role));
            identity.traits.retain(|name, values| {
                let Some(issued) = context.identity().traits.get(name) else {
                    return false;
                };
                values.retain(|value| issued.contains(value));
                !values.is_empty()
            });
        }
        if identity.roles.is_empty() {
            return Err(Error::access_denied("session has no current roles"));
        }
        let mut ttl = self.max_ttl;
        let role_authority = self.roles.authority(&identity.roles).await?;
        for name in &identity.roles {
            let authority = role_authority
                .roles
                .get(name)
                .ok_or_else(|| Error::access_denied("session role no longer exists"))?;
            if authority.role.require_mfa && !identity.mfa_verified {
                return Err(Error::mfa_required("session policy requires verified MFA"));
            }
            if let Some(seconds) = authority.role.session_ttl {
                ttl = ttl.min(Duration::from_secs(seconds));
            }
        }
        checks.extend(role_authority.checks);
        if ttl.is_zero() {
            return Err(Error::access_denied("session policy permits no lifetime"));
        }
        let expires_at = now
            .checked_add(ttl)
            .ok_or_else(|| Error::bad_parameter("session policy lifetime overflow"))?
            .min(context.source_expires_at());
        let administrative = identity.roles.iter().any(|role| role == "admin");
        Ok(SessionDecision {
            identity,
            connector_id: context.connector_id().to_owned(),
            expires_at,
            administrative,
            checks,
        })
    }
}

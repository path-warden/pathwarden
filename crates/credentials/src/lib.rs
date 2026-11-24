//! Possession-backed credential attenuation and accepted authorization before signing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod app_authority;
mod authority;
mod delegate;
mod delegation_grant;
mod policy;
mod source;

pub use authority::{CredentialDerivation, Purpose};
use delegation_grant::{DelegationGrantStore, StoredDelegationGrant};
pub use policy::{bot_instance_key, bot_key, BotInstance, BotRecord, TtlCaps};

use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use std::sync::Arc;

/// Shared, live authorities; no credential claims or caller-selected identity enter here.
pub struct CredentialAuthorityDeps {
    pub ca: Arc<dyn pw_ca::Issuer>,
    pub backend: Arc<dyn pw_backend::Backend>,
    pub audit: Arc<dyn pw_audit::Log>,
    pub locks: Arc<dyn pw_locks::LockStore>,
    pub roles: Arc<dyn pw_rbac::RoleStore>,
    pub checker: Arc<dyn pw_rbac::Checker>,
    pub trust: Arc<pw_federation::TrustStore>,
    pub web_sessions: Option<Arc<dyn pw_websession::SessionManager>>,
    pub cluster: String,
    pub caps: TtlCaps,
}

pub struct CredentialAuthority {
    deps: CredentialAuthorityDeps,
    grants: DelegationGrantStore,
}

impl CredentialAuthority {
    pub fn new(deps: CredentialAuthorityDeps) -> Result<Self> {
        if !deps.audit.is_bound_to(deps.backend.as_ref()) {
            return Err(Error::bad_parameter(
                "credential audit and authority must share a backend",
            ));
        }
        if deps
            .web_sessions
            .as_ref()
            .is_some_and(|sessions| !sessions.is_bound_to(deps.backend.as_ref()))
        {
            return Err(Error::bad_parameter(
                "credential sessions and authority must share a backend",
            ));
        }
        let grants = DelegationGrantStore::new(deps.backend.clone(), deps.audit.clone());
        Ok(Self { deps, grants })
    }

    pub fn bind<'a>(&'a self, parent: &'a AuthContext) -> Result<CredentialDerivation<'a>> {
        CredentialDerivation::new(&self.deps, &self.grants, parent)
    }

    pub fn caps(&self) -> &TtlCaps {
        &self.deps.caps
    }

    /// Validate a guest against its accepted immutable delegation, not merely its signed CN.
    /// The caller must enroll these predicates in the guest tunnel's lifetime guard.
    pub async fn pathway_registration(
        &self,
        owner: &AuthContext,
        guest: &AuthContext,
        runtime: &pw_pathways::RuntimeIdentity,
        operation_id: &str,
    ) -> Result<pw_backend::authority::AdmissionChecks> {
        use sha2::{Digest, Sha256};
        runtime.validate()?;
        let leaf = guest.certificate()
            .ok_or_else(|| Error::access_denied("guest registration requires verified TLS"))?;
        let grant = self.grants.get(&runtime.pathway_id).await?;
        let (parent, mut checks) = source::source_authority(&self.deps, owner).await?;
        let (origin, guest_checks) = source::source_authority(&self.deps, guest).await?;
        let expected_route = pw_identity::RouteToApp {
            name: format!("pathway/{}", runtime.pathway_id),
            session_id: runtime.pathway_id.clone(), target_port: 0, cluster: self.deps.cluster.clone(),
        };
        if grant.request.operation_id != operation_id || origin.operation_id != operation_id
            || grant.request.parent != parent || grant.request.owner != *owner.identity()
            || grant.request.source_hash != format!("{:x}", Sha256::digest(owner.source_binding().as_bytes()))
            || grant.request.owner.username != runtime.owner || leaf.identity.username != runtime.owner
            || leaf.identity.roles != grant.request.roles || leaf.identity.traits != grant.request.owner.traits
            || leaf.identity.mfa_verified != grant.request.owner.mfa_verified
            || grant.request.cluster != self.deps.cluster || leaf.cluster != self.deps.cluster
            || leaf.route_to_app.as_ref() != Some(&expected_route)
            || leaf.not_after > grant.expires_at || leaf.is_expired(std::time::SystemTime::now())
            || leaf.pinned_ip != grant.request.pinned_ip || leaf.renewable
            || leaf.bot_name.is_some() || leaf.bot_instance.is_some() || leaf.generation.is_some()
            || leaf.host_binding.is_some() || leaf.route_to_database.is_some() || leaf.route_to_cluster.is_some()
        {
            return Err(Error::access_denied("guest certificate does not match its immutable delegation"));
        }
        checks.extend(guest_checks);
        checks.add_conditions(grant.request.checks.clone());
        checks.add_conditions(vec![grant.authority_condition()]);
        checks.add_conditions(leaf.account_authority()?.to_vec());
        Ok(checks)
    }
}

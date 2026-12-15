//! Possession-backed credential attenuation and accepted authorization before signing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod app_authority;
mod authority;
mod delegate;
mod delegation_grant;
mod policy;
mod source;
mod workload;

pub use authority::{CredentialDerivation, Purpose};
use delegation_grant::{DelegationGrantStore, StoredDelegationGrant};
pub use policy::{bot_instance_key, bot_key, BotInstance, BotRecord, TtlCaps};
pub use workload::{release_workload, WorkloadRelease};

use pw_errs::{Error, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use pw_backend::{Backend, Condition};
use std::time::SystemTime;

/// Key of the persisted, server-accepted credential derivation (including bot impersonation).
pub fn derivation_key(operation_id: &str) -> String {
    format!(
        "/auth/derivations/{:x}",
        Sha256::digest(operation_id.as_bytes())
    )
}

#[derive(Deserialize)]
struct SshUserAdmissionRequest {
    operation_id: String,
    actor: String,
    username: String,
}

#[derive(Deserialize)]
enum AdmissionRequest {
    SshUser(SshUserAdmissionRequest),
}

/// Recover the verified identity which directly authorized an ordinary SSH credential.
///
/// The SSH certificate's authority extension is only a locator.  The identity is accepted after
/// re-reading the exact credential-admission record and its immediate, accepted source.
pub async fn direct_ssh_identity(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn pw_audit::Log>,
    subject: &str,
    signed_checks: &[Condition],
) -> Result<pw_identity::Identity> {
    let (key, revision) = {
        let mut found = None;
        for check in signed_checks {
            if let Condition::Revision { key, revision } = check {
                if key.starts_with("/auth/derivations/") {
                    if found.is_some() {
                        return Err(Error::access_denied("SSH credential admission is ambiguous"));
                    }
                    found = Some((key.as_str(), revision.as_str()));
                }
            }
        }
        found.ok_or_else(|| Error::access_denied("SSH credential admission is missing"))?
    };
    let item = backend.get(key).await?;
    if item.revision != revision {
        return Err(Error::access_denied("SSH credential admission revision changed"));
    }
    let record: authority::Admission = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid credential admission"))?;
    let (
        format_version,
        request_source_hash,
        request_parent,
        _source_checks,
        request_purpose,
        request,
    ): (String, String, source::SourceProvenance, serde::de::IgnoredAny, String, AdmissionRequest) =
        serde_json::from_str(&record.request_json)
            .map_err(|_| Error::access_denied("invalid credential admission request"))?;
    let expected_purpose = serde_json::to_string(&Purpose::SshUser)
        .map_err(|_| Error::internal("SSH purpose encode"))?;
    let AdmissionRequest::SshUser(request) = request;
    if format_version != "credential-admission-v4"
        || record.purpose != expected_purpose
        || request_source_hash != record.source_hash
        || request_parent != record.parent
        || request_purpose != record.purpose
        || request.operation_id != record.operation_id
        || request.actor != subject
        || request.username != subject
    {
        return Err(Error::access_denied("SSH credential admission request mismatch"));
    }
    if record.operation_id.is_empty()
        || record.source_hash.is_empty()
        || record.request_hash.is_empty()
        || record.parent.operation_id.is_empty()
        || record.parent.credential_id.is_empty()
        || record.release.phase != "credential-admission"
        || record.event.kind() != "credential.derivation.authorized"
        || record.event.release_ref() != record.release
        || record.release.operation_id != record.operation_id
        || record.event.fields.get("source_hash") != Some(&record.source_hash)
        || record.event.fields.get("scope_hash") != Some(&record.request_hash)
        || record.event.fields.get("parent_operation_id") != Some(&record.parent.operation_id)
        || record.event.fields.get("parent_credential_id") != Some(&record.parent.credential_id)
        || record.event.fields.get("purpose") != Some(&record.purpose)
        || format!("{:x}", Sha256::digest(record.request_json.as_bytes())) != record.request_hash
        || record.authority_until <= SystemTime::now()
        || record.expires <= SystemTime::now()
        || record.expires > record.authority_until
        || key != format!(
            "/auth/derivations/{:x}",
            Sha256::digest(record.operation_id.as_bytes())
        )
    {
        return Err(Error::access_denied("credential admission is not accepted"));
    }
    let receipt = audit.check_release(&record.release).await?;
    if receipt.operation_id != record.operation_id
        || receipt.phase != "credential-admission"
        || receipt.committed_revision != item.revision
        || receipt.scope_hash.as_deref() != Some(record.request_hash.as_str())
    {
        return Err(Error::access_denied("credential admission is not accepted"));
    }

    let (identity, expiry) = match record.parent.kind {
        source::SourceKind::Tls => {
            pw_ca::accepted_tls_identity(
                backend.as_ref(),
                audit.as_ref(),
                &record.parent.operation_id,
                &record.parent.credential_id,
                record.parent.expires_at,
            )
            .await?
        }
        source::SourceKind::Session => {
            let accepted = pw_identity::grants::read_session_context(
                backend,
                audit,
                &record.parent.credential_id,
            )
            .await?;
            let session_item = accepted.item;
            let session: pw_websession::Session = serde_json::from_slice(&session_item.value)
                .map_err(|_| Error::access_denied("invalid parent web session"))?;
            let session_revision = signed_checks.iter().find_map(|check| match check {
                Condition::Revision { key, revision } if key == &session_item.key => Some(revision),
                _ => None,
            });
            let receipt = audit.check_release(&session.release_ref).await?;
            if session.id != record.parent.credential_id
                || session_revision != Some(&session_item.revision)
                || session.release_ref.operation_id != record.parent.operation_id
                || receipt.committed_revision != session_item.revision
                || receipt.operation_id != session.release_ref.operation_id
                || receipt.phase != "session.outcome"
                || session.context.expires_at <= SystemTime::now()
            {
                return Err(Error::access_denied("parent web session is not accepted"));
            }
            (session.context.identity, session.context.expires_at)
        }
    };
    if identity.username != subject || expiry != record.parent.expires_at || expiry <= SystemTime::now() {
        return Err(Error::access_denied("parent identity does not match SSH subject"));
    }
    Ok(identity)
}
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

    /// Evaluate app connect against the live reviewed relay catalog.
    pub async fn app_connect_admission(
        &self,
        parent: &AuthContext,
        name: &str,
        target_port: u16,
    ) -> Result<pw_rbac::ActionAdmission> {
        app_authority::connect_admission(&self.deps, parent, name, target_port).await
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

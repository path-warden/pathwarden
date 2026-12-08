//! The launch receipt is decided on the source, never by a guest or the SSH certificate issuer.
use async_trait::async_trait;
use pw_adminops::actions::{self, Kind, Operation};
use pw_audit::Log;
use pw_backend::{Backend, Condition, Mutation};
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use pw_rbac::{ActionAdmission, Labels, RoleStore};
use pw_session::execution::{ssh_target_digest, SshChannelAction, SshChannelAuthorizer};
use pw_sso::registry::ProviderRegistry;
use std::sync::Arc;

pub struct ChannelPolicy {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    roles: Arc<dyn RoleStore>,
    providers: Arc<ProviderRegistry>,
}

impl ChannelPolicy {
    pub fn from_authorities(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        roles: Arc<dyn RoleStore>,
        providers: Arc<ProviderRegistry>,
    ) -> Self {
        Self {
            backend,
            audit,
            roles,
            providers,
        }
    }
    pub fn new(state: &crate::AuthState) -> Self {
        Self {
            backend: state.backend.clone(),
            audit: state.audit.clone(),
            roles: state.roles.clone(),
            providers: state.providers.clone(),
        }
    }

    pub fn forwarded(
        self: &Arc<Self>,
        target: &str,
        outer: &AuthContext,
        device: Option<&AuthContext>,
    ) -> Result<Arc<dyn SshChannelAuthorizer>> {
        let routed = outer.certificate().and_then(|c| c.route_to_app.as_ref());
        if !target.starts_with("pathway/") || routed.is_none_or(|route| route.name != target) {
            return Err(Error::access_denied(
                "SSH launch target does not match its routed certificate",
            ));
        }
        if device.is_some_and(|inner| inner.identity() != outer.identity()) {
            return Err(Error::access_denied(
                "routed and device SSH identities differ",
            ));
        }
        Ok(Arc::new(Connection {
            policy: self.clone(),
            target: target.into(),
            peer: Peer::Routed {
                outer: outer.clone(),
                device: device.cloned(),
            },
        }))
    }

    pub fn direct(
        self: &Arc<Self>,
        target: Arc<str>,
        context: &AuthContext,
        signed: &[Condition],
    ) -> Arc<dyn SshChannelAuthorizer> {
        Arc::new(Connection {
            policy: self.clone(),
            target,
            peer: Peer::Direct {
                context: context.clone(),
                signed: signed.into(),
            },
        })
    }
}

enum Peer {
    Routed {
        outer: AuthContext,
        device: Option<AuthContext>,
    },
    Direct {
        context: AuthContext,
        signed: Box<[Condition]>,
    },
}

struct Connection {
    policy: Arc<ChannelPolicy>,
    target: Arc<str>,
    peer: Peer,
}

#[async_trait]
impl SshChannelAuthorizer for Connection {
    async fn authorize(
        &self,
        account: &str,
        action: Option<&SshChannelAction>,
    ) -> Result<(Vec<Condition>, Vec<Mutation>)> {
        let p = &self.policy;
        let direct;
        let (identity, device) = match &self.peer {
            Peer::Routed { outer, device } => (outer.identity(), device.as_ref()),
            Peer::Direct { context, signed } => {
                direct = pw_credentials::direct_ssh_identity(
                    &p.backend,
                    &p.audit,
                    &context.source_identity().username,
                    signed,
                )
                .await?;
                (&direct, None)
            }
        };
        let authority = p.roles.authority(&identity.roles).await?;
        // Both the local SSH node and the Pathway SSH guest are registered without node labels.
        let (checks, digest) = match authority.check_action(
            identity,
            pw_rbac::ResourceKind::Node,
            pw_rbac::Action::Ssh,
            &Labels::new(),
        )? {
            ActionAdmission::Ordinary(checks) => {
                if action.is_some_and(|a| a.proof.is_some()) {
                    return Err(Error::access_denied(
                        "no SSH approval rule matches this channel",
                    ));
                }
                checks.check()?;
                return Ok((checks.conditions().to_vec(), Vec::new()));
            }
            ActionAdmission::Delegated {
                checks,
                policy_digest,
            } => (checks, policy_digest),
        };
        if !identity
            .traits
            .get("logins")
            .is_some_and(|allowed| allowed.iter().any(|name| name == account))
        {
            return Err(Error::access_denied(
                "OS login is not permitted for this device identity",
            ));
        }
        let device = device.ok_or_else(|| {
            Error::mfa_required("SSH approval requires a nested device TLS connection")
        })?;
        let action = action
            .ok_or_else(|| Error::mfa_required("SSH agent has no channel approval binding"))?;
        let proof = action
            .proof
            .as_ref()
            .ok_or_else(|| Error::mfa_required("SSH channel approval required"))?;
        let mut origin =
            pw_identity::grants::resolve_native_origin(&p.backend, &p.audit, device).await?;
        let revision = origin
            .connector_revision
            .ok_or_else(|| Error::access_denied("missing device connector revision"))?;
        let provider = p
            .providers
            .provider_authority(&origin.connector_id, revision)
            .await?;
        let mut signature = [0; 64];
        hex::decode_to_slice(&proof.signature, &mut signature)
            .map_err(|_| Error::access_denied("invalid SSH requester signature"))?;
        let spend = actions::admit(
            &p.backend,
            &proof.id,
            &Operation {
                operation_id: None,
                principal: &identity.username,
                subject_binding: &origin.provider_subject,
                session_id: &origin.session_id,
                target_digest: &ssh_target_digest(&self.target, account),
                action_digest: &action.action_digest,
                policy_revision: &hex::encode(digest),
                context: if action.exec { "ssh-exec" } else { "ssh-shell" },
                connector: &origin.connector_id,
                connector_revision: revision,
                kind: Kind::Ssh,
            },
            &signature,
        )
        .await?;
        checks.check()?;
        provider.checks.check()?;
        origin.fences.extend_from_slice(checks.conditions());
        origin
            .fences
            .extend_from_slice(provider.checks.conditions());
        origin.fences.push(spend.fence().clone());
        Ok((origin.fences, vec![spend.into_mutation()]))
    }
}

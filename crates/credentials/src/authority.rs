//! Attenuation and durable authorization immediately before credential signing.

use crate::source::{source_authority, SourceProvenance};
use crate::{bot_instance_key, bot_key, BotInstance, BotRecord, CredentialAuthorityDeps};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::authority::AdmissionChecks;
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_ca::{
    CaOperationState, CertPair, JwtAppReq, SshHostReq, SshUserReq, TlsCertReq,
};
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, CertIdentity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Tls,
    Mfa,
    Kubernetes,
    Impersonate,
    App,
    Database,
    Cluster,
    SshUser,
    SshHost,
    AppJwt,
    Pathway,
}

#[derive(Serialize)]
enum Request<'a> {
    Tls(&'a TlsCertReq),
    SshUser(&'a SshUserReq),
    SshHost(&'a SshHostReq),
    AppJwt(&'a JwtAppReq),
}

type RequestMetadata<'a> = (
    &'a str,
    &'a str,
    Duration,
    Option<SystemTime>,
    &'a [Condition],
);

impl Request<'_> {
    fn metadata(&self) -> RequestMetadata<'_> {
        match self {
            Self::Tls(r) => (&r.operation_id, &r.actor, r.ttl, r.expires, &r.checks),
            Self::SshUser(r) => (&r.operation_id, &r.actor, r.ttl, r.expires, &r.checks),
            Self::SshHost(r) => (&r.operation_id, &r.actor, r.ttl, r.expires, &r.checks),
            Self::AppJwt(r) => (&r.operation_id, &r.actor, r.ttl, r.expires, &r.checks),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Admission {
    pub(crate) operation_id: String,
    pub(crate) source_hash: String,
    pub(crate) parent: SourceProvenance,
    pub(crate) request_hash: String,
    pub(crate) purpose: String,
    pub(crate) expires: SystemTime,
    pub(crate) authority_until: SystemTime,
    pub(crate) release: ReleaseRef,
    pub(crate) event: AuditEvent,
    pub(crate) request_json: String,
}

pub struct CredentialDerivation<'a> {
    state: &'a CredentialAuthorityDeps,
    grants: &'a crate::DelegationGrantStore,
    parent: &'a AuthContext,
}

impl<'a> CredentialDerivation<'a> {
    pub(crate) fn new(
        state: &'a CredentialAuthorityDeps,
        grants: &'a crate::DelegationGrantStore,
        parent: &'a AuthContext,
    ) -> Result<Self> {
        if parent
            .identity()
            .roles
            .iter()
            .any(|role| role == pw_identity::WORKLOAD_ISSUER_ROLE)
            || parent
                .certificate()
                .is_some_and(CertIdentity::is_workload_parent)
        {
            return Err(Error::access_denied(
                "workload issuer credentials require the issuer admission path",
            ));
        }
        if parent
            .certificate()
            .is_some_and(|certificate| certificate.cluster != state.cluster)
            || parent.expires_at() <= SystemTime::now()
            || parent.source_expires_at() <= SystemTime::now()
        {
            return Err(Error::access_denied(
                "source credential authority expired or foreign",
            ));
        }
        // The signed zero-port route in the reserved Pathway namespace is a
        // terminal runtime delegate. Owner access uses a concrete target port;
        // trusted egress derives from the retained owner, never this guest leaf.
        if parent.certificate().is_some_and(|certificate| {
            certificate.route_to_app.as_ref().is_some_and(|route| {
                route.target_port == 0 && route.name.starts_with("pathway/")
            })
        }) {
            return Err(Error::access_denied(
                "runtime delegated credentials cannot issue further credentials",
            ));
        }
        Ok(Self {
            state,
            grants,
            parent,
        })
    }

    fn certificate(&self) -> Result<&CertIdentity> {
        self.parent
            .certificate()
            .ok_or_else(|| Error::access_denied("this derivation requires a verified TLS source"))
    }

    pub async fn derive_tls(&self, purpose: Purpose, request: TlsCertReq) -> Result<CertPair> {
        self.derive_tls_bound(purpose, request, None, None).await
    }

    pub async fn derive_tls_admitted(
        &self,
        purpose: Purpose,
        request: TlsCertReq,
        spend: pw_adminops::actions::AdmittedSpend,
    ) -> Result<CertPair> {
        self.derive_tls_bound(purpose, request, None, Some(spend)).await
    }

    /// Continue a verified source through a trusted CP application connection.
    /// The caller retains the fresh private key and authenticates the proxy peer.
    /// Ordinary issuance cannot change the source pin; this path pins the app-only
    /// credential to the actual CP socket rather than accepting a caller-supplied IP.
    pub async fn derive_app_for_connection(
        &self,
        request: TlsCertReq,
        connection: &tokio::net::TcpStream,
    ) -> Result<CertPair> {
        self.derive_tls_bound(Purpose::App, request, Some(connection), None).await
    }

    async fn derive_tls_bound(
        &self,
        purpose: Purpose,
        mut request: TlsCertReq,
        connection: Option<&tokio::net::TcpStream>,
        spend: Option<pw_adminops::actions::AdmittedSpend>,
    ) -> Result<CertPair> {
        if let Some(connection) = connection {
            request.pinned_ip = Some(connection.local_addr().map_err(Error::unavailable)?.ip());
        }
        let source = self.certificate()?;
        if request.actor != source.identity.username
            || request.username != source.identity.username
            || request.cluster != source.cluster
            || request.traits != source.identity.traits
            || (connection.is_none()
                && source.pinned_ip.is_some_and(|ip| request.pinned_ip != Some(ip)))
        {
            return Err(Error::access_denied(
                "derived identity exceeds its source authority",
            ));
        }
        if source.route_to_app.is_some() && request.route_to_app != source.route_to_app
            || source.route_to_database.is_some()
                && request.route_to_database != source.route_to_database
            || source.route_to_cluster.is_some()
                && request.route_to_cluster != source.route_to_cluster
        {
            return Err(Error::access_denied(
                "derived credential changes its signed source scope",
            ));
        }
        if request.route_to_database.is_some()
            && (request.route_to_app.is_some() || request.route_to_cluster.is_some())
        {
            return Err(Error::access_denied(
                "credential has conflicting resource scopes",
            ));
        }
        if request.mfa_verified && !source.identity.mfa_verified && !matches!(purpose, Purpose::Mfa)
        {
            return Err(Error::access_denied(
                "MFA elevation requires a verified ceremony",
            ));
        }
        if matches!(purpose, Purpose::Tls | Purpose::Mfa)
            && (request.route_to_app != source.route_to_app
                || request.route_to_database != source.route_to_database
                || request.route_to_cluster != source.route_to_cluster)
        {
            return Err(Error::access_denied(
                "TLS reissue must preserve source routing",
            ));
        }
        if matches!(purpose, Purpose::Impersonate) {
            self.authorize_impersonation(&mut request).await?;
        } else if request
            .roles
            .iter()
            .any(|role| !source.identity.roles.contains(role))
        {
            return Err(Error::access_denied("derived roles exceed source roles"));
        }
        if request.renewable {
            if !source.renewable
                || !matches!(purpose, Purpose::Tls)
                || source.route_to_app.is_some()
                || source.route_to_database.is_some()
                || source.route_to_cluster.is_some()
            {
                return Err(Error::access_denied(
                    "bounded credentials cannot become renewable",
                ));
            }
            match self
                .state
                .ca
                .operation_status(&request.operation_id, &request.actor)
                .await
            {
                Ok(status) if status.state != CaOperationState::Pending => {
                    return Err(Error::indeterminate(&request.operation_id));
                }
                Ok(_) | Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
            self.authorize_renewal(&mut request).await?;
        }
        request.ttl = request.ttl.min(match purpose {
            Purpose::Tls | Purpose::Mfa | Purpose::Kubernetes => self.state.caps.renewal,
            Purpose::Impersonate => self.state.caps.impersonated,
            Purpose::App | Purpose::Cluster => self.state.caps.app_cert,
            Purpose::Database => request.ttl,
            _ => {
                return Err(Error::access_denied(
                    "credential purpose does not permit TLS issuance",
                ))
            }
        });
        let mut checks = self
            .role_admission(&request.roles, request.mfa_verified, &mut request.ttl)
            .await?;
        match purpose {
            Purpose::App => {
                if source.renewable || source.identity.roles.iter().any(|role| role == "bot") {
                    return Err(Error::access_denied(
                        "impersonated cert required for app access",
                    ));
                }
                if request.route_to_app.is_none() || request.route_to_cluster.is_some() {
                    return Err(Error::access_denied(
                        "application derivation requires a local route",
                    ));
                }
            }
            Purpose::Cluster if request.route_to_cluster.is_none() => {
                return Err(Error::access_denied("cluster derivation requires a route"));
            }
            Purpose::Kubernetes | Purpose::Impersonate => {
                self.require_unscoped()?;
                if request.route_to_app.is_some()
                    || request.route_to_database.is_some()
                    || request.route_to_cluster.is_some()
                {
                    return Err(Error::access_denied(
                        "derivation purpose does not permit resource routing",
                    ));
                }
            }
            Purpose::Database if request.route_to_database.is_none() => {
                return Err(Error::access_denied("database derivation requires a route"));
            }
            _ => {}
        }
        self.authorize_resource_scope(&mut request, &mut checks, spend.is_some())
            .await?;
        checks
            .commit(|conditions| async move {
                request.checks.extend(conditions);
                let (expiry, admission_checks) =
                    self.admit(purpose, Request::Tls(&request)).await?;
                request.expires = Some(expiry);
                admission_checks
                    .commit(|conditions| async move {
                        request.checks.extend(conditions);
                        if let Some(spend) = spend {
                            use pw_adminops::actions::Kind;
                            let kind = match purpose {
                                Purpose::App => Kind::App,
                                Purpose::Database => Kind::Database,
                                Purpose::Kubernetes => Kind::Kubernetes,
                                _ => return Err(Error::access_denied("unsupported delegated TLS purpose")),
                            };
                            let admission = spend.into_tls(&request, kind)?;
                            self.state.ca.issue_tls_admitted(request, admission).await
                        } else {
                            self.state.ca.issue_tls(request).await
                        }
                    })
                    .await
            })
            .await
    }

    async fn authorize_resource_scope(
        &self,
        request: &mut TlsCertReq,
        checks: &mut AdmissionChecks,
        delegated_capability: bool,
    ) -> Result<()> {
        if let Some(cluster) = &request.route_to_cluster {
            let route = request
                .route_to_app
                .as_ref()
                .ok_or_else(|| Error::access_denied("cross-cluster application required"))?;
            pw_federation::validate_application_route(&request.cluster, cluster, route)?;
            if request.route_to_database.is_some()
                || request.renewable
                || request.bot_name.is_some()
                || request.bot_instance.is_some()
                || request.generation.is_some()
            {
                return Err(Error::access_denied(
                    "cross-cluster credentials must be nonrenewable application user credentials",
                ));
            }
            checks.extend(
                pw_federation::cluster_route_allowed(
                    self.state.checker.as_ref(),
                    self.parent.identity(),
                    cluster,
                )
                .await?,
            );
            let (remote, topology) = self.state.trust.remote_authority(cluster).await?;
            let view = remote.live_trust(std::time::SystemTime::now())?;
            request.expires = Some(
                request
                    .expires
                    .map_or(view.valid_until(), |expiry| expiry.min(view.valid_until())),
            );
            checks.extend(topology);
            return Ok(());
        }
        if let Some(route) = &request.route_to_app {
            if route.cluster != self.state.cluster {
                return Err(Error::access_denied(
                    "application route targets a different cluster",
                ));
            }
            if let Some(pathway_id) = route.name.strip_prefix("pathway/") {
                let grant = self.grants.get(pathway_id).await?;
                if grant.request.owner.username != request.username
                    || grant.request.owner.traits != request.traits
                    || grant.request.cluster != request.cluster
                    || request
                        .roles
                        .iter()
                        .any(|role| !grant.request.roles.contains(role))
                    || route.session_id != pathway_id
                    || route.target_port != 0
                {
                    return Err(Error::access_denied("credential exceeds its Pathway grant"));
                }
                request.ttl = request.ttl.min(self.state.caps.pathway);
                request.expires = Some(
                    request
                        .expires
                        .map_or(grant.expires_at, |expiry| expiry.min(grant.expires_at)),
                );
                checks.extend(
                    self.role_admission(
                        &grant.request.owner.roles,
                        grant.request.owner.mfa_verified,
                        &mut request.ttl,
                    )
                    .await?,
                );
                checks.add_conditions(vec![grant.authority_condition()]);
                checks.add_conditions(grant.request.checks);
            } else {
                checks.extend(
                    crate::app_authority::authorize_app(
                        self.state,
                        self.parent,
                        &route.name,
                        route.target_port,
                        delegated_capability,
                    )
                    .await?,
                );
            }
        }
        if let Some(route) = &request.route_to_database {
            let authority = self.state.roles.authority(&request.roles).await?;
            let mut labels = pw_rbac::Labels::new();
            labels.insert("name".into(), route.resource.clone());
            let role_checks = match authority.check_action(
                self.parent.identity(),
                pw_rbac::ResourceKind::Database,
                pw_rbac::Action::Connect,
                &labels,
            )? {
                pw_rbac::ActionAdmission::Ordinary(checks) => checks,
                pw_rbac::ActionAdmission::Delegated { checks, .. }
                    if delegated_capability => checks,
                pw_rbac::ActionAdmission::Delegated { .. } => {
                    return Err(Error::mfa_required(
                        "database connect requires delegated approval",
                    ));
                }
            };
            checks.extend(role_checks);
            let store = pw_database::DatabaseResourceStore::new(self.state.backend.clone());
            let stored = store.get(&route.resource).await?;
            let resource = &stored.resource;
            let protocol = match resource.protocol {
                pw_database::DatabaseProtocol::PostgreSql => "postgresql",
                pw_database::DatabaseProtocol::MySql => "mysql",
            };
            let traits: Vec<(&str, &str)> = request
                .traits
                .iter()
                .flat_map(|(name, values)| {
                    values.iter().map(|value| (name.as_str(), value.as_str()))
                })
                .collect();
            if !resource.enabled
                || route.protocol != protocol
                || resource.resolve_upstream_user(&traits).is_none()
            {
                return Err(Error::access_denied(
                    "database resource no longer authorizes this identity",
                ));
            }
            request.ttl = request
                .ttl
                .min(Duration::from_secs(resource.session_policy.max_ttl_secs));
            checks.add_conditions(vec![stored.authority_condition()]);
        }
        Ok(())
    }

    async fn authorize_impersonation(&self, request: &mut TlsCertReq) -> Result<()> {
        let source = self.certificate()?;
        if !source.renewable
            || !source.identity.roles.iter().any(|role| role == "bot")
            || source.bot_name.as_deref() != Some(source.identity.username.as_str())
            || request.renewable
            || request.bot_name.is_some()
        {
            return Err(Error::access_denied(
                "impersonation requires renewable bot authority",
            ));
        }
        let item = self
            .state
            .backend
            .get(&bot_key(&source.identity.username))
            .await?;
        let bot: BotRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid bot delegation record"))?;
        if bot.name != source.identity.username
            || request
                .roles
                .iter()
                .any(|role| !bot.permitted_roles.contains(role))
        {
            return Err(Error::access_denied(
                "bot grant does not permit requested roles",
            ));
        }
        request.checks.push(Condition::Revision {
            key: item.key,
            revision: item.revision,
        });
        let instance = source
            .bot_instance
            .as_deref()
            .ok_or_else(|| Error::access_denied("bot impersonation requires an instance"))?;
        let item = self
            .state
            .backend
            .get(&bot_instance_key(&source.identity.username, instance))
            .await?;
        let stored: BotInstance = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid bot instance record"))?;
        if stored.bot_name != source.identity.username
            || stored.instance_id != instance
            || source.generation != Some(stored.generation)
        {
            return Err(Error::access_denied(
                "bot impersonation generation is no longer current",
            ));
        }
        request.checks.push(Condition::Revision {
            key: item.key,
            revision: item.revision,
        });
        Ok(())
    }

    async fn authorize_renewal(&self, request: &mut TlsCertReq) -> Result<()> {
        let source = self.certificate()?;
        let instance = source
            .bot_instance
            .as_deref()
            .ok_or_else(|| Error::access_denied("renewal requires a bot instance"))?;
        let generation = source
            .generation
            .and_then(|generation| generation.checked_add(1))
            .ok_or_else(|| Error::access_denied("invalid source generation"))?;
        let item = self
            .state
            .backend
            .get(&bot_instance_key(&source.identity.username, instance))
            .await?;
        let stored: BotInstance = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid bot instance record"))?;
        if stored.bot_name != source.identity.username
            || stored.instance_id != instance
            || stored.generation != generation
            || request.generation != Some(generation)
            || request.bot_instance.as_deref() != Some(instance)
            || stored.last_operation_id.as_deref() != Some(request.operation_id.as_str())
        {
            return Err(Error::access_denied("renewal generation authority changed"));
        }
        let receipt = self
            .state
            .audit
            .check_release(&ReleaseRef {
                operation_id: request.operation_id.clone(),
                phase: "generation".into(),
            })
            .await?;
        if receipt.committed_revision != item.revision {
            return Err(Error::access_denied(
                "renewal generation lacks accepted authority",
            ));
        }
        let intent = self
            .state
            .backend
            .get(&format!("/auth/renewals/{}", request.operation_id))
            .await?;
        request.checks.extend([
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
            Condition::Revision {
                key: intent.key,
                revision: intent.revision,
            },
        ]);
        Ok(())
    }

    fn require_unscoped(&self) -> Result<()> {
        if self.parent.certificate().is_some_and(|source| {
            source.route_to_app.is_some()
                || source.route_to_database.is_some()
                || source.route_to_cluster.is_some()
        }) {
            return Err(Error::access_denied(
                "resource-scoped source cannot derive an unscoped credential",
            ));
        }
        Ok(())
    }

    async fn role_admission(
        &self,
        roles: &[String],
        mfa_verified: bool,
        ttl: &mut Duration,
    ) -> Result<pw_backend::authority::AdmissionChecks> {
        let authority = self.state.roles.authority(roles).await?;
        for name in roles {
            let role = authority.roles.get(name).ok_or_else(|| {
                Error::access_denied(format!("role '{name}' is no longer authoritative"))
            })?;
            if role.role.require_mfa && !mfa_verified {
                return Err(Error::access_denied(
                    "current role policy requires verified MFA",
                ));
            }
            if let Some(cap) = role.role.session_ttl {
                *ttl = (*ttl).min(Duration::from_secs(cap));
            }
        }
        Ok(authority.checks)
    }

    fn authorize_ssh_user_principals(&self, principals: &[String]) -> Result<()> {
        let logins = self
            .parent
            .identity()
            .traits
            .get("logins")
            .ok_or_else(|| Error::access_denied("SSH login policy is absent"))?;
        for principal in principals {
            if principal.is_empty() || !logins.iter().any(|login| login == principal) {
                return Err(Error::access_denied(format!(
                    "SSH principal {principal} is not permitted"
                )));
            }
        }
        if principals.is_empty() {
            return Err(Error::access_denied("SSH principal list must not be empty"));
        }
        Ok(())
    }

    pub async fn derive_ssh_user(&self, mut request: SshUserReq) -> Result<CertPair> {
        self.require_unscoped()?;
        if request.actor != self.parent.identity().username || request.username != request.actor {
            return Err(Error::access_denied(
                "SSH subject differs from verified source",
            ));
        }
        if request.principals.is_empty() {
            request.principals.push(request.username.clone());
        }
        self.authorize_ssh_user_principals(&request.principals)?;
        request.ttl = request.ttl.min(self.state.caps.ssh_user);
        let role_checks = self
            .role_admission(
                &self.parent.identity().roles,
                self.parent.identity().mfa_verified,
                &mut request.ttl,
            )
            .await?;
        role_checks
            .commit(|conditions| async move {
                request.checks.extend(conditions);
                let (expiry, admission_checks) = self
                    .admit(Purpose::SshUser, Request::SshUser(&request))
                    .await?;
                request.expires = Some(expiry);
                admission_checks
                    .commit(|conditions| async move {
                        request.checks.extend(conditions);
                        self.state.ca.issue_ssh_user(request).await
                    })
                    .await
            })
            .await
    }

    pub async fn derive_ssh_host(&self, mut request: SshHostReq) -> Result<CertPair> {
        self.require_unscoped()?;
        if request.actor != self.parent.identity().username
            || request.node_name != request.actor
            || !self
                .parent
                .identity()
                .roles
                .iter()
                .any(|role| role == "node")
        {
            return Err(Error::access_denied(
                "SSH host subject is not a verified enrolled node",
            ));
        }
        if request.principals.is_empty() {
            request.principals.push(request.node_name.clone());
        }
        // Enrolled nodes may certify only their verified name, never aliases or wildcards.
        // Current node-role authority is fenced below; app-relay catalogs do not govern SSH nodes.
        if request
            .principals
            .iter()
            .any(|principal| principal.is_empty() || principal != &request.node_name)
        {
            return Err(Error::access_denied(
                "SSH host principal is not the enrolled node name",
            ));
        }
        request.ttl = request.ttl.min(self.state.caps.ssh_host);
        let role_checks = self
            .role_admission(
                &self.parent.identity().roles,
                self.parent.identity().mfa_verified,
                &mut request.ttl,
            )
            .await?;
        role_checks
            .commit(|conditions| async move {
                request.checks.extend(conditions);
                let (expiry, admission_checks) = self
                    .admit(Purpose::SshHost, Request::SshHost(&request))
                    .await?;
                request.expires = Some(expiry);
                admission_checks
                    .commit(|conditions| async move {
                        request.checks.extend(conditions);
                        self.state.ca.issue_ssh_host(request).await
                    })
                    .await
            })
            .await
    }

    pub async fn derive_app_jwt(&self, mut request: JwtAppReq) -> Result<(String, SystemTime)> {
        let source = self.certificate()?;
        let route = source
            .route_to_app
            .as_ref()
            .ok_or_else(|| Error::access_denied("application JWT requires an app-scoped source"))?;
        if source.route_to_database.is_some()
            || source.route_to_cluster.is_some()
            || route.cluster != self.state.cluster
            || request.app_name != route.name
            || request.session_id != route.session_id
            || request.audience != route.name
            || request.actor != self.parent.identity().username
            || request.username != request.actor
            || request.traits != self.parent.identity().traits
            || request
                .roles
                .iter()
                .any(|role| !self.parent.identity().roles.contains(role))
        {
            return Err(Error::access_denied(
                "application assertion exceeds its signed source scope",
            ));
        }
        request.ttl = request.ttl.min(self.state.caps.app_jwt);
        let mut checks = self
            .role_admission(
                &request.roles,
                self.parent.identity().mfa_verified,
                &mut request.ttl,
            )
            .await?;
        checks.extend(
            crate::app_authority::authorize_app(
                self.state,
                self.parent,
                &route.name,
                route.target_port,
                false,
            )
            .await?,
        );
        checks
            .commit(|conditions| async move {
                request.checks.extend(conditions);
                let (expiry, admission_checks) = self
                    .admit(Purpose::AppJwt, Request::AppJwt(&request))
                    .await?;
                request.expires = Some(expiry);
                admission_checks
                    .commit(|conditions| async move {
                        request.checks.extend(conditions);
                        self.state.ca.issue_jwt_app(request).await
                    })
                    .await
            })
            .await
    }

    pub(crate) async fn delegate(
        &self,
        roles: Vec<String>,
        pathway_id: &str,
        ttl: Duration,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<pw_pathways::DelegatedCreds> {
        self.require_unscoped()?;
        let (source, source_checks) = source_authority(self.state, self.parent).await?;
        let mut ttl = ttl.min(self.state.caps.pathway);
        let mut checks = self
            .role_admission(
                &self.parent.identity().roles,
                self.parent.identity().mfa_verified,
                &mut ttl,
            )
            .await?;
        checks.extend(
            self.role_admission(&roles, self.parent.identity().mfa_verified, &mut ttl)
                .await?,
        );
        checks.extend(source_checks);
        checks.add_conditions(caller_checks);
        checks
            .commit(|conditions| async move {
                let grant = self
                    .grants
                    .create(crate::delegation_grant::DelegationGrantRequest {
                        parent: self.parent,
                        cluster: &self.state.cluster,
                        origin: source,
                        roles,
                        pathway_id,
                        ttl,
                        operation_id,
                        checks: conditions,
                    })
                    .await?;
                let pair = self
                    .sign_grant(grant, ttl, operation_id, Vec::new())
                    .await?;
                let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
                    self.state.ca.as_ref(),
                    &pair.cert_pem,
                    &format!("recovery:{}", pair.release_ref.operation_id),
                )
                .await?;
                Ok(pw_pathways::DelegatedCreds {
                    cert_pem: pair.cert_pem,
                    key_pem: pair.key_pem,
                    trust,
                })
            })
            .await
    }

    /// An orchestrator presents only a durable grant identifier, never owner claims.
    pub async fn derive_delegated(
        &self,
        pathway_id: &str,
        ttl: Duration,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<CertPair> {
        self.require_unscoped()?;
        if !self
            .parent
            .identity()
            .roles
            .iter()
            .any(|role| role == "pathways-orchestrator")
        {
            return Err(Error::access_denied(
                "delegation requires orchestrator authority",
            ));
        }
        let grant = self.grants.get(pathway_id).await?;
        self.sign_grant(grant, ttl, operation_id, caller_checks)
            .await
    }

    async fn sign_grant(
        &self,
        grant: crate::StoredDelegationGrant,
        ttl: Duration,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<CertPair> {
        if grant.request.cluster != self.state.cluster {
            return Err(Error::access_denied(
                "delegation grant belongs to another cluster",
            ));
        }
        let mut ttl = ttl.min(grant.request.ttl).min(self.state.caps.pathway);
        let mut checks = self
            .role_admission(
                &self.parent.identity().roles,
                self.parent.identity().mfa_verified,
                &mut ttl,
            )
            .await?;
        checks.extend(
            self.role_admission(
                &grant.request.owner.roles,
                grant.request.owner.mfa_verified,
                &mut ttl,
            )
            .await?,
        );
        checks.extend(
            self.role_admission(
                &grant.request.roles,
                grant.request.owner.mfa_verified,
                &mut ttl,
            )
            .await?,
        );
        checks.extend(
            self.state
                .locks
                .check_guarded(&self.parent.identity().username)
                .await?,
        );
        checks.extend(
            self.state
                .locks
                .check_guarded(&grant.request.owner.username)
                .await?,
        );
        checks.add_conditions(grant.request.checks.clone());
        checks.add_conditions(vec![grant.authority_condition()]);
        checks.add_conditions(caller_checks);
        checks
            .commit(|conditions| async move {
                let mut request = TlsCertReq {
                    operation_id: operation_id.into(),
                    actor: self.parent.identity().username.clone(),
                    username: grant.request.owner.username,
                    roles: grant.request.roles,
                    traits: grant.request.owner.traits,
                    cluster: grant.request.cluster.clone(),
                    ttl,
                    expires: Some(grant.expires_at),
                    renewable: false,
                    bot_name: None,
                    pinned_ip: grant.request.pinned_ip,
                    route_to_app: Some(pw_identity::RouteToApp {
                        name: format!("pathway/{}", grant.request.pathway_id),
                        session_id: grant.request.pathway_id,
                        target_port: 0,
                        cluster: grant.request.cluster,
                    }),
                    route_to_database: None,
                    route_to_cluster: None,
                    bot_instance: None,
                    generation: None,
                    mfa_verified: grant.request.owner.mfa_verified,
                    host_binding: None,
                    checks: conditions,
                };
                let (expiry, admission_checks) =
                    self.admit(Purpose::Pathway, Request::Tls(&request)).await?;
                request.expires = Some(expiry);
                admission_checks
                    .commit(|conditions| async move {
                        request.checks.extend(conditions);
                        self.state.ca.issue_tls(request).await
                    })
                    .await
            })
            .await
    }

    async fn admit(
        &self,
        purpose: Purpose,
        request: Request<'_>,
    ) -> Result<(SystemTime, AdmissionChecks)> {
        let (operation_id, actor, ttl, ceiling, checks) = request.metadata();
        let (origin, mut origin_checks) = source_authority(self.state, self.parent).await?;
        let parent_deadline = self
            .parent
            .expires_at()
            .min(self.parent.source_expires_at());
        let ceiling = if matches!(&request, Request::Tls(request) if request.renewable) {
            ceiling
        } else {
            let source_deadline = origin.expires_at.min(parent_deadline);
            Some(ceiling.map_or(source_deadline, |expiry| expiry.min(source_deadline)))
        };
        let source_hash = format!(
            "{:x}",
            Sha256::digest(self.parent.source_binding().as_bytes())
        );
        let purpose = serde_json::to_string(&purpose)
            .map_err(|_| Error::internal("credential purpose encode"))?;
        let request_bytes = serde_json::to_vec(&(
            "credential-admission-v4",
            &source_hash,
            &origin,
            origin_checks.conditions(),
            &purpose,
            &request,
        ))
        .map_err(|_| Error::internal("credential admission encode"))?;
        let request_hash = format!("{:x}", Sha256::digest(&request_bytes));
        let key = crate::derivation_key(operation_id);
        let admission: Admission = match self.state.backend.get(&key).await {
            Ok(item) => serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid credential admission"))?,
            Err(Error::NotFound(_)) => {
                let now = SystemTime::now();
                let expires = now
                    .checked_add(ttl)
                    .map(|expiry| ceiling.map_or(expiry, |ceiling| expiry.min(ceiling)))
                    .filter(|expiry| *expiry > now)
                    .ok_or_else(|| {
                        Error::access_denied("credential derivation has no remaining lifetime")
                    })?;
                let event = AuditEvent::new("credential.derivation.authorized")
                    .for_operation(operation_id, "credential-admission")
                    .with("actor", actor)
                    .with("source_hash", &source_hash)
                    .with("parent_operation_id", &origin.operation_id)
                    .with("parent_credential_id", &origin.credential_id)
                    .with("purpose", &purpose)
                    .with("scope_hash", &request_hash);
                Admission {
                    operation_id: operation_id.into(),
                    source_hash: source_hash.clone(),
                    parent: origin.clone(),
                    request_hash: request_hash.clone(),
                    purpose: purpose.clone(),
                    expires,
                    authority_until: expires.min(origin.expires_at).min(parent_deadline),
                    release: event.release_ref(),
                    event,
                    request_json: String::from_utf8(request_bytes)
                        .map_err(|_| Error::internal("credential admission UTF-8 encode"))?,
                }
            }
            Err(error) => return Err(error),
        };
        if admission.operation_id != operation_id
            || admission.source_hash != source_hash
            || admission.request_hash != request_hash
            || admission.purpose != purpose
            || admission.parent != origin
            || admission.release.operation_id != operation_id
            || admission.release.phase != "credential-admission"
            || admission.event.release_ref() != admission.release
            || format!("{:x}", Sha256::digest(admission.request_json.as_bytes())) != request_hash
        {
            return Err(Error::already_exists(
                "credential derivation request changed",
            ));
        }
        let now = SystemTime::now();
        if admission.expires <= now || admission.authority_until <= now {
            return Err(Error::access_denied("credential derivation expired"));
        }
        if admission.authority_until > parent_deadline
            || ceiling.is_some_and(|ceiling| admission.expires > ceiling)
        {
            return Err(Error::access_denied(
                "recovered credential exceeds current source authority",
            ));
        }
        // Re-enter the original atomic audit operation, including after an accepted-write response
        // loss. The stored event and expiry keep recovery byte-identical rather than recomputing time.
        let value = serde_json::to_vec(&admission)
            .map_err(|_| Error::internal("credential admission encode"))?;
        let mut publication_checks = checks.to_vec();
        publication_checks.extend_from_slice(origin_checks.conditions());
        let receipt = self
            .state
            .audit
            .commit(
                AuditIntent::new(
                    admission.event,
                    publication_checks,
                    Some(admission.authority_until),
                ),
                Batch {
                    operation_id: format!("{operation_id}:credential-admission"),
                    checks: vec![Condition::Absent { key: key.clone() }],
                    writes: vec![Mutation::Put(Item::new(&key, value))],
                },
            )
            .await?;
        let item = self.state.backend.get(&key).await?;
        if receipt.committed_revision != item.revision
            || receipt.scope_hash.as_deref() != Some(request_hash.as_str())
        {
            return Err(Error::access_denied("credential admission is not accepted"));
        }
        origin_checks.add_conditions(vec![Condition::Revision {
            key: item.key,
            revision: item.revision,
        }]);
        Ok((admission.expires, origin_checks))
    }
}

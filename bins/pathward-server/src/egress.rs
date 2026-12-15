//! Control-plane composition for pathway egress. App keys remain inside this process.
use std::{net::{IpAddr, Ipv4Addr, Ipv6Addr}, sync::Arc, time::SystemTime};
use async_trait::async_trait;
use pw_backend::{Condition, authority::AdmissionChecks};
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use pw_proxy::egress_app::{AppCredentialIssuer, AppEgressTarget, TrustedAppConnector};
use pw_rbac::RoleStore;

struct AppIssuer(Arc<pw_auth::AuthState>);
#[async_trait]
impl AppCredentialIssuer for AppIssuer {
    async fn issue(&self, source: &AuthContext, target: &AppEgressTarget,
        operation_id: &str, expires_at: SystemTime, checks: AdmissionChecks,
        connection: &tokio::net::TcpStream) -> Result<pw_ca::CertPair> {
        // Each flow is a distinct signing operation, linked to its runtime operation.
        // The connector makes no automatic issuance retry after an ambiguous result.
        let operation = format!("{operation_id}:egress:{}", uuid::Uuid::new_v4());
        pw_auth::issue_app_for_egress(&self.0, source, pw_identity::RouteToApp {
            name: target.canonical_name.clone(), target_port: target.target_port,
            session_id: operation, cluster: self.0.cluster.clone(),
        }, expires_at, checks, connection).await
    }
}

struct AppConnector {
    auth: Arc<pw_auth::AuthState>,
    roles: Arc<pw_rbac::BackendRoleStore>,
    connection: TrustedAppConnector<AppIssuer>,
}
#[async_trait]
impl pw_pathways_svc::authority::ApplicationConnector for AppConnector {
    async fn authorize(&self, parent: &AuthContext, name: &str, port: u16,
        expires_at: SystemTime) -> Result<Option<AdmissionChecks>> {
        if expires_at <= SystemTime::now() {
            return Err(Error::access_denied("application egress runtime expired"));
        }
        // Read the set marker before enumeration so insertions and route changes
        // conflict with the guard/signing admission, including alternate replicas.
        let catalog_key = pw_adminops::relays::RELAY_CATALOG_GENERATION_KEY;
        let catalog = match self.auth.backend.get(catalog_key).await {
            Ok(item) => Condition::Revision { key: catalog_key.into(), revision: item.revision },
            Err(Error::NotFound(_)) => Condition::Absent { key: catalog_key.into() },
            Err(error) => return Err(error),
        };
        let limit = pw_adminops::relays::MAX_EGRESS_RELAY_DEFINITIONS;
        let definitions = self.auth.backend.get_range(pw_adminops::relays::RELAY_DEF_PREFIX, "/relay_defs0", limit + 1).await?;
        if definitions.len() > limit {
            return Err(Error::access_denied("egress relay catalog capacity exceeded"));
        }
        let authority = self.roles.authority(&parent.identity().roles).await?;
        let mut route_conditions = vec![catalog];
        let mut found = false;
        for item in definitions {
            let definition: pw_adminops::relays::RelayDef = serde_json::from_slice(&item.value)
                .map_err(|error| Error::unavailable(format!("application catalog decode: {error}")))?;
            if item.key != format!("{}{}", pw_adminops::relays::RELAY_DEF_PREFIX, definition.node_name) {
                return Err(Error::access_denied("application catalog key/name mismatch"));
            }
            for app in definition.apps.into_iter().filter(|app| app.name == name) {
                pw_app::validate_target_port(&app.uri, port,
                    app.tcp_ports.iter().map(|port| pw_app::TcpPort { port: *port, end_port: 0 }))?;
                if authority.roles.is_empty() || (!app.required_roles.is_empty()
                    && !app.required_roles.iter().any(|role| authority.roles.contains_key(role))) {
                    return Err(Error::access_denied("no current role permits this application"));
                }
                if authority.requires_step_up(parent.identity(), pw_rbac::ResourceKind::App,
                    pw_rbac::Action::Read, &app.into_access_labels())? {
                    return Err(Error::mfa_required("application read requires separate approval"));
                }
                found = true;
                route_conditions.push(Condition::Revision { key: item.key.clone(), revision: item.revision.clone() });
            }
        }
        if !found { return Ok(None); }
        let mut checks = authority.checks;
        route_conditions.extend(self.auth.ca.trust_view(pw_ca::CaType::Tls).await?.authority_checks());
        checks.add_conditions(route_conditions);
        Ok(Some(checks))
    }

    async fn connect(&self, parent: &AuthContext, name: &str, port: u16,
        expires_at: SystemTime, operation_id: &str, route_checks: AdmissionChecks)
        -> Result<Box<dyn pw_pathways_egress::Upstream>> {
        let stream = self.connection.connect(parent,
            AppEgressTarget { canonical_name: name.into(), target_port: port },
            operation_id, expires_at, route_checks).await?;
        Ok(Box::new(stream))
    }
}

pub(super) async fn authority_factory(orchestrator: Arc<pw_pathways_svc::Orchestrator>,
    auth: Arc<pw_auth::AuthState>, runtime: Arc<pw_session::guard::SessionRuntime>,
    roles: Arc<pw_rbac::BackendRoleStore>, listen: &str, server_name: &str)
    -> Result<Arc<dyn pw_pathways_remote::HostAuthorityFactory>> {
    let mut ingress = tokio::net::lookup_host(listen).await.map_err(Error::unavailable)?
        .next().ok_or_else(|| Error::bad_parameter("proxy listen address did not resolve"))?;
    if ingress.ip().is_unspecified() {
        ingress.set_ip(match ingress.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        });
    }
    let connection = TrustedAppConnector::new(Arc::new(AppIssuer(auth.clone())),
        ingress, server_name, auth.ca.clone())?;
    let connector = Arc::new(AppConnector { auth: auth.clone(), roles, connection });
    let authority = pw_pathways_svc::authority::EgressAuthorityAdapter::new(
        orchestrator, runtime, connector, ingress);
    Ok(Arc::new(pw_pathways_remote::SourceAuthorityFactory::new(Arc::new(authority))))
}

struct GuestAuthority {
    orchestrator: Arc<pw_pathways_svc::Orchestrator>,
    auth: Arc<pw_auth::AuthState>,
    runtime: Arc<pw_session::guard::SessionRuntime>,
}

#[async_trait]
impl pw_proxy::GuestTunnelAuthority for GuestAuthority {
    async fn admit(&self, guest: &AuthContext) -> Result<(String, pw_session::guard::SessionGuard)> {
        let leaf = guest.certificate()
            .ok_or_else(|| Error::access_denied("guest registration requires TLS provenance"))?;
        let mut admission = self.orchestrator.guest_admission(leaf).await?;
        admission.checks.extend(self.auth.credentials.pathway_registration(
            &admission.owner, guest, &admission.runtime, &admission.operation_id,
        ).await?);
        admission.checks.add_conditions(self.auth.ca.trust_view(pw_ca::CaType::Tls).await?.authority_checks());
        let scope = admission.runtime.registration_scope(&admission.operation_id)?;
        let expires = admission.expires_at.min(guest.expires_at()).min(guest.source_expires_at());
        let guard = pw_session::guard::SessionGuard::admit(
            &self.runtime, admission.owner, admission.checks, expires,
        ).await?;
        Ok((scope, guard))
    }
}

pub(super) fn guest_authority(
    orchestrator: Arc<pw_pathways_svc::Orchestrator>,
    auth: Arc<pw_auth::AuthState>,
    runtime: Arc<pw_session::guard::SessionRuntime>,
) -> Arc<dyn pw_proxy::GuestTunnelAuthority> {
    Arc::new(GuestAuthority { orchestrator, auth, runtime })
}

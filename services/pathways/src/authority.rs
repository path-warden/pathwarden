use async_trait::async_trait;
use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, HostBinding};
use pw_pathways_egress::{CanonicalHost, DestinationPolicy, EgressDecision};
use pw_pathways_egress::forward::Upstream;
use pw_pathways_remote::authority::{AuthorizedEgress, RuntimeEgressAuthority};
use pw_pathways_remote::protocol::{EgressDestination, EgressPurpose, EgressRequest};
use pw_session::guard::{SessionGuard, SessionRuntime};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::io::AsyncWriteExt;

use crate::Orchestrator;

#[async_trait]
pub trait ApplicationConnector: Send + Sync {
    async fn authorize(
        &self,
        parent: &AuthContext,
        name: &str,
        port: u16,
        expires_at: SystemTime,
    ) -> Result<Option<AdmissionChecks>>;
    async fn connect(
        &self,
        parent: &AuthContext,
        name: &str,
        port: u16,
        expires_at: SystemTime,
        operation_id: &str,
        route_checks: AdmissionChecks,
    ) -> Result<Box<dyn Upstream>>;
}
/// Control-plane owner of runtime egress authority. It retains no owner data after restart:
/// `Orchestrator::runtime_owner` is the process-local possession proof and is fail-closed.
pub struct EgressAuthorityAdapter {
    orchestrator: Arc<Orchestrator>,
    runtime: Arc<SessionRuntime>,
    app_connector: Arc<dyn ApplicationConnector>,
    guest_ingress: std::net::SocketAddr,
}

impl EgressAuthorityAdapter {
    pub fn new(
        orchestrator: Arc<Orchestrator>,
        runtime: Arc<SessionRuntime>,
        app_connector: Arc<dyn ApplicationConnector>,
        guest_ingress: std::net::SocketAddr,
    ) -> Self {
        Self { orchestrator, runtime, app_connector, guest_ingress }
    }
}

#[async_trait]
impl RuntimeEgressAuthority for EgressAuthorityAdapter {
    async fn authorize(
        &self,
        host: &HostBinding,
        request: &EgressRequest,
    ) -> Result<AuthorizedEgress> {
        request.validate()?;
        let runtime = &request.runtime;
        let pathway = self.orchestrator.store().get(&runtime.pathway_id).await?;
        if pathway.generation != runtime.generation
            || pathway.owner != runtime.owner
            || pathway.host_binding.as_ref() != Some(host)
            || pathway.host_id.as_deref() != Some(host.host_id.as_str())
            // The record names the transport; the signed binding names the local VMM.
            || pathway.backend != "remote"
            || pathway.operation_id != request.operation_id
        {
            return Err(Error::access_denied("runtime host or generation binding mismatch"));
        }
        let (snapshot, policy_checks) = self.orchestrator.egress_policy_snapshot(&pathway).await?;
        if snapshot.revision != request.policy_revision {
            return Err(Error::access_denied("egress policy revision is stale"));
        }
        if let EgressPurpose::Policy { snapshot: requested } = &request.purpose {
            if requested.revision != snapshot.revision
                || requested.policy != snapshot.policy
                || requested.internal_apps != snapshot.internal_apps
            {
                return Err(Error::access_denied("egress policy snapshot is not authoritative"));
            }
        }
        let expires_at = pathway.expires_at;
        let (owner, mut checks) = self.orchestrator.egress_owner_admission(&pathway, &snapshot.policy).await?;
        // Root authority survives legitimate policy cutover. Every policy/flow grant
        // independently pins both the policy row and its captured catalog revision.
        if !matches!(request.purpose, EgressPurpose::Runtime) {
            checks.add_conditions(policy_checks);
        }
        let policy = DestinationPolicy::compile(&snapshot.policy, &snapshot.internal_apps)?;
        let mut app_route = None;
        if let EgressPurpose::Flow { destination, key } = &request.purpose {
            match destination {
                EgressDestination::App { name, original } => {
                    if *original != key.destination
                        || !policy.contains_app(name)
                        || !matches!(key.transport, pw_pathways_remote::protocol::EgressTransport::Tcp)
                    {
                        return Err(Error::access_denied("internal application is not authoritative"));
                    }
                    let route_checks = self
                        .app_connector
                        .authorize(&owner, name, key.destination.port(), expires_at)
                        .await?
                        .ok_or_else(|| Error::access_denied("internal application authorization denied"))?;
                    checks.extend(route_checks);
                    app_route = Some(checks.clone());
                }
                EgressDestination::External { address, name } => {
                    if *address != key.destination {
                        return Err(Error::access_denied("external destination tuple mismatch"));
                    }
                    let host = match name {
                        Some(name) => CanonicalHost::parse(name)?,
                        None => CanonicalHost::Ip(address.ip()),
                    };
                    if !matches!(policy.classify(&host), EgressDecision::ForwardExternal) {
                        return Err(Error::access_denied("destination denied by current egress policy"));
                    }
                }
                EgressDestination::Dns | EgressDestination::ControlPlane => {}
            }
        }
        let mut guard = SessionGuard::admit(
            &self.runtime,
            owner.clone(),
            checks,
            pathway.expires_at,
        )
        .await?;
        let mut upstream = if let EgressPurpose::Flow {
            destination: EgressDestination::App { name, original },
            ..
        } = &request.purpose
        {
            let route_checks = app_route
                .ok_or_else(|| Error::access_denied("internal application route missing"))?;
            let cancel = guard.cancellation_token();
            let connected = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(Error::access_denied("egress authority revoked during connection")),
                result = self.app_connector.connect(
                    &owner, name, original.port(), expires_at, &request.operation_id, route_checks,
                ) => result,
            };
            match connected {
                Ok(upstream) => Some(upstream),
                Err(error) => {
                    guard.stop().await?;
                    return Err(error);
                }
            }
        } else if matches!(request.purpose, EgressPurpose::Flow {
            destination: EgressDestination::ControlPlane, ..
        }) {
            let cancel = guard.cancellation_token();
            let connected = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(Error::access_denied("guest control authority revoked")),
                result = async {
                    let socket = if self.guest_ingress.is_ipv4() {
                        tokio::net::TcpSocket::new_v4()
                    } else {
                        tokio::net::TcpSocket::new_v6()
                    }.map_err(Error::unavailable)?;
                    socket.set_recv_buffer_size(16 * 1024).map_err(Error::unavailable)?;
                    socket.set_send_buffer_size(16 * 1024).map_err(Error::unavailable)?;
                    let stream = socket.connect(self.guest_ingress).await.map_err(Error::unavailable)?;
                    Ok::<Box<dyn Upstream>, Error>(Box::new(stream))
                } => result,
            };
            match connected {
                Ok(stream) => Some(stream),
                Err(error) => {
                    guard.stop().await?;
                    return Err(error);
                }
            }
        } else {
            None
        };
        if matches!(request.purpose, EgressPurpose::GuestRegistered) {
            let registered = self.orchestrator.guest_registered(runtime, &request.operation_id)?;
            let (stream, mut owner) = tokio::io::duplex(1);
            owner.write_u8(u8::from(registered)).await.map_err(Error::unavailable)?;
            guard = guard.with_cleanup(async move { drop(owner); Ok(()) });
            upstream = Some(Box::new(stream));
        }
        Ok(AuthorizedEgress { guard, upstream })
    }
}

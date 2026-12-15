//! Host-side admission over the current authenticated control-plane session.
use std::{sync::{Arc, Mutex}, time::Duration};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{EgressPolicySnapshot, RuntimeIdentity};
use pw_pathways_egress::{AuthorityGrant, Destination, DialTarget, EgressAuthority, FlowKey, RuntimeAuthority, Transport};
use pw_session::guard::{SessionGuard, SessionRuntime};
use pw_session::forwarded::ForwardedStream;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio::io::AsyncReadExt;
use crate::protocol::{EgressDestination, EgressFlowKey, EgressPurpose, EgressRequest, EgressTransport};

pub(crate) const MAX_ADMISSIONS: usize = 64;
pub(crate) struct PendingAuthority {
    pub request: Vec<u8>,
    pub owner: String,
    pub reply: oneshot::Sender<Result<(SessionGuard, ForwardedStream)>>,
}

/// A connection-local capability is installed by the authenticated host server.
/// Reconnection never revives an old runtime's guard or changes its source session.
#[derive(Default)]
pub struct HostAuthorityClient {
    sender: Mutex<Option<mpsc::Sender<PendingAuthority>>>,
}
impl HostAuthorityClient {
    pub(crate) fn attach(&self) -> Result<mpsc::Receiver<PendingAuthority>> {
        let mut current = self.sender.lock().map_err(|_| Error::internal("authority client poisoned"))?;
        if current.as_ref().is_some_and(|sender| !sender.is_closed()) {
            return Err(Error::access_denied("host authority session is already attached"));
        }
        let (sender, receiver) = mpsc::channel(MAX_ADMISSIONS);
        *current = Some(sender);
        Ok(receiver)
    }

    fn current(&self) -> Result<mpsc::Sender<PendingAuthority>> {
        self.sender.lock().map_err(|_| Error::internal("authority client poisoned"))?
            .as_ref().cloned().ok_or_else(|| Error::unavailable("host authority session is not connected"))
    }

}

#[async_trait]
impl RuntimeAuthority for HostAuthorityClient {
    async fn acquire(&self, runtime: &RuntimeIdentity, operation_id: &str, revision: &str)
        -> Result<(SessionGuard, Arc<dyn EgressAuthority>)> {
        let sender = self.current()?;
        let request = EgressRequest { runtime: runtime.clone(), operation_id: operation_id.to_owned(),
            policy_revision: revision.to_owned(), purpose: EgressPurpose::Runtime };
        let (guard, stream) = admit(&sender, request).await?;
        let cancel = guard.cancellation_token();
        let guard = guard.with_cleanup(async move { drop(stream); Ok(()) });
        Ok((guard, Arc::new(RemoteRuntimeAuthority {
            sender, runtime: runtime.clone(), operation_id: operation_id.to_owned(), cancel,
        })))
    }

    async fn guest_registered(&self, runtime: &RuntimeIdentity, operation_id: &str, revision: &str) -> Result<bool> {
        let sender = self.current()?;
        let (guard, mut stream) = admit(&sender, EgressRequest {
            runtime: runtime.clone(), operation_id: operation_id.to_owned(),
            policy_revision: revision.to_owned(), purpose: EgressPurpose::GuestRegistered,
        }).await?;
        let status = tokio::time::timeout(Duration::from_secs(3), stream.read_u8()).await;
        drop(stream);
        guard.stop().await?;
        match status.map_err(|_| Error::unavailable("guest registration reply deadline"))?
            .map_err(Error::unavailable)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::bad_parameter("invalid guest registration reply")),
        }
    }
}

async fn admit(sender: &mpsc::Sender<PendingAuthority>, request: EgressRequest)
    -> Result<(SessionGuard, ForwardedStream)> {
    request.validate()?;
    let bytes = serde_json::to_vec(&request).map_err(Error::bad_parameter)?;
    if bytes.len() > 64 * 1024 { return Err(Error::bad_parameter("authority request exceeds bound")); }
    let (reply, response) = oneshot::channel();
    sender.try_send(PendingAuthority { request: bytes, owner: request.runtime.owner, reply })
        .map_err(|_| Error::unavailable("host authority admission capacity unavailable"))?;
    tokio::time::timeout(Duration::from_secs(10), response).await
        .map_err(|_| Error::unavailable("host authority admission timed out"))?
        .map_err(|_| Error::unavailable("host authority session closed"))?
}

pub(crate) async fn receive(runtime: &SessionRuntime, channel: pw_identity::forwarded::ForwardedChannel,
    owner: &str) -> Result<(SessionGuard, ForwardedStream)> {
    if channel.context().identity().username != owner {
        return Err(Error::access_denied("authority owner does not match runtime"));
    }
    let mut admitted = None;
    pw_session::forwarded::serve(runtime, channel, |guard, stream, request| {
        admitted = Some((guard, stream, request));
        std::future::ready(Ok(()))
    }).await?;
    let (guard, stream, request) = admitted
        .ok_or_else(|| Error::internal("authority protocol omitted admission"))?;
    if request.protocol != pw_session::forwarded::Protocol::Egress || request.app_assertion.is_some() {
        drop(stream);
        guard.stop().await?;
        return Err(Error::access_denied("authority channel carries a different protocol"));
    }
    Ok((guard, stream))
}

struct RemoteRuntimeAuthority {
    sender: mpsc::Sender<PendingAuthority>,
    runtime: RuntimeIdentity,
    operation_id: String,
    cancel: CancellationToken,
}
impl RemoteRuntimeAuthority {
    async fn request(&self, revision: &str, purpose: EgressPurpose) -> Result<(SessionGuard, ForwardedStream)> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(Error::access_denied("runtime authority stopped")),
            result = admit(&self.sender, EgressRequest { runtime: self.runtime.clone(),
                operation_id: self.operation_id.clone(), policy_revision: revision.to_owned(), purpose }) => result,
        }
    }
}
#[async_trait]
impl EgressAuthority for RemoteRuntimeAuthority {
    fn cancellation_token(&self) -> CancellationToken { self.cancel.clone() }

    async fn admit(&self, key: FlowKey, destination: &Destination, revision: &str) -> Result<AuthorityGrant> {
        let internal = matches!(destination, Destination::Forward(DialTarget::InternalApp { .. }) | Destination::ControlPlane);
        let destination = match destination {
            Destination::Dns => EgressDestination::Dns,
            Destination::ControlPlane => EgressDestination::ControlPlane,
            Destination::Forward(DialTarget::External { address, name }) => EgressDestination::External {
                address: *address, name: name.as_ref().map(ToString::to_string) },
            Destination::Forward(DialTarget::InternalApp { name, original }) => EgressDestination::App {
                name: name.to_string(), original: *original },
        };
        let key = EgressFlowKey { transport: match key.transport { Transport::Tcp => EgressTransport::Tcp, Transport::Udp => EgressTransport::Udp },
            guest: key.guest, destination: key.destination };
        let (guard, stream) = self.request(revision, EgressPurpose::Flow { key, destination }).await?;
        if internal {
            Ok(AuthorityGrant { guard, upstream: Some(Box::new(stream)) })
        } else {
            Ok(AuthorityGrant { guard: guard.with_cleanup(async move { drop(stream); Ok(()) }), upstream: None })
        }
    }

    async fn accept_policy(&self, snapshot: &EgressPolicySnapshot) -> Result<()> {
        let revision = snapshot.revision.clone();
        let (guard, stream) = self.request(&revision, EgressPurpose::Policy { snapshot: snapshot.clone() }).await?;
        drop(stream);
        guard.stop().await
    }
}

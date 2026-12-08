//! Source-owned egress authority on the exact authenticated host connection.
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::HostBinding;
use pw_session::guard::SessionGuard;
use pw_pathways_egress::Upstream;
use std::{sync::Arc, time::{Duration, SystemTime}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::Semaphore};
use crate::{host::HostAuthorityFactory, protocol::{read_channel_kind, ChannelKind, EgressRequest}};

pub struct AuthorizedEgress {
    pub guard: SessionGuard,
    pub upstream: Option<Box<dyn Upstream>>,
}

#[async_trait]
pub trait RuntimeEgressAuthority: Send + Sync {
    async fn authorize(&self, host: &HostBinding, request: &EgressRequest) -> Result<AuthorizedEgress>;
}

/// Creates a handler only from proxy-verified host binding and credential expiry.
/// Each instance bounds live authority channels, not merely simultaneous frame reads.
pub struct SourceAuthorityFactory {
    authority: Arc<dyn RuntimeEgressAuthority>,
}
impl SourceAuthorityFactory {
    pub fn new(authority: Arc<dyn RuntimeEgressAuthority>) -> Self { Self { authority } }
}
impl HostAuthorityFactory for SourceAuthorityFactory {
    fn for_host(&self, binding: HostBinding, source_expires: SystemTime) -> Arc<dyn pw_tunnel::ChannelHandler> {
        Arc::new(SourceAuthorityHandler {
            authority: self.authority.clone(), binding, source_expires,
            channels: Semaphore::new(4096),
            pending: Semaphore::new(64),
        })
    }
}

struct SourceAuthorityHandler {
    authority: Arc<dyn RuntimeEgressAuthority>,
    binding: HostBinding,
    source_expires: SystemTime,
    channels: Semaphore,
    pending: Semaphore,
}
#[async_trait]
impl pw_tunnel::ChannelHandler for SourceAuthorityHandler {
    async fn handle(&self, mut stream: Box<dyn pw_tunnel::RwStream>) -> Result<()> {
        let _capacity = self.channels.try_acquire()
            .map_err(|_| Error::unavailable("host authority channel capacity exhausted"))?;
        let pending = self.pending.try_acquire()
            .map_err(|_| Error::unavailable("host authority admission capacity exhausted"))?;
        let remaining = self.source_expires.duration_since(SystemTime::now())
            .map_err(|_| Error::unauthenticated("host source credential expired"))?;
        let expires = tokio::time::Instant::now() + remaining;
        let request = tokio::time::timeout(Duration::from_secs(3).min(remaining), async {
            if read_channel_kind(&mut stream).await? != ChannelKind::EgressAuthority {
                return Err(Error::access_denied("host incoming channel is not an authority request"));
            }
            let length = stream.read_u32().await.map_err(Error::unavailable)? as usize;
            if length == 0 || length > 64 * 1024 {
                return Err(Error::bad_parameter("invalid egress authority request length"));
            }
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await.map_err(Error::unavailable)?;
            let request: EgressRequest = serde_json::from_slice(&bytes).map_err(Error::bad_parameter)?;
            request.validate()?;
            Ok(request)
        }).await.map_err(|_| Error::unavailable("host authority request deadline"))??;
        let AuthorizedEgress { guard, upstream } = tokio::time::timeout(
            Duration::from_secs(10).min(expires.saturating_duration_since(tokio::time::Instant::now())),
            self.authority.authorize(&self.binding, &request),
        ).await.map_err(|_| Error::unavailable("host authority admission deadline"))??;
        drop(pending);
        let context = guard.context().clone();
        if context.identity().username != request.runtime.owner || context.certificate_der().is_none() {
            drop(upstream);
            guard.stop().await?;
            return Err(Error::access_denied("runtime authority lacks retained owner certificate provenance"));
        }
        let cancel = guard.cancellation_token();
        let (guard, upstream): (SessionGuard, Box<dyn Upstream>) = match upstream {
            Some(upstream) => (guard, upstream),
            None => {
                // An authority-only channel has no data consumer. Keep both bounded ends
                // alive until joined guard cleanup; dropping either during admission would
                // falsely signal completed work and tear down the freshness protocol.
                let (stream, owner) = tokio::io::duplex(1);
                (guard.with_cleanup(async move { drop(owner); Ok(()) }), Box::new(stream))
            }
        };
        let relay = pw_session::forwarded::relay(
            guard,
            upstream,
            pw_session::forwarded::Request { protocol: pw_session::forwarded::Protocol::Egress, app_assertion: None },
            async move {
                let der = context.certificate_der()
                    .ok_or_else(|| Error::access_denied("owner certificate provenance missing"))?;
                if der.is_empty() || der.len() > pw_identity::forwarded::MAX_CERT_LEN {
                    return Err(Error::access_denied("owner certificate exceeds forwarding bound"));
                }
                tokio::time::timeout(Duration::from_secs(3), async {
                    stream.write_u32(der.len() as u32).await?;
                    stream.write_all(der).await?;
                    stream.flush().await
                }).await.map_err(|_| Error::unavailable("owner certificate header write deadline"))?
                    .map_err(Error::unavailable)?;
                Ok(stream)
            },
        );
        let expiry = async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = tokio::time::sleep_until(expires) => cancel.cancel(),
            }
        };
        let (result, ()) = tokio::join!(relay, expiry);
        result
    }
}

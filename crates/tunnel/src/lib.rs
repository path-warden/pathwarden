//! Reverse SSH tunnel over TLS (design.md §2.4, §3.7; Requirement 10).
//!
//! The relay opens one outbound mTLS connection to the proxy; inside that TLS byte stream both peers
//! run an SSH transport (`russh`). To match Teleport the relay is the SSH **client**
//! ([`serve_relay`]) and the proxy is the SSH **server** ([`serve_proxy_server`]), so the proxy opens
//! channels toward the relay to deliver user/connector requests. SSH channels are the
//! stream-multiplexing primitive. The relay authenticates to the proxy by publickey; the outer mTLS
//! handshake remains the authoritative trust boundary (teleport-parity-hardening Requirement 5,
//! Option B: mTLS-authoritative).
//!
//! The proxy tracks live relay tunnels in a [`RelayPool`] and opens a channel per request, writing
//! the caller's app-certificate DER as a length-prefixed header; the relay verifies it and bridges
//! to the upstream ([`mod@relay`]).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod connection;
pub mod health;
pub mod identity;
mod relay;
pub mod supervisor;

pub use relay::{
    establish_relay, read_cert_header, serve_relay, serve_relay_with, serve_relay_with_aux,
    AuxChannelCb, CertRoutedHandler, ChannelBridge, ChannelHandler, ChannelVerifier,
    EstablishedRelay, RelayConfig, RwStream,
};

use dashmap::DashMap;
use pw_errs::{Error, Result};
use pw_lifecycle::{wait_for_retry, FailureClass, RetryPolicy};
use russh::keys::{Algorithm, PrivateKey};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::time::SystemTime;

/// Maximum length of the length-prefixed certificate channel header (shared by the write side here,
/// the relay read side, and the federation leaf bridge, so the framing has one definition).
pub use pw_identity::forwarded::MAX_CERT_LEN;

/// Inner-SSH keepalive cadence on the proxy server: keepalives keep an idle-but-live tunnel up, and
/// `KEEPALIVE_MAX` consecutive misses close a dead relay so the pool can prune it within a bounded
/// window (teleport-parity-hardening Requirement 2.3).
pub const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
pub const KEEPALIVE_MAX: usize = 3;

/// Run `dial` in a reconnect loop until `shutdown` fires (Requirement 11.2).
///
/// Production entropy is independent for every retry. Tests that need exact timing use
/// [`run_reconnecting_with_entropy`].
pub async fn run_reconnecting<F, Fut>(
    shutdown: tokio_util::sync::CancellationToken,
    retry: RetryPolicy,
    dial: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    run_reconnecting_with_entropy(shutdown, retry, rand::random, dial).await
}

/// Reconnect with caller-provided entropy for deterministic scheduling tests.
pub async fn run_reconnecting_with_entropy<F, Fut, R>(
    shutdown: tokio_util::sync::CancellationToken,
    retry: RetryPolicy,
    mut entropy: R,
    mut dial: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<()>>,
    R: FnMut() -> u64,
{
    let mut schedule = retry.schedule();
    // Dial futures own their session cleanup and must observe this same shutdown token.
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let attempt = dial();
        tokio::pin!(attempt);
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                return tokio::time::timeout(std::time::Duration::from_secs(30), &mut attempt)
                    .await
                    .map_err(|_| Error::internal("tunnel connection cleanup exceeded shutdown deadline"))?;
            }
            result = &mut attempt => match result {
                Ok(()) => {
                    tracing::info!("tunnel closed; reconnecting");
                    schedule.reset();
                }
                Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_))) => {
                    tracing::warn!(%error, "tunnel unavailable; reconnecting");
                }
                Err(error) => return Err(error),
            }
        }
        let Some(delay) = schedule.next_delay(FailureClass::Transient, entropy()) else {
            return Err(Error::unavailable(
                "tunnel reconnect retry policy exhausted",
            ));
        };
        if !wait_for_retry(&shutdown, delay).await {
            return Ok(());
        }
    }
}

/// Generate a fresh Ed25519 SSH host key for a relay's inner SSH server.
pub fn generate_host_key() -> Result<PrivateKey> {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| Error::internal(format!("ssh host key: {e}")))
}

/// Proxy-side inner SSH **server** handler. To match Teleport the proxy is the SSH server and the
/// relay is the SSH client. The relay authenticates by publickey (inner auth is no longer `none`);
/// the authoritative identity remains the outer mTLS peer, so the presented key is accepted
/// (teleport-parity-hardening Requirement 5, Option B: mTLS-authoritative).
struct ProxyServerHandler {
    /// Fires once the relay authenticates, so [`serve_proxy_server`] only returns a handle for a
    /// fully-authenticated session (opening a channel before auth is a protocol error → disconnect).
    authed: Option<tokio::sync::oneshot::Sender<()>>,
    /// Handler for channels the relay/agent opens *toward* the proxy (the reverse direction). Used for
    /// the Pathway recording channel (specs/session-recording §3.4): the agent opens one channel and
    /// streams recording frames the proxy terminates into the durable recorder. `None` rejects any
    /// client-initiated channel, preserving the prior behavior for tunnels that never open one.
    incoming: Option<Arc<dyn ChannelHandler>>,
}

impl russh::server::Handler for ProxyServerHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _public_key: russh::server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<russh::server::Auth, Self::Error> {
        if let Some(tx) = self.authed.take() {
            if tx.send(()).is_err() {
                tracing::debug!("proxy auth observer dropped before notification");
            }
        }
        Ok(russh::server::Auth::Accept)
    }

    /// Accept a channel the relay/agent opens toward the proxy, dispatching it to the configured
    /// [`ChannelHandler`]. Channels the proxy itself opens toward the relay do not pass through here.
    /// russh 0.62 confirms/rejects the open via the `reply` handle rather than a `bool` return.
    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> std::result::Result<(), Self::Error> {
        match self.incoming.clone() {
            Some(handler) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let stream = channel.into_stream();
                    if let Err(e) = handler.handle(Box::new(stream)).await {
                        tracing::debug!("proxy incoming tunnel channel ended: {e}");
                    }
                });
                Ok(())
            }
            None => {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                Ok(())
            }
        }
    }
}

/// A proxy-side inner SSH server session over one tunnel connection: the [`russh::server::Handle`]
/// used to open channels toward the relay, plus a `closed` task that resolves when the session ends
/// (the signal the pool uses to evict a dead tunnel — teleport-parity-hardening Requirement 2).
pub struct ProxyServer {
    pub handle: russh::server::Handle,
    pub closed: tokio::task::JoinHandle<()>,
}

/// Establish the proxy's inner SSH **server** over `stream`; the relay connects as the SSH client and
/// authenticates by publickey. Returns the server handle plus a `closed` join handle that resolves
/// when the session ends. The proxy generates an ephemeral inner host key per tunnel — the relay
/// accepts it unconditionally since the outer mTLS is the trust boundary. NOTE: the relay (client)
/// must be connecting concurrently for `run_stream` to complete the handshake.
pub async fn serve_proxy_server<R>(
    stream: R,
    incoming: Option<Arc<dyn ChannelHandler>>,
) -> Result<ProxyServer>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let host_key = generate_host_key()?;
    let config = russh::server::Config {
        keys: vec![host_key],
        // Detect a dead relay within a bounded window so its tunnel is pruned (Requirement 2.3).
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        ..Default::default()
    };
    let (authed_tx, authed_rx) = tokio::sync::oneshot::channel();
    let handler = ProxyServerHandler {
        authed: Some(authed_tx),
        incoming,
    };
    let running = russh::server::run_stream(Arc::new(config), stream, handler)
        .await
        .map_err(|e| Error::unavailable(format!("proxy ssh server start: {e}")))?;
    let handle = running.handle();
    let closed = tokio::spawn(async move {
        if let Err(error) = running.await {
            tracing::debug!(%error, "proxy SSH session ended with an error");
        }
    });
    // Return only once the relay has authenticated, so a caller never opens a channel on an
    // unauthenticated session (russh treats that as a protocol error and disconnects).
    tokio::time::timeout(std::time::Duration::from_secs(10), authed_rx)
        .await
        .map_err(|_| Error::unavailable("relay inner ssh auth timed out"))?
        .map_err(|_| Error::unavailable("relay inner ssh auth aborted"))?;
    Ok(ProxyServer { handle, closed })
}

/// How a registered relay was established. Derived from the relay id: a `pathway/<id>` key is an
/// in-VM Pathways tunnel, anything else is a cluster node's reverse tunnel (specs/admin-web-ui;
/// Requirement 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayKind {
    ClusterNode,
    Pathway,
    /// A trusted-cluster (leaf) reverse tunnel, keyed `leaf/<cluster>` (specs/trusted-clusters).
    Leaf,
    /// A Kubernetes relay reverse tunnel, keyed `kube/<cn>` — kube connections route to one of these
    /// (Requirement 12; the `pathward-proxy-kube` single-port path).
    Kube,
}

impl RelayKind {
    /// Classify a relay id by its key prefix.
    pub fn of(relay_id: &str) -> RelayKind {
        if relay_id.starts_with("pathway/") {
            RelayKind::Pathway
        } else if relay_id.starts_with("leaf/") {
            RelayKind::Leaf
        } else if relay_id.starts_with("kube/") {
            RelayKind::Kube
        } else {
            RelayKind::ClusterNode
        }
    }
}

/// A read-only snapshot of one connected relay, for the admin console. Carries no handle or
/// credential material (Requirement 16.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    pub id: String,
    pub kind: RelayKind,
    pub connected_at: SystemTime,
    /// App/resource target names this relay serves, used for target-aware routing (Requirement 8.1).
    #[serde(default)]
    pub targets: Vec<String>,
}

/// An entry in the pool: the live SSH client handle, when it registered, and the app/resource target
/// names it serves (for target-aware routing).
struct RelayEntry {
    handle: Arc<russh::server::Handle>,
    connected_at: SystemTime,
    targets: Vec<String>,
    registration: Option<(String, tokio_util::sync::CancellationToken)>,
}

impl RelayEntry {
    fn live(&self) -> bool {
        self.registration.as_ref().is_none_or(|(_, cancel)| !cancel.is_cancelled())
    }
}

/// Proxy-side pool of active reverse-tunnel SSH connections, keyed by `RelayId` (`cluster/node`).
#[derive(Default)]
pub struct RelayPool {
    relays: DashMap<String, RelayEntry>,
}

impl RelayPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a connected relay's SSH client handle, stamping its connect time. The relay advertises
    /// no routing targets (used for pathway/leaf tunnels and tests); see [`RelayPool::register_with_targets`].
    pub fn register(&self, relay_id: impl Into<String>, handle: Arc<russh::server::Handle>) {
        self.register_with_targets(relay_id, handle, Vec::new());
    }

    /// Register a connected relay along with the app/resource target names it serves, so the proxy can
    /// route a user to a relay that actually serves the requested resource (Requirement 8.1).
    pub fn register_with_targets(
        &self,
        relay_id: impl Into<String>,
        handle: Arc<russh::server::Handle>,
        targets: Vec<String>,
    ) {
        self.relays.insert(
            relay_id.into(),
            RelayEntry {
                handle,
                connected_at: SystemTime::now(),
                targets,
                registration: None,
            },
        );
    }

    /// Register a single, monitored owner without replacing a still-live tunnel.
    /// The scope is opaque to transport; its authenticating service defines the binding.
    pub fn register_owned(
        &self,
        relay_id: String,
        handle: Arc<russh::server::Handle>,
        scope: String,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(Error::access_denied("tunnel registration authority stopped"));
        }
        let entry = RelayEntry {
            handle, connected_at: SystemTime::now(), targets: Vec::new(),
            registration: Some((scope, cancel)),
        };
        match self.relays.entry(relay_id) {
            dashmap::mapref::entry::Entry::Vacant(slot) => { slot.insert(entry); }
            dashmap::mapref::entry::Entry::Occupied(mut slot) if !slot.get().live() => {
                slot.insert(entry);
            }
            dashmap::mapref::entry::Entry::Occupied(_) => {
                return Err(Error::access_denied("tunnel already has a live owner"));
            }
        }
        Ok(())
    }

    pub fn contains_registration(&self, relay_id: &str, scope: &str) -> bool {
        self.relays.get(relay_id).is_some_and(|entry|
            entry.live() && entry.registration.as_ref().is_some_and(|(registered, _)| registered == scope))
    }

    /// A closing old connection cannot evict a subsequently registered owner.
    pub fn remove_if(&self, relay_id: &str, handle: &Arc<russh::server::Handle>) {
        self.relays.remove_if(relay_id, |_, entry| Arc::ptr_eq(&entry.handle, handle));
    }

    /// Remove a relay (on disconnect).
    pub fn remove(&self, relay_id: &str) {
        self.relays.remove(relay_id);
    }

    /// Number of registered relays.
    pub fn len(&self) -> usize {
        self.relays.len()
    }

    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }

    /// Return some registered relay id, if any (single-relay routing for now; real routing maps an
    /// app name to the relay advertising it).
    pub fn any(&self) -> Option<String> {
        self.relays.iter().find(|entry| entry.live()).map(|entry| entry.key().clone())
    }

    /// The id of a live kube relay (registered `kube/<cn>`), if any. Kube connections route to a
    /// kube-serving relay rather than an arbitrary one (Requirement 12).
    pub fn any_kube(&self) -> Option<String> {
        self.relays
            .iter()
            .filter(|entry| entry.live())
            .map(|e| e.key().clone())
            .find(|id| RelayKind::of(id) == RelayKind::Kube)
    }

    /// The id of a live relay advertising `target` (an app/resource name), if any — the basis for
    /// target-aware routing so a user reaches a relay that actually serves the requested resource
    /// rather than an arbitrary one (Requirement 8.1, 8.3). Only currently-registered relays are
    /// considered, so a disconnected relay is never selected (Requirement 8.4).
    pub fn relay_for_target(&self, target: &str) -> Option<String> {
        self.relays
            .iter()
            .find(|e| e.live() && e.value().targets.iter().any(|t| t == target))
            .map(|e| e.key().clone())
    }

    /// Snapshot every connected relay for the admin console (Requirement 3.1). Sorted by id for a
    /// stable listing. No handles or secrets are exposed.
    pub fn list(&self) -> Vec<RelayInfo> {
        let mut out: Vec<RelayInfo> = self
            .relays
            .iter()
            .map(|e| RelayInfo {
                id: e.key().clone(),
                kind: RelayKind::of(e.key()),
                connected_at: e.value().connected_at,
                targets: e.value().targets.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Whether a relay/tunnel is registered under `relay_id`. Used by the Pathways orchestrator to
    /// confirm an in-VM agent has registered its tunnel before reporting the Pathway `Ready`.
    pub fn contains(&self, relay_id: &str) -> bool {
        self.relays.get(relay_id).is_some_and(|entry| entry.live())
    }

    /// Open a channel to `relay_id` and write the caller's app-certificate DER as a length-prefixed
    /// header. Returns the channel for the proxy to bridge to the user's connection.
    pub async fn open(
        &self,
        relay_id: &str,
        cert_der: &[u8],
    ) -> Result<russh::Channel<russh::server::Msg>> {
        if cert_der.is_empty() || cert_der.len() > MAX_CERT_LEN {
            return Err(Error::bad_parameter("tunnel: cert DER size out of range"));
        }
        // Clone the handle out of the map guard before awaiting (the guard is not Send).
        let handle = {
            let entry = self
                .relays
                .get(relay_id)
                .ok_or_else(|| Error::not_found(format!("no relay tunnel: {relay_id}")))?;
            if !entry.live() {
                return Err(Error::access_denied("tunnel authority stopped"));
            }
            entry.handle.clone()
        };
        let channel = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => {
                // The tunnel is dead; prune it so it is not selected again (Requirement 2.4, 2.6).
                self.remove_if(relay_id, &handle);
                return Err(Error::unavailable(format!("open channel: {e}")));
            }
        };
        let mut header = Vec::with_capacity(4 + cert_der.len());
        header.extend_from_slice(&(cert_der.len() as u32).to_be_bytes());
        header.extend_from_slice(cert_der);
        channel
            .data(&header[..])
            .await
            .map_err(|e| Error::unavailable(format!("write channel header: {e}")))?;
        Ok(channel)
    }

    /// Open a channel to `relay_id` **without** writing any cert header. Used where the channel
    /// payload is itself an authenticated protocol — an in-VM SSH session (the SSH cert is the
    /// credential, validated in-guest) or a host-agent RPC stream (design.md §3.6).
    pub async fn open_raw(&self, relay_id: &str) -> Result<russh::Channel<russh::server::Msg>> {
        let handle = {
            let entry = self
                .relays
                .get(relay_id)
                .ok_or_else(|| Error::not_found(format!("no relay tunnel: {relay_id}")))?;
            if !entry.live() {
                return Err(Error::access_denied("tunnel authority stopped"));
            }
            entry.handle.clone()
        };
        match handle.channel_open_session().await {
            Ok(c) => Ok(c),
            Err(e) => {
                // The tunnel is dead; prune it so it is not selected again (Requirement 2.4, 2.6).
                self.remove_if(relay_id, &handle);
                Err(Error::unavailable(format!("open channel: {e}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use pw_identity::RouteToApp;
    use pw_test_support::TestResult;
    use russh::ChannelMsg;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn run_reconnecting_retries_on_error_and_stops_on_shutdown() -> TestResult {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let shutdown = tokio_util::sync::CancellationToken::new();
        let count = Arc::new(AtomicUsize::new(0));
        let retry = RetryPolicy::new(
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(2),
            None,
            pw_lifecycle::Jitter::None,
        )?;
        let handle = {
            let (sd, c) = (shutdown.clone(), count.clone());
            tokio::spawn(async move {
                run_reconnecting_with_entropy(
                    sd,
                    retry,
                    || 0,
                    move || {
                        let c = c.clone();
                        async move {
                            // Fail twice (retries), then a clean return (resets backoff); keep looping.
                            let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                            if n >= 3 {
                                Ok(())
                            } else {
                                Err(Error::unavailable("boom"))
                            }
                        }
                    },
                )
                .await
            })
        };
        // Let several attempts happen, then shut down; the loop must return.
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        shutdown.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), handle).await???;
        assert!(
            count.load(Ordering::SeqCst) >= 3,
            "dialed through the error retries and the clean reconnect"
        );
        Ok(())
    }

    #[tokio::test]
    async fn reconnect_permanent_identity_rejection_does_not_retry() -> TestResult {
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            run_reconnecting(
                tokio_util::sync::CancellationToken::new(),
                RetryPolicy::relay(),
                || async { Err(Error::access_denied("identity rejected")) },
            ),
        )
        .await;
        assert!(matches!(result, Ok(Err(Error::AccessDenied(_)))));
        Ok(())
    }

    /// Verifier that accepts only the DER `b"approved"`.
    struct StubVerifier;
    #[async_trait]
    impl ChannelVerifier for StubVerifier {
        async fn verify(&self, cert_der: &[u8]) -> Result<RouteToApp> {
            if cert_der == b"approved" {
                Ok(RouteToApp {
                    name: "echo".into(),
                    session_id: "s1".into(),
                    target_port: 0,
                    cluster: "test".into(),
                })
            } else {
                Err(Error::access_denied("cert not approved"))
            }
        }
    }

    /// Bridge that echoes channel bytes in memory.
    struct EchoBridge;
    #[async_trait]
    impl ChannelBridge for EchoBridge {
        async fn bridge(&self, mut stream: Box<dyn RwStream>, _route: RouteToApp) -> Result<()> {
            let mut buf = [0u8; 4096];
            loop {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| Error::unavailable(format!("echo read: {e}")))?;
                if n == 0 {
                    return Ok(());
                }
                stream
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| Error::unavailable(format!("echo write: {e}")))?;
            }
        }
    }

    async fn read_one<M>(channel: &mut russh::Channel<M>) -> Vec<u8>
    where
        M: From<(russh::ChannelId, russh::ChannelMsg)> + Send + Sync + 'static,
    {
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                return data.to_vec();
            }
        }
        Vec::new()
    }

    /// Stand up one relay (SSH client) + proxy (SSH server) over a duplex and return the proxy's
    /// server handle. The relay is spawned so the proxy's `run_stream` can handshake concurrently.
    async fn connect_relay(
        handler: Arc<dyn ChannelHandler>,
    ) -> TestResult<Arc<russh::server::Handle>> {
        let (relay_io, proxy_io) = tokio::io::duplex(65_536);
        let ssh_key = generate_host_key()?;
        tokio::spawn(async move {
            if let Err(error) = serve_relay_with(relay_io, ssh_key, handler).await {
                tracing::debug!(%error, "test relay stopped");
            }
        });
        let ps = serve_proxy_server(proxy_io, None).await?;
        Ok(Arc::new(ps.handle))
    }

    fn cert_routed() -> Arc<dyn ChannelHandler> {
        Arc::new(CertRoutedHandler::new(
            Arc::new(StubVerifier),
            Arc::new(EchoBridge),
        ))
    }

    async fn start_relay_and_pool() -> TestResult<RelayPool> {
        let pool = RelayPool::new();
        pool.register("test/relay-1", connect_relay(cert_routed()).await?);
        Ok(pool)
    }

    /// Build a single connected relay handle (echo upstream) for pool-registration tests.
    async fn spawn_relay_handle() -> TestResult<Arc<russh::server::Handle>> {
        connect_relay(cert_routed()).await
    }

    async fn confirm_cancelled<T>(handle: tokio::task::JoinHandle<T>) -> TestResult {
        match handle.await {
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(error.into()),
            Ok(_) => Err(std::io::Error::other("aborted task completed normally").into()),
        }
    }

    #[tokio::test]
    async fn relay_for_target_selects_advertising_relay() -> TestResult {
        let pool = RelayPool::new();
        pool.register_with_targets(
            "test/relay-db",
            spawn_relay_handle().await?,
            vec!["db".into()],
        );
        pool.register_with_targets(
            "test/relay-web",
            spawn_relay_handle().await?,
            vec!["web".into()],
        );

        // Routing picks the relay that advertises the requested target, not an arbitrary one.
        assert_eq!(
            pool.relay_for_target("db").as_deref(),
            Some("test/relay-db")
        );
        assert_eq!(
            pool.relay_for_target("web").as_deref(),
            Some("test/relay-web")
        );
        // An unknown target selects nothing (Requirement 8.2 will surface a clear error).
        assert!(pool.relay_for_target("cache").is_none());
        // A removed/stale relay is never selected (Requirement 8.4).
        pool.remove("test/relay-db");
        assert!(pool.relay_for_target("db").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn approved_cert_bridges_to_upstream() -> TestResult {
        let pool = start_relay_and_pool().await?;
        let mut channel = pool.open("test/relay-1", b"approved").await?;
        channel.data(&b"hello upstream"[..]).await?;
        assert_eq!(read_one(&mut channel).await, b"hello upstream");
        Ok(())
    }

    #[tokio::test]
    async fn rejected_cert_closes_channel_without_upstream() -> TestResult {
        let pool = start_relay_and_pool().await?;
        let mut channel = pool.open("test/relay-1", b"not-approved").await?;
        // Any payload we send goes nowhere; the relay closed the channel after rejecting the header.
        if let Err(error) = channel.data(&b"should be dropped"[..]).await {
            tracing::debug!(%error, "rejected test channel was already closed");
        }
        assert!(
            read_one(&mut channel).await.is_empty(),
            "rejected channel must not return upstream data"
        );
        Ok(())
    }

    #[tokio::test]
    async fn open_on_unknown_relay_is_not_found() -> TestResult {
        let pool = start_relay_and_pool().await?;
        let err = match pool.open("test/ghost", b"approved").await {
            Err(error) => error,
            Ok(_) => return Err(std::io::Error::other("unknown relay opened a channel").into()),
        };
        assert!(matches!(err, Error::NotFound(_)));
        Ok(())
    }

    #[tokio::test]
    async fn open_on_dead_tunnel_evicts_entry() -> TestResult {
        // Stand up a relay+proxy, then kill the relay so the tunnel dies; open must fail AND prune it.
        let (relay_io, proxy_io) = tokio::io::duplex(65_536);
        let ssh_key = generate_host_key()?;
        let relay_task =
            tokio::spawn(async move { serve_relay_with(relay_io, ssh_key, cert_routed()).await });
        let ps = serve_proxy_server(proxy_io, None).await?;
        let pool = RelayPool::new();
        pool.register("test/dead", Arc::new(ps.handle));
        assert_eq!(pool.len(), 1);

        // Kill the relay; the tunnel dies.
        relay_task.abort();
        confirm_cancelled(relay_task).await?;

        // Within a few retries, open fails and the entry is evicted (Requirement 2.4).
        let mut evicted = false;
        for _ in 0..40 {
            if pool.open("test/dead", b"approved").await.is_err() && !pool.contains("test/dead") {
                evicted = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(evicted, "a dead tunnel is evicted on a failed open");
        assert_eq!(pool.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_close_signal_fires_on_relay_death() -> TestResult {
        // `ProxyServer::closed` is the signal the proxy uses to reactively evict (Requirement 2.1).
        let (relay_io, proxy_io) = tokio::io::duplex(65_536);
        let ssh_key = generate_host_key()?;
        let relay_task =
            tokio::spawn(async move { serve_relay_with(relay_io, ssh_key, cert_routed()).await });
        let ps = serve_proxy_server(proxy_io, None).await?;
        relay_task.abort();
        confirm_cancelled(relay_task).await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), ps.closed).await??;
        Ok(())
    }

    #[tokio::test]
    async fn two_channels_bridge_independently() -> TestResult {
        let pool = start_relay_and_pool().await?;
        let mut a = pool.open("test/relay-1", b"approved").await?;
        let mut b = pool.open("test/relay-1", b"approved").await?;
        a.data(&b"channel-a"[..]).await?;
        b.data(&b"channel-b"[..]).await?;
        assert_eq!(read_one(&mut a).await, b"channel-a");
        assert_eq!(read_one(&mut b).await, b"channel-b");
        Ok(())
    }

    #[tokio::test]
    async fn pool_registration_tracks_relays() -> TestResult {
        let pool = start_relay_and_pool().await?;
        assert_eq!(pool.len(), 1);
        pool.remove("test/relay-1");
        assert!(pool.is_empty());
        Ok(())
    }

    #[test]
    fn relay_kind_classifies_by_prefix() {
        assert_eq!(RelayKind::of("pathway/abc123"), RelayKind::Pathway);
        assert_eq!(RelayKind::of("leaf/root-east"), RelayKind::Leaf);
        assert_eq!(RelayKind::of("prod/node-7"), RelayKind::ClusterNode);
        // A bare prefix without the slash is NOT classified as that kind.
        assert_eq!(RelayKind::of("pathway"), RelayKind::ClusterNode);
        assert_eq!(RelayKind::of("leaf"), RelayKind::ClusterNode);
    }

    #[tokio::test]
    async fn list_snapshots_connected_relays() -> TestResult {
        let pool = start_relay_and_pool().await?;
        let before = SystemTime::now();
        // Register a second relay of the Pathway kind by reusing the same handle plumbing.
        let listed = pool.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "test/relay-1");
        assert_eq!(listed[0].kind, RelayKind::ClusterNode);
        // connected_at was stamped at (or before) the snapshot time, not the zero/epoch default.
        assert!(listed[0].connected_at <= before);
        assert!(listed[0].connected_at > SystemTime::UNIX_EPOCH);
        Ok(())
    }

    #[tokio::test]
    async fn list_drops_removed_relays_and_is_sorted() -> TestResult {
        let pool = start_relay_and_pool().await?;
        // Add a pathway-keyed relay so we can assert sorting + kind together.
        pool.register("pathway/vm-1", connect_relay(Arc::new(RawEcho)).await?);

        let listed = pool.list();
        assert_eq!(listed.len(), 2);
        // Sorted by id: "pathway/vm-1" < "test/relay-1".
        assert_eq!(listed[0].id, "pathway/vm-1");
        assert_eq!(listed[0].kind, RelayKind::Pathway);
        assert_eq!(listed[1].id, "test/relay-1");

        pool.remove("pathway/vm-1");
        let after = pool.list();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, "test/relay-1");
        Ok(())
    }

    #[test]
    fn relay_kind_serializes_snake_case() -> TestResult {
        assert_eq!(
            serde_json::to_string(&RelayKind::ClusterNode)?,
            "\"cluster_node\""
        );
        assert_eq!(serde_json::to_string(&RelayKind::Pathway)?, "\"pathway\"");
        Ok(())
    }

    /// A generic [`ChannelHandler`] that echoes raw channel bytes (no cert header).
    struct RawEcho;
    #[async_trait]
    impl ChannelHandler for RawEcho {
        async fn handle(&self, mut stream: Box<dyn RwStream>) -> Result<()> {
            let mut buf = [0u8; 4096];
            loop {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| Error::unavailable(format!("raw read: {e}")))?;
                if n == 0 {
                    return Ok(());
                }
                stream
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| Error::unavailable(format!("raw write: {e}")))?;
            }
        }
    }

    #[tokio::test]
    async fn serve_relay_with_dispatches_raw_channels() -> TestResult {
        let pool = RelayPool::new();
        pool.register("test/raw", connect_relay(Arc::new(RawEcho)).await?);

        // open_raw writes no header; the handler sees exactly the bytes we send.
        let mut channel = pool.open_raw("test/raw").await?;
        channel.data(&b"rawbytes"[..]).await?;
        assert_eq!(read_one(&mut channel).await, b"rawbytes");
        Ok(())
    }

    #[tokio::test]
    async fn open_raw_unknown_relay_is_not_found() -> TestResult {
        let pool = start_relay_and_pool().await?;
        assert!(matches!(
            pool.open_raw("test/ghost").await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    /// R5 spike (teleport-parity-hardening Task 8): prove the INVERTED tunnel roles work on russh
    /// 0.49.2 before migrating call sites — the proxy is the SSH **server**, the relay is the SSH
    /// **client** authenticated by **plain publickey** (avoiding the known cert-auth-round-trip bug),
    /// and the server opens a channel *to* the client (`server::Handle::channel_open_session`) which
    /// the client receives via `server_channel_open_session`, with bytes flowing server→client.
    #[tokio::test]
    async fn spike_inverted_roles_server_opens_channel_to_publickey_client() -> TestResult {
        use russh::keys::key::PrivateKeyWithHashAlg;
        use russh::keys::{Algorithm, PrivateKey};
        use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler};
        use russh::{client, server, Channel};
        use tokio::sync::mpsc;

        // Proxy = SSH server: authenticate the relay by publickey (inner auth is no longer `none`).
        struct SpikeServer;
        impl ServerHandler for SpikeServer {
            type Error = russh::Error;
            async fn auth_publickey(
                &mut self,
                _user: &str,
                _key: russh::server::VerifiedPublicKey<'_>,
            ) -> std::result::Result<Auth, Self::Error> {
                Ok(Auth::Accept)
            }
        }

        // Relay = SSH client: receive channels the server opens toward us.
        struct SpikeClient {
            tx: mpsc::UnboundedSender<Channel<client::Msg>>,
        }
        impl client::Handler for SpikeClient {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                key: &russh::keys::PublicKeyOrCertificate,
            ) -> std::result::Result<bool, Self::Error> {
                Ok(matches!(
                    key,
                    russh::keys::PublicKeyOrCertificate::PublicKey { .. }
                ))
            }
            async fn server_channel_open_session(
                &mut self,
                channel: Channel<client::Msg>,
                reply: client::ChannelOpenHandle,
                _session: &mut client::Session,
            ) -> std::result::Result<(), Self::Error> {
                reply.accept().await;
                if self.tx.send(channel).is_err() {
                    tracing::debug!("spike channel receiver dropped");
                }
                Ok(())
            }
        }

        let relay_key = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?);
        let (server_io, client_io) = tokio::io::duplex(65_536);
        let t = std::time::Duration::from_secs(4);
        let host_key = generate_host_key()?;

        // The proxy (server) must run CONCURRENTLY with the client connect — run_stream's handshake
        // needs the peer talking. Spawn it and hand the server Handle back via a oneshot.
        let (htx, hrx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            let server_cfg = Arc::new(ServerConfig {
                keys: vec![host_key],
                ..Default::default()
            });
            match server::run_stream(server_cfg, server_io, SpikeServer).await {
                Ok(running) => {
                    if htx.send(running.handle()).is_err() {
                        tracing::debug!("spike server handle receiver dropped");
                    }
                    if let Err(error) = running.await {
                        tracing::debug!(%error, "spike server session ended with an error");
                    }
                }
                Err(error) => tracing::debug!(%error, "spike server failed to start"),
            }
        });

        // Relay (client) connects and authenticates by publickey.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client_cfg = Arc::new(client::Config::default());
        let mut relay_handle = tokio::time::timeout(
            t,
            client::connect_stream(client_cfg, client_io, SpikeClient { tx }),
        )
        .await??;
        let accepted = tokio::time::timeout(
            t,
            relay_handle
                .authenticate_publickey("relay", PrivateKeyWithHashAlg::new(relay_key, None)),
        )
        .await??;
        assert!(accepted.success(), "relay publickey auth must succeed");

        // Grab the proxy (server) handle, then open a channel toward the relay and send bytes.
        let proxy_handle = tokio::time::timeout(t, hrx).await??;
        let channel = tokio::time::timeout(t, proxy_handle.channel_open_session()).await??;
        channel.data(&b"from-proxy"[..]).await?;

        // Relay receives the server-opened channel and reads the bytes.
        let mut received = tokio::time::timeout(t, rx.recv())
            .await?
            .ok_or_else(|| std::io::Error::other("server-opened channel missing"))?;
        let got = tokio::time::timeout(t, read_one(&mut received)).await?;
        assert_eq!(
            got, b"from-proxy",
            "bytes flow server -> client on the opened channel"
        );

        // Keep the relay handle alive until here so the session isn't dropped mid-test.
        drop(relay_handle);
        server_task.await?;
        Ok(())
    }
}

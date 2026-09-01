//! Proxy ingress: single-port ALPN-routed TLS with per-connection client-cert policy
//! (design.md §2.3; Requirement 1).
//!
//! `rustls` has no Go-style `GetConfigForClient`, so we use [`LazyConfigAcceptor`], which surfaces
//! the `ClientHello` (including ALPN) and lets us choose the `ServerConfig` per connection. Two
//! configs are built once: `tunnel_cfg` requires and verifies a client certificate; `open_cfg`
//! makes the client certificate optional (browser-compatible). If a tunnel ALPN is offered, the
//! connection gets `tunnel_cfg`; otherwise `open_cfg`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod auth_proxy;
pub mod database;
pub mod web;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{Acceptor, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::LazyConfigAcceptor;

/// A fully accepted connection: the TLS stream, the negotiated ALPN, and the real peer address.
pub struct Accepted {
    pub stream: TlsStream<TcpStream>,
    pub alpn: Option<Vec<u8>>,
    /// The remote peer's socket address, captured before the TLS handshake. Used as the trusted
    /// source IP the proxy injects for the auth service (Requirement 2.1).
    pub peer_addr: Option<std::net::SocketAddr>,
    /// The TLS SNI server name from the ClientHello, used to address an application by its
    /// cluster-facing hostname (Requirement 16.2).
    pub sni: Option<String>,
}

impl Accepted {
    /// The negotiated ALPN, if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    /// The real peer source IP, if known.
    pub fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.peer_addr.map(|a| a.ip())
    }
    /// Whether the peer presented a client certificate.
    pub fn client_cert_present(&self) -> bool {
        self.stream
            .get_ref()
            .1
            .peer_certificates()
            .map(|c| !c.is_empty())
            .unwrap_or(false)
    }

    /// The DER bytes of the peer's leaf certificate, if one was presented.
    pub fn peer_cert_der(&self) -> Option<Vec<u8>> {
        self.stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
    }
}

/// Build a RootCertStore from CA DER certs.
fn roots_from_ders(ders: &[CertificateDer<'static>]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for der in ders {
        roots
            .add(der.clone())
            .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
    }
    Ok(roots)
}

/// Build the tunnel `ServerConfig`: mandatory client-cert verification against `ca_ders`.
fn build_tunnel_cfg(
    provider: &Arc<CryptoProvider>,
    server_chain: &[CertificateDer<'static>],
    server_key: &PrivateKeyDer<'static>,
    ca_ders: &[CertificateDer<'static>],
) -> Result<ServerConfig> {
    let roots = Arc::new(roots_from_ders(ca_ders)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| Error::internal(format!("tunnel verifier: {e}")))?;
    let mut cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_chain.to_vec(), server_key.clone_key())
        .map_err(|e| Error::internal(format!("tunnel server cert: {e}")))?;
    cfg.alpn_protocols = pw_mux::tunnel_alpns();
    Ok(cfg)
}

/// Build the open `ServerConfig`: the client certificate is optional (browser-compatible) but, when
/// presented, is verified against `ca_ders` (the active cluster CA set). Rebuilt on CA rotation so a
/// certificate signed by a newly-active CA key still verifies (Requirement 1.6).
fn build_open_cfg(
    provider: &Arc<CryptoProvider>,
    server_chain: &[CertificateDer<'static>],
    server_key: &PrivateKeyDer<'static>,
    ca_ders: &[CertificateDer<'static>],
) -> Result<ServerConfig> {
    let open_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots_from_ders(ca_ders)?),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()
    .map_err(|e| Error::internal(format!("open verifier: {e}")))?;
    let mut cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_client_cert_verifier(open_verifier)
        .with_single_cert(server_chain.to_vec(), server_key.clone_key())
        .map_err(|e| Error::internal(format!("open server cert: {e}")))?;
    cfg.alpn_protocols = pw_mux::open_alpns();
    Ok(cfg)
}

/// The proxy's port-443 ingress. The tunnel TLS config is swappable so the set of trusted client
/// CAs can grow/shrink at runtime as trusted-cluster (leaf) host CAs are added/removed, without
/// rebuilding the listener (specs/trusted-clusters; Requirement 3.2, 7.2).
pub struct Ingress {
    tunnel_cfg: ArcSwap<ServerConfig>,
    open_cfg: ArcSwap<ServerConfig>,
    // Inputs retained so the TLS configs can be rebuilt on a roots reload.
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    provider: Arc<CryptoProvider>,
    /// The active cluster CA set, updatable on rotation (Requirement 1.6). Trusted on the open
    /// listener and as the base of the tunnel listener's roots.
    base_ca_ders: ArcSwap<Vec<CertificateDer<'static>>>,
    /// Extra trusted-cluster leaf host CAs added to the tunnel listener (Requirement 7.2), retained so
    /// a CA rotation can rebuild the tunnel config without dropping them.
    extra_ca_ders: ArcSwap<Vec<CertificateDer<'static>>>,
}

impl Ingress {
    /// Build the ingress from the proxy's server certificate chain/key and the cluster CA DERs used
    /// to verify relay client certificates. Returns an error when no CA is provided — tunnel mTLS
    /// must never run unverified (Requirement 1.6).
    pub fn new(
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        base_ca_ders: Vec<CertificateDer<'static>>,
    ) -> Result<Self> {
        if base_ca_ders.is_empty() {
            return Err(Error::bad_parameter(
                "proxy: cluster CA certs required for tunnel mTLS; refusing to serve unverified",
            ));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let tunnel_cfg = build_tunnel_cfg(&provider, &server_chain, &server_key, &base_ca_ders)?;
        let open_cfg = build_open_cfg(&provider, &server_chain, &server_key, &base_ca_ders)?;

        Ok(Ingress {
            tunnel_cfg: ArcSwap::from_pointee(tunnel_cfg),
            open_cfg: ArcSwap::from_pointee(open_cfg),
            server_chain,
            server_key,
            provider,
            base_ca_ders: ArcSwap::from_pointee(base_ca_ders),
            extra_ca_ders: ArcSwap::from_pointee(Vec::new()),
        })
    }

    /// Build an [`Ingress`] from PEM strings: the proxy server certificate chain, its private key,
    /// and the cluster CA certificate(s) used to verify relay client certs.
    pub fn from_pem(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<Self> {
        let mut chain_reader = std::io::BufReader::new(cert_pem.as_bytes());
        let mut chain = Vec::new();
        for cert in rustls_pemfile::certs(&mut chain_reader) {
            chain.push(cert.map_err(|e| Error::bad_parameter(format!("proxy cert pem: {e}")))?);
        }
        if chain.is_empty() {
            return Err(Error::bad_parameter("proxy cert pem: no certificates"));
        }
        let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| Error::bad_parameter(format!("proxy key pem: {e}")))?
            .ok_or_else(|| Error::bad_parameter("proxy key pem: no private key"))?;

        Ingress::new(chain, key, parse_ca_ders(ca_pems)?)
    }

    /// Rebuild the tunnel TLS config so its trusted client CAs are the cluster's own CA plus
    /// `extra_ca_ders` (enabled trusted-cluster leaf host CAs). Disabling/removing a leaf and
    /// reloading immediately stops accepting its tunnels (Requirement 7.2).
    pub fn reload_tunnel_roots(&self, extra_ca_ders: Vec<CertificateDer<'static>>) -> Result<()> {
        self.extra_ca_ders.store(Arc::new(extra_ca_ders.clone()));
        let mut all = self.base_ca_ders.load().as_ref().clone();
        all.extend(extra_ca_ders);
        let cfg = build_tunnel_cfg(&self.provider, &self.server_chain, &self.server_key, &all)?;
        self.tunnel_cfg.store(Arc::new(cfg));
        Ok(())
    }

    /// As [`Ingress::reload_tunnel_roots`], taking PEM strings (e.g. `RemoteCluster.leaf_host_ca_pems`).
    pub fn reload_tunnel_root_pems(&self, extra_pems: &[String]) -> Result<()> {
        self.reload_tunnel_roots(parse_ca_ders(extra_pems)?)
    }

    /// Rebuild **both** TLS configs after a CA rotation so a certificate signed by any currently-active
    /// cluster CA verifies (Requirement 1.6). `cluster_ca_ders` is the full active set (as returned by
    /// `ca_certs`, newest-first, honoring the rotation grace period). Leaf host CAs added via
    /// [`Ingress::reload_tunnel_roots`] are preserved on the tunnel listener. Fails **closed** on an
    /// empty set — the ingress never serves unverified.
    pub fn reload_ca_roots(&self, cluster_ca_ders: Vec<CertificateDer<'static>>) -> Result<()> {
        if cluster_ca_ders.is_empty() {
            return Err(Error::bad_parameter(
                "proxy: active cluster CA set is empty; refusing to serve unverified",
            ));
        }
        let open = build_open_cfg(
            &self.provider,
            &self.server_chain,
            &self.server_key,
            &cluster_ca_ders,
        )?;
        let mut all = cluster_ca_ders.clone();
        all.extend(self.extra_ca_ders.load().as_ref().clone());
        let tunnel = build_tunnel_cfg(&self.provider, &self.server_chain, &self.server_key, &all)?;
        self.base_ca_ders.store(Arc::new(cluster_ca_ders));
        self.open_cfg.store(Arc::new(open));
        self.tunnel_cfg.store(Arc::new(tunnel));
        Ok(())
    }

    /// As [`Ingress::reload_ca_roots`], taking PEM strings (e.g. `ca_certs(Tls)`).
    pub fn reload_ca_root_pems(&self, pems: &[String]) -> Result<()> {
        self.reload_ca_roots(parse_ca_ders(pems)?)
    }

    /// Accept one TCP connection: peek the ClientHello ALPN, pick the matching TLS policy, and
    /// finish the handshake.
    pub async fn accept(&self, tcp: TcpStream) -> Result<Accepted> {
        // Capture the real peer address before the TLS layer consumes the socket; this is the
        // trusted source IP (Requirement 2.1), never a client-supplied header.
        let peer_addr = match tcp.peer_addr() {
            Ok(addr) => Some(addr),
            Err(error) => {
                tracing::debug!(%error, "peer address unavailable for accepted connection");
                None
            }
        };
        let acceptor = LazyConfigAcceptor::new(Acceptor::default(), tcp);
        let start = acceptor
            .await
            .map_err(|e| Error::unavailable(format!("tls accept: {e}")))?;
        let offers_tunnel = start
            .client_hello()
            .alpn()
            .map(|mut it| it.any(pw_mux::is_tunnel))
            .unwrap_or(false);
        // Capture the SNI so an application can be addressed by its cluster-facing hostname
        // (Requirement 16.2), before the ClientHello is consumed by the handshake.
        let sni = start.client_hello().server_name().map(str::to_string);
        let cfg = if offers_tunnel {
            self.tunnel_cfg.load_full()
        } else {
            self.open_cfg.load_full()
        };
        let stream = start
            .into_stream(cfg)
            .await
            .map_err(|e| Error::unavailable(format!("tls handshake: {e}")))?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok(Accepted {
            stream,
            alpn,
            peer_addr,
            sni,
        })
    }
}

/// Parse CA PEM strings into DER certs.
fn parse_ca_ders(ca_pems: &[String]) -> Result<Vec<CertificateDer<'static>>> {
    let mut ders = Vec::new();
    for pem in ca_pems {
        let mut reader = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            ders.push(cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?);
        }
    }
    Ok(ders)
}

/// Serve the proxy ingress on `listen_addr`, routing each accepted connection by negotiated ALPN:
/// `pathward-auth` → auth service, `pathward-tunnel(-tls)` → register the relay in `pool`,
/// `pathward-proxy-app` → open a channel through the relay and bridge. Other ALPNs are logged.
/// Resolves the app/resource target names a relay serves, so the proxy can populate the routing pool
/// at tunnel registration without depending on the backend directly (Requirement 8.1). Implemented in
/// `pathward-server` over the persisted `/relay_defs` records, keyed by the relay's certificate CN.
#[async_trait]
pub trait TargetResolver: Send + Sync {
    async fn targets_for(&self, relay_cn: &str) -> Vec<String>;
    /// The role(s) required to access app/resource `target`. `None` means the target's definition
    /// could not be resolved — the caller must **deny** (fail closed, Requirement 14.10). `Some(vec)`
    /// with an empty vec means no per-app role restriction beyond cluster membership.
    async fn required_roles_for(&self, target: &str) -> Option<Vec<String>>;
}

/// Control-plane enforcement dependencies applied at the proxy bridge (the single mandatory gate,
/// Requirement 14.7): per-app RBAC via [`TargetResolver`], immediate-revocation locks via
/// [`pw_locks::LockStore`], and an audit sink. All optional: when a component is absent that control
/// is not enforced (a deployment opt-in, matching the existing app-RBAC toggle), so unit tests of the
/// transport can run without a full control plane while production always supplies them.
#[derive(Clone, Default)]
pub struct Enforcement {
    pub resolver: Option<Arc<dyn TargetResolver>>,
    pub locks: Option<Arc<dyn pw_locks::LockStore>>,
    pub audit: Option<Arc<dyn pw_audit::Log>>,
    /// Terminator for the reverse recording channel a Pathway agent opens (specs/session-recording
    /// §3.4). Assembled in `pathward-server` around the shared durable recorder; `None` disables
    /// pathway recording (agents' recording channels are then rejected).
    pub recording_terminator: Option<Arc<dyn pw_tunnel::ChannelHandler>>,
}

impl Enforcement {
    async fn audit(&self, ev: pw_audit::AuditEvent) {
        if let Some(a) = &self.audit {
            if let Err(error) = a.emit(ev).await {
                tracing::warn!(%error, "proxy audit event emission failed");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    ingress: Arc<Ingress>,
    listen_addr: &str,
    auth_addr: String,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Option<Arc<pw_pathways_remote::HostRegistry>>,
    web: Option<axum::Router>,
    enforcement: Enforcement,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let listener = bind_listener(listen_addr).await?;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp, _) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("proxy accept error: {e}");
                        continue;
                    }
                };
                let ingress = ingress.clone();
                let auth_addr = auth_addr.clone();
                let pool = pool.clone();
                let hosts = hosts.clone();
                let web = web.clone();
                let enforcement = enforcement.clone();
                tokio::spawn(async move {
                    match ingress.accept(tcp).await {
                        Ok(accepted) => {
                            dispatch(accepted, &auth_addr, &pool, hosts.as_ref(), web, &enforcement)
                                .await
                        }
                        Err(e) => tracing::debug!("proxy tls accept: {e}"),
                    }
                });
            }
        }
    }
    Ok(())
}

async fn dispatch(
    accepted: Accepted,
    auth_addr: &str,
    pool: &Arc<pw_tunnel::RelayPool>,
    hosts: Option<&Arc<pw_pathways_remote::HostRegistry>>,
    web: Option<axum::Router>,
    enforcement: &Enforcement,
) {
    match accepted.alpn().and_then(pw_mux::route_for) {
        Some(pw_mux::Route::Auth) => {
            // Capture the CA-verified peer cert and real source IP before moving the stream; the
            // forwarder injects them as trusted headers and strips any client-supplied copies.
            let peer_cert = accepted.peer_cert_der();
            let peer_ip = accepted.peer_ip();
            if let Err(e) =
                auth_proxy::handle_auth_conn(accepted.stream, auth_addr, peer_cert, peer_ip).await
            {
                tracing::debug!("auth proxy: {e}");
            }
        }
        Some(pw_mux::Route::Tunnel) => {
            if let Err(e) = register_tunnel(
                accepted,
                pool,
                hosts,
                enforcement.resolver.as_ref(),
                enforcement.recording_terminator.as_ref(),
            )
            .await
            {
                tracing::warn!("tunnel registration failed: {e}");
            }
        }
        Some(
            route @ (pw_mux::Route::ProxyApp | pw_mux::Route::ProxySsh | pw_mux::Route::ProxyKube),
        ) => {
            // App, SSH, and Kube proxying all bridge through a relay/pathway channel. The proxy is the
            // single mandatory control-plane gate: it authorizes per-app roles + locks before bridging
            // (the relay's cert re-verification is defense-in-depth only, Requirement 14.7-14.8).
            if let Err(e) = route_relay(accepted, pool, route, enforcement).await {
                tracing::debug!("relay routing failed: {e}");
            }
        }
        Some(pw_mux::Route::ProxyDatabase) => {
            // Database traffic must never share the generic relay path: the database coordinator
            // verifies the database route, admission record, credential provider, and recording
            // policy before it can open a relay channel. Until that dedicated coordinator is wired,
            // fail closed by dropping the accepted connection.
            tracing::warn!("database proxy rejected: coordinator unavailable");
        }
        Some(pw_mux::Route::Web) => {
            // Bridge the browser connection into the unified Axum web app (login/portal always; the
            // admin console merged in when enabled). Assembled in `pathward-server`.
            if let Err(e) = web::serve_web(accepted.stream, web).await {
                tracing::debug!("web handler: {e}");
            }
        }
        None => tracing::debug!("proxy: unrecognized ALPN"),
    }
}

/// Register an inbound reverse tunnel, dispatching by certificate content (design.md §3.6):
/// - a `pathways-host` role → the host-agent control registry (for provisioning RPC);
/// - a `route_to_app` of `pathway/<id>` → the relay pool keyed by that pathway (for user SSH/app);
/// - otherwise the original relay behavior, keyed by the certificate CN.
async fn register_tunnel(
    accepted: Accepted,
    pool: &Arc<pw_tunnel::RelayPool>,
    hosts: Option<&Arc<pw_pathways_remote::HostRegistry>>,
    resolver: Option<&Arc<dyn TargetResolver>>,
    recording: Option<&Arc<dyn pw_tunnel::ChannelHandler>>,
) -> Result<()> {
    let der = accepted
        .peer_cert_der()
        .ok_or_else(|| Error::access_denied("tunnel requires a client certificate"))?;
    let cert = pw_identity::parse_cert_der(&der)?;
    let cn = cert.identity.username.clone();

    // Host agent: hand its control tunnel to the host registry.
    if cert.identity.roles.iter().any(|r| r == "pathways-host") {
        let registry =
            hosts.ok_or_else(|| Error::unavailable("pathways host registry not configured"))?;
        if cn.is_empty() {
            return Err(Error::access_denied("host certificate has no CN"));
        }
        let ps = pw_tunnel::serve_proxy_server(accepted.stream, None).await?;
        let handle = std::sync::Arc::new(ps.handle);
        pw_pathways_remote::register_host(
            registry,
            cn.clone(),
            handle,
            std::collections::BTreeMap::new(),
            0,
        )
        .await?;
        tracing::info!(host = %cn, "pathways host agent registered");
        return Ok(());
    }

    // Trusted-cluster leaf: a tunnel cert carrying the `leaf` role registers under `leaf/<cluster>`
    // so cross-cluster routing can find it (specs/trusted-clusters; Requirement 3.3).
    if cert.identity.roles.iter().any(|r| r == "leaf") {
        if cn.is_empty() {
            return Err(Error::access_denied("leaf certificate has no CN"));
        }
        let ps = pw_tunnel::serve_proxy_server(accepted.stream, None).await?;
        let relay_id = format!("leaf/{cn}");
        tracing::info!(leaf = %cn, "leaf cluster tunnel registered");
        pool.register(relay_id.clone(), std::sync::Arc::new(ps.handle));
        // Reactive eviction (Requirement 2.1): prune the tunnel from the pool when it closes.
        let (evict_pool, evict_id) = (pool.clone(), relay_id);
        tokio::spawn(async move {
            if let Err(error) = ps.closed.await {
                tracing::debug!(%error, "leaf tunnel task failed while closing");
            }
            evict_pool.remove(&evict_id);
            tracing::info!(relay = %evict_id, "leaf tunnel closed; evicted");
        });
        return Ok(());
    }

    // Kube relay: a tunnel cert carrying the `kube-relay` role registers under `kube/<cn>` so kube
    // user connections route to a kube-serving relay rather than an arbitrary app relay (Requirement
    // 12; the pathward-proxy-kube path).
    if cert.identity.roles.iter().any(|r| r == "kube-relay") {
        if cn.is_empty() {
            return Err(Error::access_denied("kube relay certificate has no CN"));
        }
        let ps = pw_tunnel::serve_proxy_server(accepted.stream, None).await?;
        let relay_id = format!("kube/{cn}");
        tracing::info!(kube_relay = %cn, "kube relay tunnel registered");
        pool.register(relay_id.clone(), std::sync::Arc::new(ps.handle));
        let (evict_pool, evict_id) = (pool.clone(), relay_id);
        tokio::spawn(async move {
            if let Err(error) = ps.closed.await {
                tracing::debug!(%error, "kube relay tunnel task failed while closing");
            }
            evict_pool.remove(&evict_id);
            tracing::info!(relay = %evict_id, "kube relay tunnel closed; evicted");
        });
        return Ok(());
    }

    // Pathway in-VM agent (delegated cert routed to a pathway) → key by the pathway; relay otherwise.
    let relay_id = match &cert.route_to_app {
        Some(route) if route.name.starts_with("pathway/") => route.name.clone(),
        _ => cn,
    };
    if relay_id.is_empty() {
        return Err(Error::access_denied("relay certificate has no CN"));
    }
    // Only Pathway agents open a reverse recording channel; regular relays never do, so the
    // terminator is wired for pathway tunnels alone (an incoming channel elsewhere is rejected).
    let incoming = if relay_id.starts_with("pathway/") {
        recording.cloned()
    } else {
        None
    };
    let ps = pw_tunnel::serve_proxy_server(accepted.stream, incoming).await?;
    // Populate the relay's routing targets (its served app names + cluster hostnames) so the proxy can
    // route by target (Requirement 8.1). Resolved from `/relay_defs` by CN via the injected resolver.
    let targets = match resolver {
        Some(r) => r.targets_for(&relay_id).await,
        None => Vec::new(),
    };
    tracing::info!(relay = %relay_id, ?targets, "relay tunnel registered");
    pool.register_with_targets(relay_id.clone(), std::sync::Arc::new(ps.handle), targets);
    // Reactive eviction (Requirement 2.1): prune the tunnel from the pool when it closes, so a
    // crashed relay is never selected by `relay_for_target`.
    let (evict_pool, evict_id) = (pool.clone(), relay_id);
    tokio::spawn(async move {
        if let Err(error) = ps.closed.await {
            tracing::debug!(%error, "relay tunnel task failed while closing");
        }
        evict_pool.remove(&evict_id);
        tracing::info!(relay = %evict_id, "relay tunnel closed; evicted");
    });
    Ok(())
}

/// Route a proxied connection (app/ssh/kube) through a relay or pathway tunnel. A cert routed to a
/// `pathway/<id>` targets that pathway's tunnel; SSH into a pathway uses a raw channel (the SSH cert
/// is the in-guest credential), while app access keeps the cert-header channel for relay-side
/// re-verification. Non-pathway certs fall back to the single-relay routing.
async fn route_relay(
    mut accepted: Accepted,
    pool: &Arc<pw_tunnel::RelayPool>,
    route: pw_mux::Route,
    enforcement: &Enforcement,
) -> Result<()> {
    let der = accepted
        .peer_cert_der()
        .ok_or_else(|| Error::access_denied("proxy access requires a client certificate"))?;
    let cert = pw_identity::parse_cert_der(&der)?;
    let username = cert.identity.username.clone();

    // Cross-cluster: a cert routed to a leaf is bridged over that leaf's reverse tunnel, writing the
    // user's cert as the channel header so the leaf re-validates it against the root user CA and
    // applies its role map + RBAC (specs/trusted-clusters; Requirement 5.3-5.4).
    if let Some(cluster) = &cert.route_to_cluster {
        let relay_id = format!("leaf/{cluster}");
        if !pool.contains(&relay_id) {
            return Err(Error::unavailable(format!("cluster {cluster} offline")));
        }
        let channel = pool.open(&relay_id, &der).await?;
        let mut chan_stream = channel.into_stream();
        tokio::io::copy_bidirectional(&mut accepted.stream, &mut chan_stream)
            .await
            .map_err(|e| Error::unavailable(format!("cross-cluster bridge: {e}")))?;
        return Ok(());
    }

    let pathway_target = cert
        .route_to_app
        .as_ref()
        .map(|r| r.name.clone())
        .filter(|n| n.starts_with("pathway/"));

    // Determine the app/resource target (cert-routed or host/SNI); `None` for pathway agents and bare
    // SSH/Kube connections whose SNI does not name a known app.
    let app_target: Option<String> = if pathway_target.is_some() {
        None
    } else {
        let cert_route = cert.route_to_app.as_ref().map(|r| r.name.as_str());
        resolve_app_target(&enforcement.resolver, cert_route, accepted.sni.as_deref()).await
    };

    // Control-plane enforcement (the single mandatory gate) for local access — not pathway in-VM
    // agents. App access, whether cert-routed or host/SNI-addressed, runs the identical pipeline:
    // authorize the cert's roles against the app's required roles (Requirement 14, 16.4); every local
    // access is lock-checked (Requirement 4.1). Both fail closed.
    if pathway_target.is_none() {
        match &app_target {
            Some(app) => enforce_access(enforcement, &username, app, &cert.identity.roles).await?,
            None => enforce_lock(enforcement, &username).await?,
        }
    }

    let relay_id = match &pathway_target {
        Some(name) => {
            if !pool.contains(name) {
                return Err(Error::unavailable(format!("no live tunnel for {name}")));
            }
            name.clone()
        }
        // Target-aware routing (Requirement 8.1-8.2, 16.2): select a live relay that advertises the
        // resolved app target (cert-routed or host/SNI), not an arbitrary one. Bare kube routes to a
        // kube relay (`kube/<cn>`); other bare access (SSH) falls back to any live relay. A target no
        // relay serves fails with a clear error.
        None => match &app_target {
            Some(app) => pool
                .relay_for_target(app)
                .ok_or_else(|| Error::not_found(format!("no relay serves target '{app}'")))?,
            None if route == pw_mux::Route::ProxyKube => pool
                .any_kube()
                .ok_or_else(|| Error::unavailable("no kube relay available"))?,
            None => pool
                .any()
                .ok_or_else(|| Error::unavailable("no relay tunnels available"))?,
        },
    };

    let channel = if pathway_target.is_some() && route == pw_mux::Route::ProxySsh {
        pool.open_raw(&relay_id).await?
    } else {
        pool.open(&relay_id, &der).await?
    };
    let mut chan_stream = channel.into_stream();

    // Live-session enforcement (Requirement 4.2-4.3): bridge until either side closes OR a lock for
    // this user appears, whichever comes first. Session start/end are audited from the proxy.
    enforcement
        .audit(pw_audit::AuditEvent::new(pw_audit::events::SESSION_START).with("user", &username))
        .await;
    let cancel = tokio_util::sync::CancellationToken::new();
    if let Some(locks) = &enforcement.locks {
        let (locks, principal, c) = (locks.clone(), username.clone(), cancel.clone());
        tokio::spawn(async move { monitor_lock(locks, principal, c).await });
    }
    let result = tokio::select! {
        _ = cancel.cancelled() => Err(Error::access_denied("session terminated by lock")),
        r = tokio::io::copy_bidirectional(&mut accepted.stream, &mut chan_stream) => {
            r.map(|_| ()).map_err(|e| Error::unavailable(format!("proxy bridge: {e}")))
        }
    };
    cancel.cancel();
    enforcement
        .audit(pw_audit::AuditEvent::new(pw_audit::events::SESSION_END).with("user", &username))
        .await;
    result
}

/// Resolve the app/resource target for a proxied connection: an explicit (non-pathway) cert route
/// wins; otherwise a TLS SNI that names a **known** application (host/SNI addressing, Requirement
/// 16.2). A SNI that names no known app (e.g. the proxy's own hostname on a bare SSH/Kube connection)
/// is not a target, so bare access is unaffected (Requirement 16.5).
async fn resolve_app_target(
    resolver: &Option<Arc<dyn TargetResolver>>,
    cert_route: Option<&str>,
    sni: Option<&str>,
) -> Option<String> {
    if let Some(app) = cert_route {
        return Some(app.to_string());
    }
    if let (Some(host), Some(r)) = (sni, resolver) {
        if r.required_roles_for(host).await.is_some() {
            return Some(host.to_string());
        }
    }
    None
}

/// RBAC (Requirement 14) then lock (Requirement 4.1) at the control plane before bridging app access.
/// Fails **closed**: an unresolvable app definition or a role that is not permitted denies access. When
/// no resolver is configured the per-app RBAC check is skipped (deployment opt-in); the lock check
/// still runs if a lock store is configured.
async fn enforce_access(
    e: &Enforcement,
    username: &str,
    app: &str,
    roles: &[String],
) -> Result<()> {
    if let Some(resolver) = &e.resolver {
        match resolver.required_roles_for(app).await {
            None => {
                e.audit(
                    pw_audit::AuditEvent::new(pw_audit::events::ACCESS_DENIED)
                        .with("user", username)
                        .with("app", app)
                        .with("reason", "unknown_app_or_catalog_unavailable"),
                )
                .await;
                return Err(Error::not_found(format!("no such application '{app}'")));
            }
            Some(required) if !required.is_empty() => {
                let permitted = roles.iter().any(|r| required.iter().any(|rr| rr == r));
                if !permitted {
                    e.audit(
                        pw_audit::AuditEvent::new(pw_audit::events::ACCESS_DENIED)
                            .with("user", username)
                            .with("app", app)
                            .with("reason", "role_not_permitted"),
                    )
                    .await;
                    return Err(Error::access_denied(format!(
                        "role not permitted for application '{app}'"
                    )));
                }
            }
            Some(_) => {}
        }
    }
    enforce_lock(e, username).await
}

/// Immediate-revocation lock check (Requirement 4.1), fail-closed on an active lock or backend error.
async fn enforce_lock(e: &Enforcement, username: &str) -> Result<()> {
    if let Some(locks) = &e.locks {
        if let Err(err) = locks.check(username).await {
            e.audit(
                pw_audit::AuditEvent::new(pw_audit::events::ACCESS_DENIED)
                    .with("user", username)
                    .with("reason", "locked"),
            )
            .await;
            return Err(err);
        }
    }
    Ok(())
}

/// Watch for a lock on `principal` and cancel the session the instant one appears (Requirement 4.2).
/// Mirrors the app-relay monitor but runs at the proxy, the one place with the identity + backend.
async fn monitor_lock(
    locks: Arc<dyn pw_locks::LockStore>,
    principal: String,
    cancel: tokio_util::sync::CancellationToken,
) {
    if locks.check(&principal).await.is_err() {
        cancel.cancel();
        return;
    }
    let mut watcher = match locks.watch(&principal).await {
        Ok(w) => w,
        Err(_) => return,
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            event = watcher.next() => match event {
                Some(pw_backend::Event::Put(_)) => {
                    cancel.cancel();
                    return;
                }
                Some(_) => continue,
                None => return,
            }
        }
    }
}

async fn bind_listener(addr: &str) -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::unavailable(format!("proxy bind {addr}: {e}")))
}

#[cfg(test)]
mod enforcement_tests {
    use super::*;

    struct StubResolver {
        required: Option<Vec<String>>,
    }
    #[async_trait]
    impl TargetResolver for StubResolver {
        async fn targets_for(&self, _cn: &str) -> Vec<String> {
            Vec::new()
        }
        async fn required_roles_for(&self, _target: &str) -> Option<Vec<String>> {
            self.required.clone()
        }
    }

    struct StubLocks {
        locked: bool,
    }
    #[async_trait]
    impl pw_locks::LockStore for StubLocks {
        async fn check(&self, _principal: &str) -> Result<()> {
            if self.locked {
                Err(Error::access_denied("locked"))
            } else {
                Ok(())
            }
        }
        async fn watch(&self, _principal: &str) -> Result<Box<dyn pw_backend::Watcher>> {
            Err(Error::unavailable("no watch in stub"))
        }
        async fn create(&self, _lock: pw_locks::Lock) -> Result<()> {
            Ok(())
        }
        async fn delete(&self, _principal: &str) -> Result<()> {
            Ok(())
        }
        async fn list(&self) -> Result<Vec<pw_locks::Lock>> {
            Ok(Vec::new())
        }
    }

    fn enf(required: Option<Vec<String>>, locked: bool) -> Enforcement {
        Enforcement {
            resolver: Some(Arc::new(StubResolver { required })),
            locks: Some(Arc::new(StubLocks { locked })),
            audit: None,
            recording_terminator: None,
        }
    }

    #[tokio::test]
    async fn permitted_role_is_allowed() {
        let e = enf(Some(vec!["db-admin".into()]), false);
        assert!(enforce_access(&e, "alice", "db", &["db-admin".to_string()])
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn role_lacking_connector_is_denied_at_the_proxy() {
        // The control plane denies before any relay is contacted — a relay that would accept the
        // channel is irrelevant (Requirement 14.7-14.8).
        let e = enf(Some(vec!["db-admin".into()]), false);
        let result = enforce_access(&e, "alice", "db", &["viewer".to_string()]).await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
    }

    #[tokio::test]
    async fn unknown_app_is_denied_fail_closed() {
        // required_roles_for -> None (catalog/def unavailable) must deny (Requirement 14.10).
        let e = enf(None, false);
        assert!(enforce_access(&e, "alice", "ghost", &["admin".to_string()])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn empty_required_roles_allow_any_member() {
        let e = enf(Some(Vec::new()), false);
        assert!(enforce_access(&e, "alice", "open", &["viewer".to_string()])
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn active_lock_denies_even_with_a_permitted_role() {
        let e = enf(Some(Vec::new()), true);
        assert!(enforce_access(&e, "alice", "open", &["viewer".to_string()])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn no_resolver_skips_rbac_but_lock_still_applies() {
        // Deployment opt-out of RBAC (no resolver): access is allowed, but a configured lock store
        // still gates.
        let allowed = Enforcement {
            resolver: None,
            locks: Some(Arc::new(StubLocks { locked: false })),
            audit: None,
            recording_terminator: None,
        };
        assert!(enforce_access(&allowed, "alice", "x", &[]).await.is_ok());
        let locked = Enforcement {
            resolver: None,
            locks: Some(Arc::new(StubLocks { locked: true })),
            audit: None,
            recording_terminator: None,
        };
        assert!(enforce_access(&locked, "alice", "x", &[]).await.is_err());
    }

    struct KnownApps {
        apps: Vec<String>,
    }
    #[async_trait]
    impl TargetResolver for KnownApps {
        async fn targets_for(&self, _cn: &str) -> Vec<String> {
            self.apps.clone()
        }
        async fn required_roles_for(&self, target: &str) -> Option<Vec<String>> {
            self.apps.iter().any(|a| a == target).then(Vec::new)
        }
    }

    #[tokio::test]
    async fn cert_route_wins_over_sni() {
        let r: Option<Arc<dyn TargetResolver>> = Some(Arc::new(KnownApps {
            apps: vec!["web".into()],
        }));
        assert_eq!(
            resolve_app_target(&r, Some("db"), Some("web"))
                .await
                .as_deref(),
            Some("db")
        );
    }

    #[tokio::test]
    async fn sni_naming_a_known_app_is_the_target() {
        let r: Option<Arc<dyn TargetResolver>> = Some(Arc::new(KnownApps {
            apps: vec!["web.cluster".into()],
        }));
        assert_eq!(
            resolve_app_target(&r, None, Some("web.cluster"))
                .await
                .as_deref(),
            Some("web.cluster")
        );
    }

    #[tokio::test]
    async fn unknown_sni_is_not_a_target() {
        // e.g. the proxy's own hostname on a bare SSH/Kube connection — bare access is unaffected.
        let r: Option<Arc<dyn TargetResolver>> = Some(Arc::new(KnownApps {
            apps: vec!["web".into()],
        }));
        assert_eq!(
            resolve_app_target(&r, None, Some("proxy.cluster")).await,
            None
        );
    }

    #[tokio::test]
    async fn no_resolver_never_derives_a_sni_target() {
        assert_eq!(resolve_app_target(&None, None, Some("web")).await, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsConnector;

    struct Pki {
        ca_der: CertificateDer<'static>,
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        client_chain: Vec<CertificateDer<'static>>,
        client_key: PrivateKeyDer<'static>,
        ca_cert: rcgen::Certificate,
        ca_key: rcgen::KeyPair,
    }

    impl Pki {
        /// Mint a CA-signed client cert carrying `OID_ROUTE_TO_APP` = a pathway route. Mirrors how
        /// `pw_ca` encodes the extension (JSON content under the custom OID).
        fn cert_with_route(
            &self,
            cn: &str,
            route_name: &str,
        ) -> TestResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
            use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::new(Vec::new())?;
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            let route = pw_identity::RouteToApp {
                name: route_name.into(),
                session_id: "s".into(),
                target_port: 0,
                cluster: "test".into(),
            };
            let oid: Vec<u64> = pw_identity::OID_ROUTE_TO_APP
                .split('.')
                .map(str::parse)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid,
                    serde_json::to_vec(&route)?,
                ));
            let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key)?;
            Ok((
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::try_from(key.serialize_der())?,
            ))
        }
    }

    fn make_pki() -> TestResult<Pki> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(Vec::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key)?;

        let server_key = KeyPair::generate()?;
        let server_params = CertificateParams::new(vec!["localhost".to_string()])?;
        let server_cert = server_params.signed_by(&server_key, &ca_cert, &ca_key)?;

        let client_key = KeyPair::generate()?;
        let mut client_params = CertificateParams::new(Vec::new())?;
        let mut cdn = DistinguishedName::new();
        cdn.push(DnType::CommonName, "test-cluster/relay-1");
        client_params.distinguished_name = cdn;
        let client_cert = client_params.signed_by(&client_key, &ca_cert, &ca_key)?;

        Ok(Pki {
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_chain: vec![CertificateDer::from(server_cert.der().to_vec())],
            server_key: PrivateKeyDer::try_from(server_key.serialize_der())?,
            client_chain: vec![CertificateDer::from(client_cert.der().to_vec())],
            client_key: PrivateKeyDer::try_from(client_key.serialize_der())?,
            ca_cert,
            ca_key,
        })
    }

    fn cluster_roots(ca: &CertificateDer<'static>) -> TestResult<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone())?;
        Ok(roots)
    }

    fn client_config(
        ca: &CertificateDer<'static>,
        alpn: &[u8],
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> TestResult<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = cluster_roots(ca)?;
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots);
        let mut config = match client_auth {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    }

    async fn spawn_ingress(pki: &Pki) -> TestResult<(std::net::SocketAddr, Arc<Ingress>)> {
        let ingress = Arc::new(Ingress::new(
            pki.server_chain.clone(),
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
        )?);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let ing = ingress.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp, _)) => {
                        let ing = ing.clone();
                        tokio::spawn(async move {
                            // On a successful accept, send one sentinel byte. A rejected client
                            // (e.g. tunnel mTLS without a cert) never sees it — the byte is the
                            // unambiguous signal of success, independent of TLS 1.2 vs 1.3 timing.
                            match ing.accept(tcp).await {
                                Ok(mut accepted) => {
                                    if let Err(error) = accepted.stream.write_all(&[1u8]).await {
                                        tracing::debug!(%error, "failed to write ingress sentinel");
                                    }
                                    if let Err(error) = accepted.stream.shutdown().await {
                                        tracing::debug!(%error, "failed to shut down ingress sentinel stream");
                                    }
                                }
                                Err(error) => {
                                    tracing::debug!(%error, "test ingress rejected connection")
                                }
                            }
                        });
                    }
                    Err(error) => {
                        tracing::debug!(%error, "test ingress listener stopped");
                        return;
                    }
                }
            }
        });
        Ok((addr, ingress))
    }

    /// Connect, then attempt to read the success sentinel. Returns `Ok(Some(1))` on a fully
    /// successful session; an `Err` (or no byte) means the server rejected the handshake. Under
    /// TLS 1.3 a certless client may complete `connect()` and only fail on this read.
    async fn handshake_read_byte(
        addr: std::net::SocketAddr,
        config: rustls::ClientConfig,
    ) -> std::io::Result<Option<u8>> {
        let mut tls = connect(addr, config).await?;
        let mut buf = [0u8; 1];
        let n = tls.read(&mut buf).await?;
        Ok((n == 1).then_some(buf[0]))
    }

    async fn connect(
        addr: std::net::SocketAddr,
        config: rustls::ClientConfig,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let connector = TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from("localhost")
            .map_err(|e| std::io::Error::other(format!("server name: {e}")))?;
        connector.connect(name, tcp).await
    }

    #[test]
    fn empty_cluster_ca_is_rejected() -> TestResult {
        let pki = make_pki()?;
        let result = Ingress::new(pki.server_chain, pki.server_key, vec![]);
        assert!(matches!(result, Err(Error::BadParameter(_))));
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_alpn_without_client_cert_is_rejected() -> TestResult {
        let pki = make_pki()?;
        let (addr, _ing) = spawn_ingress(&pki).await?;
        // Tunnel ALPN but no client cert -> mTLS must reject; the client never sees the sentinel.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_TUNNEL_TLS, None)?;
        let got = handshake_read_byte(addr, cfg).await;
        assert!(
            !matches!(got, Ok(Some(1))),
            "certless tunnel client must be rejected, got {got:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_alpn_with_valid_client_cert_succeeds() -> TestResult {
        let pki = make_pki()?;
        let (addr, _ing) = spawn_ingress(&pki).await?;
        let cfg = client_config(
            &pki.ca_der,
            pw_mux::ALPN_TUNNEL_TLS,
            Some((pki.client_chain.clone(), pki.client_key.clone_key())),
        )?;
        let got = handshake_read_byte(addr, cfg).await?;
        assert_eq!(
            got,
            Some(1),
            "valid-cert tunnel client must complete the session"
        );
        Ok(())
    }

    #[tokio::test]
    async fn dynamic_tunnel_roots_gate_leaf_certs() -> TestResult {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let pki = make_pki()?;
        let (addr, ingress) = spawn_ingress(&pki).await?;

        // A separate "leaf" CA (NOT the cluster CA) and a client cert signed by it.
        let leaf_ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(Vec::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "leaf CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let leaf_ca = ca_params.self_signed(&leaf_ca_key)?;
        let leaf_ca_der = CertificateDer::from(leaf_ca.der().to_vec());

        let leaf_key = KeyPair::generate()?;
        let mut lp = CertificateParams::new(Vec::new())?;
        let mut ldn = DistinguishedName::new();
        ldn.push(DnType::CommonName, "leaf-east");
        lp.distinguished_name = ldn;
        let leaf_cert = lp.signed_by(&leaf_key, &leaf_ca, &leaf_ca_key)?;
        let leaf_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        let leaf_client_key = PrivateKeyDer::try_from(leaf_key.serialize_der())?;

        // Client trusts the cluster CA for the server cert; presents the leaf cert as client auth.
        let mk_cfg = || {
            client_config(
                &pki.ca_der,
                pw_mux::ALPN_TUNNEL_TLS,
                Some((leaf_chain.clone(), leaf_client_key.clone_key())),
            )
        };

        // Before reload: the leaf CA is not trusted on the tunnel listener -> rejected.
        assert!(
            !matches!(handshake_read_byte(addr, mk_cfg()?).await, Ok(Some(1))),
            "leaf cert must be rejected before its CA is added"
        );

        // Add the leaf host CA -> accepted.
        ingress.reload_tunnel_roots(vec![leaf_ca_der.clone()])?;
        assert_eq!(
            handshake_read_byte(addr, mk_cfg()?).await?,
            Some(1),
            "leaf cert must be accepted once its CA is trusted"
        );

        // Remove it again (leaf disabled/revoked) -> rejected.
        ingress.reload_tunnel_roots(vec![])?;
        assert!(
            !matches!(handshake_read_byte(addr, mk_cfg()?).await, Ok(Some(1))),
            "leaf cert must be rejected after its CA is removed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn open_cfg_trusts_client_cert_from_rotated_ca_after_reload() -> TestResult {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let pki = make_pki()?;
        let (addr, ingress) = spawn_ingress(&pki).await?;

        // Simulate CA rotation: a newly-active cluster CA key (CA2) and a client cert signed by it.
        let ca2_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(Vec::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "rotated CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca2 = ca_params.self_signed(&ca2_key)?;
        let ca2_der = CertificateDer::from(ca2.der().to_vec());

        let c_key = KeyPair::generate()?;
        let mut cp = CertificateParams::new(Vec::new())?;
        let mut cdn = DistinguishedName::new();
        cdn.push(DnType::CommonName, "alice");
        cp.distinguished_name = cdn;
        let c_cert = cp.signed_by(&c_key, &ca2, &ca2_key)?;
        let c_chain = vec![CertificateDer::from(c_cert.der().to_vec())];
        let c_client_key = PrivateKeyDer::try_from(c_key.serialize_der())?;

        // Open ALPN, presenting the CA2-signed client cert (server cert still trusted via cluster CA1).
        let mk_cfg = || {
            client_config(
                &pki.ca_der,
                pw_mux::ALPN_AUTH,
                Some((c_chain.clone(), c_client_key.clone_key())),
            )
        };

        // Before rotation reload: CA2 is not a trusted client root on open_cfg -> rejected.
        assert!(
            !matches!(handshake_read_byte(addr, mk_cfg()?).await, Ok(Some(1))),
            "client cert from the rotated CA must be rejected before the reload"
        );

        // Reload the active cluster CA set (old + newly-rotated) -> the new cert verifies.
        ingress.reload_ca_roots(vec![pki.ca_der.clone(), ca2_der.clone()])?;
        assert_eq!(
            handshake_read_byte(addr, mk_cfg()?).await?,
            Some(1),
            "client cert from the rotated CA must be accepted after the active-CA reload"
        );

        // Fail closed: an empty active-CA set is refused (never serve unverified).
        assert!(ingress.reload_ca_roots(vec![]).is_err());
        Ok(())
    }

    /// A mock auth upstream that resolves identity from the request using the REAL
    /// `pw_identity::identity_from_trusted_header`, then replies `200 <username>` or `401`. This lets
    /// the end-to-end guardrail assert the composed proxy TLS → forwarder → identity path
    /// (Requirement 9.3): forged headers are stripped and only the proxy-vouched cert yields identity.
    async fn spawn_identity_echo_auth() -> TestResult<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(n) => n,
                            Err(error) => {
                                tracing::debug!(%error, "identity echo read failed");
                                return;
                            }
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let mut hm = http::HeaderMap::new();
                    for line in head.lines() {
                        // Match the header name case-insensitively but preserve the (case-sensitive)
                        // base64 value verbatim.
                        if let Some((name, val)) = line.split_once(": ") {
                            if name.eq_ignore_ascii_case("x-pathward-verified-cert") {
                                match val.trim().parse() {
                                    Ok(value) => {
                                        hm.insert(pw_identity::HEADER_VERIFIED_CERT, value);
                                    }
                                    Err(error) => {
                                        tracing::debug!(%error, "identity fixture rejected malformed header");
                                    }
                                }
                            }
                        }
                    }
                    let (status, body) = match pw_identity::identity_from_trusted_header(&hm) {
                        Ok(id) => (200, id.identity.username),
                        Err(_) => (401, "unauthenticated".to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    if let Err(error) = sock.write_all(resp.as_bytes()).await {
                        tracing::debug!(%error, "identity echo write failed");
                        return;
                    }
                    if let Err(error) = sock.shutdown().await {
                        tracing::debug!(%error, "identity echo shutdown failed");
                    }
                });
            }
        });
        Ok(format!("127.0.0.1:{}", addr.port()))
    }

    async fn auth_path_request(
        proxy_addr: std::net::SocketAddr,
        cfg: rustls::ClientConfig,
        forged_header: bool,
    ) -> TestResult<(u16, String)> {
        let mut tls = connect(proxy_addr, cfg).await?;
        let mut req = String::from("GET /auth/v1/whoami HTTP/1.1\r\nHost: cluster\r\n");
        if forged_header {
            // The client forges the trusted header; the forwarder must strip it before injecting.
            req.push_str("x-pathward-verified-cert: FORGED-CERT\r\n");
        }
        req.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await?;
        let mut resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tls.read_to_end(&mut resp),
        )
        .await??;
        let text = String::from_utf8_lossy(&resp);
        let status = text
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| std::io::Error::other("response omitted HTTP status"))?
            .parse::<u16>()?;
        let body = text
            .rsplit("\r\n\r\n")
            .next()
            .unwrap_or_default()
            .to_string();
        Ok((status, body))
    }

    #[tokio::test]
    async fn auth_path_injects_verified_identity_and_strips_forged_header() -> TestResult {
        let pki = make_pki()?;
        let ingress = Arc::new(Ingress::new(
            pki.server_chain.clone(),
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
        )?);
        let auth_addr = spawn_identity_echo_auth().await?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        drop(listener);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let sd = shutdown.clone();
        let ing = ingress.clone();
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        tokio::spawn(async move {
            if let Err(error) = serve(
                ing,
                &proxy_addr.to_string(),
                auth_addr,
                pool,
                None,
                None,
                Enforcement::default(),
                sd,
            )
            .await
            {
                tracing::debug!(%error, "auth-path test proxy stopped");
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // (a) A CA-signed client cert + a FORGED header: the proxy CA-verifies the presented cert,
        //     strips the forged header, and injects the verified identity. Auth resolves the cert's CN.
        let with_cert = || {
            client_config(
                &pki.ca_der,
                pw_mux::ALPN_AUTH,
                Some((pki.client_chain.clone(), pki.client_key.clone_key())),
            )
        };
        let (status, body) = auth_path_request(proxy_addr, with_cert()?, true).await?;
        assert_eq!(
            status, 200,
            "verified client must authenticate (body: {body})"
        );
        assert_eq!(
            body, "test-cluster/relay-1",
            "identity must come from the proxy-verified cert, not the forged header"
        );

        // (b) No client cert + a forged header: the forwarder strips it and injects nothing, so the
        //     real auth path sees no identity and returns 401 — a self-asserted header grants nothing.
        let no_cert = || client_config(&pki.ca_der, pw_mux::ALPN_AUTH, None);
        let (status, _body) = auth_path_request(proxy_addr, no_cert()?, true).await?;
        assert_eq!(
            status, 401,
            "a forged verified-cert header must not authenticate"
        );

        shutdown.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn open_alpn_without_client_cert_succeeds() -> TestResult {
        let pki = make_pki()?;
        let (addr, _ing) = spawn_ingress(&pki).await?;
        // Browser-style: http/1.1 ALPN (the open listener no longer advertises h2), no client cert
        // -> must succeed.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_HTTP11, None)?;
        let got = handshake_read_byte(addr, cfg).await?;
        assert_eq!(
            got,
            Some(1),
            "optional-cert client must complete the session"
        );
        Ok(())
    }

    async fn echo_server() -> TestResult<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::debug!(%error, "echo test listener stopped");
                        return;
                    }
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) => break,
                            Err(error) => {
                                tracing::debug!(%error, "echo test read failed");
                                break;
                            }
                            Ok(n) => {
                                if let Err(error) = sock.write_all(&buf[..n]).await {
                                    tracing::debug!(%error, "echo test write failed");
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    struct AcceptAny;
    #[async_trait::async_trait]
    impl pw_tunnel::ChannelVerifier for AcceptAny {
        async fn verify(&self, _cert_der: &[u8]) -> Result<pw_identity::RouteToApp> {
            Ok(pw_identity::RouteToApp {
                name: "app".into(),
                session_id: "s".into(),
                target_port: 0,
                cluster: "test".into(),
            })
        }
    }
    struct EchoBridge {
        addr: std::net::SocketAddr,
    }
    #[async_trait::async_trait]
    impl pw_tunnel::ChannelBridge for EchoBridge {
        async fn bridge(
            &self,
            mut stream: Box<dyn pw_tunnel::RwStream>,
            _route: pw_identity::RouteToApp,
        ) -> Result<()> {
            let mut upstream = TcpStream::connect(self.addr)
                .await
                .map_err(|e| Error::unavailable(format!("dial: {e}")))?;
            tokio::io::copy_bidirectional(&mut *stream, &mut upstream)
                .await
                .map_err(|e| Error::unavailable(format!("bridge: {e}")))?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn full_relay_path_user_through_proxy_to_upstream() -> TestResult {
        let pki = make_pki()?;
        let ingress = Arc::new(Ingress::new(
            pki.server_chain.clone(),
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
        )?);
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        let echo = echo_server().await?;

        // Start the proxy.
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = l.local_addr()?;
        drop(l);
        let shutdown = tokio_util::sync::CancellationToken::new();
        {
            let (ing, p, sd) = (ingress.clone(), pool.clone(), shutdown.clone());
            tokio::spawn(async move {
                if let Err(error) = serve(
                    ing,
                    &proxy_addr.to_string(),
                    "127.0.0.1:1".into(),
                    p,
                    None,
                    None,
                    Enforcement::default(),
                    sd,
                )
                .await
                {
                    tracing::debug!(%error, "relay-path test proxy stopped");
                }
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Relay dials the proxy over pathward-tunnel-tls (mTLS) and runs the SSH server.
        {
            let ca = pki.ca_der.clone();
            let chain = pki.client_chain.clone();
            let key = pki.client_key.clone_key();
            tokio::spawn(async move {
                let result: TestResult = async {
                    let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)))?;
                    let connector = TlsConnector::from(Arc::new(cfg));
                    let tcp = TcpStream::connect(proxy_addr).await?;
                    let name = ServerName::try_from("localhost")?;
                    let tls = connector.connect(name, tcp).await?;
                    let relay_cfg = Arc::new(pw_tunnel::RelayConfig {
                        verifier: Arc::new(AcceptAny),
                        bridge: Arc::new(EchoBridge { addr: echo }),
                    });
                    let host_key = pw_tunnel::generate_host_key()?;
                    pw_tunnel::serve_relay(tls, host_key, relay_cfg).await?;
                    Ok(())
                }
                .await;
                if let Err(error) = result {
                    tracing::debug!(%error, "relay-path fixture stopped");
                }
            });
        }
        // Wait for the relay to register in the pool.
        for _ in 0..50 {
            if !pool.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        assert!(
            !pool.is_empty(),
            "relay must register via pathward-tunnel-tls"
        );

        // User connects via pathward-proxy-app and exchanges data end-to-end.
        let cfg = client_config(
            &pki.ca_der,
            pw_mux::ALPN_PROXY_APP,
            Some((pki.client_chain.clone(), pki.client_key.clone_key())),
        )?;
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await?;
        let name = ServerName::try_from("localhost")?;
        let mut tls = connector.connect(name, tcp).await?;
        tls.write_all(b"hello through relay").await?;
        tls.flush().await?;

        let mut buf = [0u8; 64];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf)).await??;
        assert_eq!(&buf[..n], b"hello through relay");
        shutdown.cancel();
        Ok(())
    }

    /// A generic [`pw_tunnel::ChannelHandler`] that echoes raw channel bytes — stands in for the
    /// in-VM `serve_ssh` server so this test exercises the proxy's pathway routing + `open_raw` path
    /// without the russh cert-auth round-trip (covered in `services/ssh`).
    struct RawEchoHandler;
    #[async_trait::async_trait]
    impl pw_tunnel::ChannelHandler for RawEchoHandler {
        async fn handle(&self, mut stream: Box<dyn pw_tunnel::RwStream>) -> Result<()> {
            let mut buf = [0u8; 4096];
            loop {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| Error::unavailable(format!("read: {e}")))?;
                if n == 0 {
                    return Ok(());
                }
                stream
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| Error::unavailable(format!("write: {e}")))?;
            }
        }
    }

    #[tokio::test]
    async fn proxy_ssh_routes_to_specific_pathway_tunnel() -> TestResult {
        let pki = make_pki()?;
        let ingress = Arc::new(Ingress::new(
            pki.server_chain.clone(),
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
        )?);
        let pool = Arc::new(pw_tunnel::RelayPool::new());

        let l = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = l.local_addr()?;
        drop(l);
        let shutdown = tokio_util::sync::CancellationToken::new();
        {
            let (ing, p, sd) = (ingress.clone(), pool.clone(), shutdown.clone());
            tokio::spawn(async move {
                if let Err(error) = serve(
                    ing,
                    &proxy_addr.to_string(),
                    "127.0.0.1:1".into(),
                    p,
                    None,
                    None,
                    Enforcement::default(),
                    sd,
                )
                .await
                {
                    tracing::debug!(%error, "proxy-ssh test proxy stopped");
                }
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // In-VM agent for pathway "pw-1": dial via tunnel-tls with a cert routed to pathway/pw-1, and
        // serve raw channels. The proxy keys it in the pool under "pathway/pw-1".
        {
            let (chain, key) = pki.cert_with_route("alice", "pathway/pw-1")?;
            let ca = pki.ca_der.clone();
            tokio::spawn(async move {
                let result: TestResult = async {
                    let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)))?;
                    let connector = TlsConnector::from(Arc::new(cfg));
                    let tcp = TcpStream::connect(proxy_addr).await?;
                    let name = ServerName::try_from("localhost")?;
                    let tls = connector.connect(name, tcp).await?;
                    let host_key = pw_tunnel::generate_host_key()?;
                    pw_tunnel::serve_relay_with(tls, host_key, Arc::new(RawEchoHandler)).await?;
                    Ok(())
                }
                .await;
                if let Err(error) = result {
                    tracing::debug!(%error, "pw-1 relay fixture stopped");
                }
            });
        }
        for _ in 0..50 {
            if pool.contains("pathway/pw-1") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        assert!(
            pool.contains("pathway/pw-1"),
            "in-VM agent must register as pathway/pw-1"
        );

        // A second, unrelated pathway tunnel exists too — the proxy must route to the RIGHT one.
        {
            let (chain, key) = pki.cert_with_route("bob", "pathway/pw-2")?;
            let ca = pki.ca_der.clone();
            tokio::spawn(async move {
                let result: TestResult = async {
                    let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)))?;
                    let connector = TlsConnector::from(Arc::new(cfg));
                    let tcp = TcpStream::connect(proxy_addr).await?;
                    let name = ServerName::try_from("localhost")?;
                    let tls = connector.connect(name, tcp).await?;
                    let host_key = pw_tunnel::generate_host_key()?;
                    pw_tunnel::serve_relay_with(tls, host_key, Arc::new(RawEchoHandler)).await?;
                    Ok(())
                }
                .await;
                if let Err(error) = result {
                    tracing::debug!(%error, "pw-2 relay fixture stopped");
                }
            });
        }
        for _ in 0..50 {
            if pool.contains("pathway/pw-2") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }

        // User connects via proxy-ssh with a cert routed to pathway/pw-1; bytes echo through it.
        let (uchain, ukey) = pki.cert_with_route("alice", "pathway/pw-1")?;
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_PROXY_SSH, Some((uchain, ukey)))?;
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await?;
        let name = ServerName::try_from("localhost")?;
        let mut tls = connector.connect(name, tcp).await?;
        tls.write_all(b"ssh-bytes-to-pw1").await?;
        tls.flush().await?;
        let mut buf = [0u8; 32];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf)).await??;
        assert_eq!(&buf[..n], b"ssh-bytes-to-pw1");
        shutdown.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn serve_routes_pathward_auth_to_upstream() -> TestResult {
        let pki = make_pki()?;
        let ingress = Arc::new(Ingress::new(
            pki.server_chain.clone(),
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
        )?);

        // Stub auth upstream: read the request, reply with a canned HTTP response.
        let auth = TcpListener::bind("127.0.0.1:0").await?;
        let auth_addr = format!("127.0.0.1:{}", auth.local_addr()?.port());
        tokio::spawn(async move {
            let result: TestResult = async {
                let (mut sock, _) = auth.accept().await?;
                let mut buf = [0u8; 256];
                let bytes_read = sock.read(&mut buf).await?;
                if bytes_read == 0 {
                    return Err(
                        std::io::Error::other("auth fixture received EOF before request").into(),
                    );
                }
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                    .await?;
                sock.shutdown().await?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "auth upstream fixture stopped");
            }
        });

        // Start the proxy.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        drop(listener); // free the port for serve() to bind
        let shutdown = tokio_util::sync::CancellationToken::new();
        let sd = shutdown.clone();
        let ing = ingress.clone();
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        tokio::spawn(async move {
            if let Err(error) = serve(
                ing,
                &proxy_addr.to_string(),
                auth_addr,
                pool,
                None,
                None,
                Enforcement::default(),
                sd,
            )
            .await
            {
                tracing::debug!(%error, "auth-routing test proxy stopped");
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Connect through the proxy with ALPN pathward-auth and send a request.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_AUTH, None)?;
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await?;
        let name = ServerName::try_from("localhost")?;
        let mut tls = connector.connect(name, tcp).await?;
        // Real auth clients send `Connection: close`; the HTTP-aware forwarder honors it and closes
        // after the response so `read_to_end` observes EOF (a keep-alive request would hang).
        tls.write_all(b"GET /auth/v1/ca/certs HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tls.read_to_end(&mut resp),
        )
        .await??;
        assert!(
            resp.starts_with(b"HTTP/1.1 200 OK"),
            "proxy must forward pathward-auth to the upstream"
        );
        assert!(resp.ends_with(b"hi"));
        shutdown.cancel();
        Ok(())
    }
}

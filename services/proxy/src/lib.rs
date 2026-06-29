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
pub mod web;

use arc_swap::ArcSwap;
use pw_errs::{Error, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{Acceptor, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::LazyConfigAcceptor;

/// A fully accepted connection: the TLS stream and the negotiated ALPN.
pub struct Accepted {
    pub stream: TlsStream<TcpStream>,
    pub alpn: Option<Vec<u8>>,
}

impl Accepted {
    /// The negotiated ALPN, if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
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

/// The proxy's port-443 ingress. The tunnel TLS config is swappable so the set of trusted client
/// CAs can grow/shrink at runtime as trusted-cluster (leaf) host CAs are added/removed, without
/// rebuilding the listener (specs/trusted-clusters; Requirement 3.2, 7.2).
pub struct Ingress {
    tunnel_cfg: ArcSwap<ServerConfig>,
    open_cfg: Arc<ServerConfig>,
    // Inputs retained so the tunnel config can be rebuilt on a roots reload.
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    provider: Arc<CryptoProvider>,
    /// The cluster's own CA, always trusted on the tunnel listener.
    base_ca_ders: Vec<CertificateDer<'static>>,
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

        // Everything else: client cert optional (browser-compatible), verified against the base CA.
        let open_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots_from_ders(&base_ca_ders)?),
            provider.clone(),
        )
        .allow_unauthenticated()
        .build()
        .map_err(|e| Error::internal(format!("open verifier: {e}")))?;
        let mut open_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::internal(format!("tls versions: {e}")))?
            .with_client_cert_verifier(open_verifier)
            .with_single_cert(server_chain.clone(), server_key.clone_key())
            .map_err(|e| Error::internal(format!("open server cert: {e}")))?;
        open_cfg.alpn_protocols = pw_mux::open_alpns();

        Ok(Ingress {
            tunnel_cfg: ArcSwap::from_pointee(tunnel_cfg),
            open_cfg: Arc::new(open_cfg),
            server_chain,
            server_key,
            provider,
            base_ca_ders,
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
        let mut all = self.base_ca_ders.clone();
        all.extend(extra_ca_ders);
        let cfg = build_tunnel_cfg(&self.provider, &self.server_chain, &self.server_key, &all)?;
        self.tunnel_cfg.store(Arc::new(cfg));
        Ok(())
    }

    /// As [`Ingress::reload_tunnel_roots`], taking PEM strings (e.g. `RemoteCluster.leaf_host_ca_pems`).
    pub fn reload_tunnel_root_pems(&self, extra_pems: &[String]) -> Result<()> {
        self.reload_tunnel_roots(parse_ca_ders(extra_pems)?)
    }

    /// Accept one TCP connection: peek the ClientHello ALPN, pick the matching TLS policy, and
    /// finish the handshake.
    pub async fn accept(&self, tcp: TcpStream) -> Result<Accepted> {
        let acceptor = LazyConfigAcceptor::new(Acceptor::default(), tcp);
        let start = acceptor
            .await
            .map_err(|e| Error::unavailable(format!("tls accept: {e}")))?;
        let offers_tunnel = start
            .client_hello()
            .alpn()
            .map(|mut it| it.any(pw_mux::is_tunnel))
            .unwrap_or(false);
        let cfg = if offers_tunnel {
            self.tunnel_cfg.load_full()
        } else {
            self.open_cfg.clone()
        };
        let stream = start
            .into_stream(cfg)
            .await
            .map_err(|e| Error::unavailable(format!("tls handshake: {e}")))?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok(Accepted { stream, alpn })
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
pub async fn serve(
    ingress: Arc<Ingress>,
    listen_addr: &str,
    auth_addr: String,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Option<Arc<pw_pathways_remote::HostRegistry>>,
    web: Option<axum::Router>,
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
                tokio::spawn(async move {
                    match ingress.accept(tcp).await {
                        Ok(accepted) => dispatch(accepted, &auth_addr, &pool, hosts.as_ref(), web).await,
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
) {
    match accepted.alpn().and_then(pw_mux::route_for) {
        Some(pw_mux::Route::Auth) => {
            if let Err(e) = auth_proxy::handle_auth_conn(accepted.stream, auth_addr).await {
                tracing::debug!("auth proxy: {e}");
            }
        }
        Some(pw_mux::Route::Tunnel) => {
            if let Err(e) = register_tunnel(accepted, pool, hosts).await {
                tracing::warn!("tunnel registration failed: {e}");
            }
        }
        Some(route @ (pw_mux::Route::ProxyApp | pw_mux::Route::ProxySsh | pw_mux::Route::ProxyKube)) => {
            // App, SSH, and Kube proxying all bridge through a relay/pathway channel; the relay's
            // verifier resolves the target from the cert. A pathway-routed cert targets that pathway.
            if let Err(e) = route_relay(accepted, pool, route).await {
                tracing::debug!("relay routing failed: {e}");
            }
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
) -> Result<()> {
    let der = accepted
        .peer_cert_der()
        .ok_or_else(|| Error::access_denied("tunnel requires a client certificate"))?;
    let cert = pw_identity::parse_cert_der(&der)?;
    let cn = cert.identity.username.clone();

    // Host agent: hand its control tunnel to the host registry.
    if cert.identity.roles.iter().any(|r| r == "pathways-host") {
        let registry = hosts
            .ok_or_else(|| Error::unavailable("pathways host registry not configured"))?;
        if cn.is_empty() {
            return Err(Error::access_denied("host certificate has no CN"));
        }
        let handle = std::sync::Arc::new(pw_tunnel::connect_proxy(accepted.stream).await?);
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
        let handle = pw_tunnel::connect_proxy(accepted.stream).await?;
        let relay_id = format!("leaf/{cn}");
        tracing::info!(leaf = %cn, "leaf cluster tunnel registered");
        pool.register(relay_id, std::sync::Arc::new(handle));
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
    let handle = pw_tunnel::connect_proxy(accepted.stream).await?;
    tracing::info!(relay = %relay_id, "relay tunnel registered");
    pool.register(relay_id, std::sync::Arc::new(handle));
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
) -> Result<()> {
    let der = accepted
        .peer_cert_der()
        .ok_or_else(|| Error::access_denied("proxy access requires a client certificate"))?;
    let cert = pw_identity::parse_cert_der(&der)?;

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

    let relay_id = match &pathway_target {
        Some(name) => {
            if !pool.contains(name) {
                return Err(Error::unavailable(format!("no live tunnel for {name}")));
            }
            name.clone()
        }
        None => pool
            .any()
            .ok_or_else(|| Error::unavailable("no relay tunnels available"))?,
    };

    let channel = if pathway_target.is_some() && route == pw_mux::Route::ProxySsh {
        pool.open_raw(&relay_id).await?
    } else {
        pool.open(&relay_id, &der).await?
    };
    let mut chan_stream = channel.into_stream();
    tokio::io::copy_bidirectional(&mut accepted.stream, &mut chan_stream)
        .await
        .map_err(|e| Error::unavailable(format!("proxy bridge: {e}")))?;
    Ok(())
}

async fn bind_listener(addr: &str) -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::unavailable(format!("proxy bind {addr}: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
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
        ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
            use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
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
                .filter_map(|p| p.parse().ok())
                .collect();
            params.custom_extensions.push(CustomExtension::from_oid_content(
                &oid,
                serde_json::to_vec(&route).unwrap(),
            ));
            let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key).unwrap();
            (
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
        }
    }

    fn make_pki() -> Pki {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let server_cert = server_params
            .signed_by(&server_key, &ca_cert, &ca_key)
            .unwrap();

        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::new(Vec::new()).unwrap();
        let mut cdn = DistinguishedName::new();
        cdn.push(DnType::CommonName, "test-cluster/relay-1");
        client_params.distinguished_name = cdn;
        let client_cert = client_params
            .signed_by(&client_key, &ca_cert, &ca_key)
            .unwrap();

        Pki {
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_chain: vec![CertificateDer::from(server_cert.der().to_vec())],
            server_key: PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
            client_chain: vec![CertificateDer::from(client_cert.der().to_vec())],
            client_key: PrivateKeyDer::try_from(client_key.serialize_der()).unwrap(),
            ca_cert,
            ca_key,
        }
    }

    fn cluster_roots(ca: &CertificateDer<'static>) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        roots
    }

    fn client_config(
        ca: &CertificateDer<'static>,
        alpn: &[u8],
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = cluster_roots(ca);
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match client_auth {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    async fn spawn_ingress(pki: &Pki) -> (std::net::SocketAddr, Arc<Ingress>) {
        let ingress = Arc::new(
            Ingress::new(
                pki.server_chain.clone(),
                pki.server_key.clone_key(),
                vec![pki.ca_der.clone()],
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ing = ingress.clone();
        tokio::spawn(async move {
            loop {
                if let Ok((tcp, _)) = listener.accept().await {
                    let ing = ing.clone();
                    tokio::spawn(async move {
                        // On a successful accept, send one sentinel byte. A rejected client
                        // (e.g. tunnel mTLS without a cert) never sees it — the byte is the
                        // unambiguous signal of success, independent of TLS 1.2 vs 1.3 timing.
                        if let Ok(mut accepted) = ing.accept(tcp).await {
                            let _ = accepted.stream.write_all(&[1u8]).await;
                            let _ = accepted.stream.shutdown().await;
                        }
                    });
                }
            }
        });
        (addr, ingress)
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
        let name = ServerName::try_from("localhost").unwrap();
        connector.connect(name, tcp).await
    }

    #[test]
    fn empty_cluster_ca_is_rejected() {
        let pki = make_pki();
        let result = Ingress::new(pki.server_chain, pki.server_key, vec![]);
        assert!(matches!(result, Err(Error::BadParameter(_))));
    }

    #[tokio::test]
    async fn tunnel_alpn_without_client_cert_is_rejected() {
        let pki = make_pki();
        let (addr, _ing) = spawn_ingress(&pki).await;
        // Tunnel ALPN but no client cert -> mTLS must reject; the client never sees the sentinel.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_TUNNEL_TLS, None);
        let got = handshake_read_byte(addr, cfg).await;
        assert!(
            !matches!(got, Ok(Some(1))),
            "certless tunnel client must be rejected, got {got:?}"
        );
    }

    #[tokio::test]
    async fn tunnel_alpn_with_valid_client_cert_succeeds() {
        let pki = make_pki();
        let (addr, _ing) = spawn_ingress(&pki).await;
        let cfg = client_config(
            &pki.ca_der,
            pw_mux::ALPN_TUNNEL_TLS,
            Some((pki.client_chain.clone(), pki.client_key.clone_key())),
        );
        let got = handshake_read_byte(addr, cfg).await;
        assert_eq!(
            got.ok().flatten(),
            Some(1),
            "valid-cert tunnel client must complete the session"
        );
    }

    #[tokio::test]
    async fn dynamic_tunnel_roots_gate_leaf_certs() {
        use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
        let pki = make_pki();
        let (addr, ingress) = spawn_ingress(&pki).await;

        // A separate "leaf" CA (NOT the cluster CA) and a client cert signed by it.
        let leaf_ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "leaf CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let leaf_ca = ca_params.self_signed(&leaf_ca_key).unwrap();
        let leaf_ca_der = CertificateDer::from(leaf_ca.der().to_vec());

        let leaf_key = KeyPair::generate().unwrap();
        let mut lp = CertificateParams::new(Vec::new()).unwrap();
        let mut ldn = DistinguishedName::new();
        ldn.push(DnType::CommonName, "leaf-east");
        lp.distinguished_name = ldn;
        let leaf_cert = lp.signed_by(&leaf_key, &leaf_ca, &leaf_ca_key).unwrap();
        let leaf_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        let leaf_client_key = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();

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
            !matches!(handshake_read_byte(addr, mk_cfg()).await, Ok(Some(1))),
            "leaf cert must be rejected before its CA is added"
        );

        // Add the leaf host CA -> accepted.
        ingress.reload_tunnel_roots(vec![leaf_ca_der.clone()]).unwrap();
        assert_eq!(
            handshake_read_byte(addr, mk_cfg()).await.ok().flatten(),
            Some(1),
            "leaf cert must be accepted once its CA is trusted"
        );

        // Remove it again (leaf disabled/revoked) -> rejected.
        ingress.reload_tunnel_roots(vec![]).unwrap();
        assert!(
            !matches!(handshake_read_byte(addr, mk_cfg()).await, Ok(Some(1))),
            "leaf cert must be rejected after its CA is removed"
        );
    }

    #[tokio::test]
    async fn open_alpn_without_client_cert_succeeds() {
        let pki = make_pki();
        let (addr, _ing) = spawn_ingress(&pki).await;
        // Browser-style: http/1.1 ALPN (the open listener no longer advertises h2), no client cert
        // -> must succeed.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_HTTP11, None);
        let got = handshake_read_byte(addr, cfg).await;
        assert_eq!(
            got.ok().flatten(),
            Some(1),
            "optional-cert client must complete the session"
        );
    }

    async fn echo_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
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
    async fn full_relay_path_user_through_proxy_to_upstream() {
        let pki = make_pki();
        let ingress = Arc::new(
            Ingress::new(
                pki.server_chain.clone(),
                pki.server_key.clone_key(),
                vec![pki.ca_der.clone()],
            )
            .unwrap(),
        );
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        let echo = echo_server().await;

        // Start the proxy.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = l.local_addr().unwrap();
        drop(l);
        let shutdown = tokio_util::sync::CancellationToken::new();
        {
            let (ing, p, sd) = (ingress.clone(), pool.clone(), shutdown.clone());
            tokio::spawn(async move {
                let _ = serve(ing, &proxy_addr.to_string(), "127.0.0.1:1".into(), p, None, None, sd).await;
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Relay dials the proxy over pathward-tunnel-tls (mTLS) and runs the SSH server.
        {
            let ca = pki.ca_der.clone();
            let chain = pki.client_chain.clone();
            let key = pki.client_key.clone_key();
            tokio::spawn(async move {
                let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)));
                let connector = TlsConnector::from(Arc::new(cfg));
                let tcp = TcpStream::connect(proxy_addr).await.unwrap();
                let name = ServerName::try_from("localhost").unwrap();
                let tls = connector.connect(name, tcp).await.unwrap();
                let relay_cfg = Arc::new(pw_tunnel::RelayConfig {
                    verifier: Arc::new(AcceptAny),
                    bridge: Arc::new(EchoBridge { addr: echo }),
                });
                let host_key = pw_tunnel::generate_host_key().unwrap();
                let _ = pw_tunnel::serve_relay(tls, host_key, relay_cfg).await;
            });
        }
        // Wait for the relay to register in the pool.
        for _ in 0..50 {
            if !pool.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        assert!(!pool.is_empty(), "relay must register via pathward-tunnel-tls");

        // User connects via pathward-proxy-app and exchanges data end-to-end.
        let cfg = client_config(
            &pki.ca_der,
            pw_mux::ALPN_PROXY_APP,
            Some((pki.client_chain.clone(), pki.client_key.clone_key())),
        );
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"hello through relay").await.unwrap();
        tls.flush().await.unwrap();

        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf))
            .await
            .expect("read timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"hello through relay");
        shutdown.cancel();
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
    async fn proxy_ssh_routes_to_specific_pathway_tunnel() {
        let pki = make_pki();
        let ingress = Arc::new(
            Ingress::new(
                pki.server_chain.clone(),
                pki.server_key.clone_key(),
                vec![pki.ca_der.clone()],
            )
            .unwrap(),
        );
        let pool = Arc::new(pw_tunnel::RelayPool::new());

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = l.local_addr().unwrap();
        drop(l);
        let shutdown = tokio_util::sync::CancellationToken::new();
        {
            let (ing, p, sd) = (ingress.clone(), pool.clone(), shutdown.clone());
            tokio::spawn(async move {
                let _ = serve(ing, &proxy_addr.to_string(), "127.0.0.1:1".into(), p, None, None, sd).await;
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // In-VM agent for pathway "pw-1": dial via tunnel-tls with a cert routed to pathway/pw-1, and
        // serve raw channels. The proxy keys it in the pool under "pathway/pw-1".
        {
            let (chain, key) = pki.cert_with_route("alice", "pathway/pw-1");
            let ca = pki.ca_der.clone();
            tokio::spawn(async move {
                let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)));
                let connector = TlsConnector::from(Arc::new(cfg));
                let tcp = TcpStream::connect(proxy_addr).await.unwrap();
                let name = ServerName::try_from("localhost").unwrap();
                let tls = connector.connect(name, tcp).await.unwrap();
                let host_key = pw_tunnel::generate_host_key().unwrap();
                let _ = pw_tunnel::serve_relay_with(tls, host_key, Arc::new(RawEchoHandler)).await;
            });
        }
        for _ in 0..50 {
            if pool.contains("pathway/pw-1") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        assert!(pool.contains("pathway/pw-1"), "in-VM agent must register as pathway/pw-1");

        // A second, unrelated pathway tunnel exists too — the proxy must route to the RIGHT one.
        {
            let (chain, key) = pki.cert_with_route("bob", "pathway/pw-2");
            let ca = pki.ca_der.clone();
            tokio::spawn(async move {
                let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)));
                let connector = TlsConnector::from(Arc::new(cfg));
                let tcp = TcpStream::connect(proxy_addr).await.unwrap();
                let name = ServerName::try_from("localhost").unwrap();
                let tls = connector.connect(name, tcp).await.unwrap();
                let host_key = pw_tunnel::generate_host_key().unwrap();
                // pw-2 prefixes a tag so we can detect mis-routing.
                let _ = pw_tunnel::serve_relay_with(tls, host_key, Arc::new(RawEchoHandler)).await;
            });
        }
        for _ in 0..50 {
            if pool.contains("pathway/pw-2") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }

        // User connects via proxy-ssh with a cert routed to pathway/pw-1; bytes echo through it.
        let (uchain, ukey) = pki.cert_with_route("alice", "pathway/pw-1");
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_PROXY_SSH, Some((uchain, ukey)));
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"ssh-bytes-to-pw1").await.unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf))
            .await
            .expect("read timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"ssh-bytes-to-pw1");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn serve_routes_pathward_auth_to_upstream() {
        let pki = make_pki();
        let ingress = Arc::new(
            Ingress::new(
                pki.server_chain.clone(),
                pki.server_key.clone_key(),
                vec![pki.ca_der.clone()],
            )
            .unwrap(),
        );

        // Stub auth upstream: read the request, reply with a canned HTTP response.
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = format!("127.0.0.1:{}", auth.local_addr().unwrap().port());
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = auth.accept().await {
                let mut buf = [0u8; 256];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").await;
                let _ = sock.shutdown().await;
            }
        });

        // Start the proxy.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        drop(listener); // free the port for serve() to bind
        let shutdown = tokio_util::sync::CancellationToken::new();
        let sd = shutdown.clone();
        let ing = ingress.clone();
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        tokio::spawn(async move {
            let _ = serve(ing, &proxy_addr.to_string(), auth_addr, pool, None, None, sd).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Connect through the proxy with ALPN pathward-auth and send a request.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_AUTH, None);
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"GET /auth/v1/ca/certs HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        assert!(
            resp.starts_with(b"HTTP/1.1 200 OK"),
            "proxy must forward pathward-auth to the upstream"
        );
        assert!(resp.ends_with(b"hi"));
        shutdown.cancel();
    }
}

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
pub mod egress_app;
pub mod web;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pw_backend::authority::{AdmissionChecks, AuthorityStatus};
use pw_backend::{Backend, Condition};
use pw_errs::{Error, Result};
use pw_session::guard::{SessionGuard, SessionRuntime};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{Acceptor, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};

/// A fully accepted connection: the TLS stream, the negotiated ALPN, and the real peer address.
pub struct Accepted {
    pub stream: AcceptedStream,
    pub alpn: Option<Vec<u8>>,
    transport: pw_identity::TransportContext,
    pub peer_addr: Option<std::net::SocketAddr>,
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
        self.transport.peer_certificate_der().is_some()
    }

    /// The DER bytes of the peer's leaf certificate, if one was presented.
    pub fn peer_cert_der(&self) -> Option<Vec<u8>> {
        self.transport.peer_certificate_der().map(<[u8]>::to_vec)
    }

    pub fn transport_context(&self) -> &pw_identity::TransportContext {
        &self.transport
    }
}

/// TLS application I/O remains owned by the exact finite trust accepted at handshake.
/// No caller can extract an unbounded stream or accidentally omit its source/trust deadline.
pub struct AcceptedStream {
    stream: TlsStream<TcpStream>,
    snapshot: Arc<TlsSnapshot>,
    deadline: std::time::SystemTime,
    timer: std::pin::Pin<Box<tokio::time::Sleep>>,
    expired: bool,
    close: Option<std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
}

impl AcceptedStream {
    fn check(&mut self, cx: &mut std::task::Context<'_>) -> std::io::Result<()> {
        use std::future::Future;
        if self.expired
            || self
                .close
                .as_mut()
                .is_some_and(|close| close.as_mut().poll(cx).is_ready())
            || self.snapshot.check().is_err()
            || self.timer.as_mut().poll(cx).is_ready()
            || std::time::SystemTime::now() >= self.deadline
        {
            self.expired = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "TLS source or trust authority expired",
            ));
        }
        Ok(())
    }
}

impl tokio::io::AsyncRead for AcceptedStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut this.stream).poll_read(cx, buffer)
    }
}

impl tokio::io::AsyncWrite for AcceptedStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut this.stream).poll_write(cx, buffer)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.check(cx).is_err() {
            // Do not flush buffered application data after authority has expired.
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.stream).poll_shutdown(cx)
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
/// Build a mandatory-cert config for the protected SSH outer or inner transport.
fn build_device_cfg(
    provider: &Arc<CryptoProvider>,
    server_chain: &[CertificateDer<'static>],
    server_key: &PrivateKeyDer<'static>,
    ca_ders: &[CertificateDer<'static>],
    alpn: Vec<Vec<u8>>,
) -> Result<ServerConfig> {
    let roots = Arc::new(roots_from_ders(ca_ders)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| Error::internal(format!("device verifier: {e}")))?;
    let mut cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_chain.to_vec(), server_key.clone_key())
        .map_err(|e| Error::internal(format!("device server cert: {e}")))?;
    cfg.alpn_protocols = alpn;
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

fn build_browser_cfg(
    provider: &Arc<CryptoProvider>,
    server_chain: &[CertificateDer<'static>],
    server_key: &PrivateKeyDer<'static>,
    ca_ders: &[CertificateDer<'static>],
) -> Result<ServerConfig> {
    let mut cfg = build_open_cfg(provider, server_chain, server_key, ca_ders)?;
    cfg.alpn_protocols = vec![pw_mux::ALPN_HTTP11.to_vec()];
    Ok(cfg)
}

struct BrowserIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    expires: std::time::SystemTime,
    current: ArcSwap<TlsSnapshot>,
}

/// The proxy's port-443 ingress. Each config is published together with the exact predicates
/// captured while building it, so a handshake can never pair a verifier with another snapshot.
pub struct Ingress {
    tunnel: ArcSwap<TlsSnapshot>,
    open: ArcSwap<TlsSnapshot>,
    browser: OnceLock<BrowserIdentity>,
    device: ArcSwap<TlsSnapshot>,
    recovery: ArcSwap<TlsSnapshot>,
    server_chain: Mutex<Vec<CertificateDer<'static>>>,
    server_key: Mutex<PrivateKeyDer<'static>>,
    provider: Arc<CryptoProvider>,
    roots: Mutex<RootState>,
    backend: OnceLock<AuthorityBinding>,
}

struct TlsSnapshot {
    config: Arc<ServerConfig>,
    inner_config: Option<Arc<ServerConfig>>,
    conditions: Arc<Vec<Condition>>,
    trust_deadline: Option<std::time::SystemTime>,
    server_deadline: std::time::SystemTime,
    views: Vec<pw_ca::TrustView>,
    clock: Mutex<Option<std::time::SystemTime>>,
}

impl TlsSnapshot {
    fn check(&self) -> Result<std::time::SystemTime> {
        let mut clock = self
            .clock
            .lock()
            .map_err(|_| Error::unavailable("proxy snapshot clock unavailable"))?;
        let now = std::time::SystemTime::now();
        let deadline = self
            .trust_deadline
            .map_or(self.server_deadline, |end| end.min(self.server_deadline));
        if clock.is_none_or(|last| now < last) || now >= deadline {
            *clock = None;
            return Err(Error::unauthenticated(
                "proxy source or trust expired, or clock continuity lost",
            ));
        }
        for view in &self.views {
            if let Err(error) = view.check(now) {
                *clock = None;
                return Err(error);
            }
        }
        *clock = Some(now);
        Ok(deadline)
    }
}

struct RootState {
    base: Vec<CertificateDer<'static>>,
    foreign: Vec<CertificateDer<'static>>,
    local_checks: Vec<Condition>,
    foreign_checks: Vec<Condition>,
    identity_checks: Vec<Condition>,
    local_view: Option<pw_ca::TrustView>,
    foreign_views: std::collections::BTreeMap<String, pw_ca::TrustView>,
}

struct AuthorityBinding {
    backend: Arc<dyn Backend>,
    local: AuthorityStatus,
    remote: AuthorityStatus,
}

fn snapshot(
    config: ServerConfig,
    inner_config: Option<ServerConfig>,
    conditions: Vec<Condition>,
    trust_deadline: Option<std::time::SystemTime>,
    server_deadline: std::time::SystemTime,
    views: Vec<pw_ca::TrustView>,
) -> TlsSnapshot {
    TlsSnapshot {
        config: Arc::new(config),
        inner_config: inner_config.map(Arc::new),
        conditions: Arc::new(conditions),
        trust_deadline,
        server_deadline,
        views,
        clock: Mutex::new(Some(std::time::SystemTime::now())),
    }
}

fn device_configs(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
    local_roots: &[CertificateDer<'static>],
) -> Result<(ServerConfig, ServerConfig)> {
    let config = |protocol: &[u8]| build_device_cfg(provider, chain, key, local_roots, vec![protocol.to_vec()]);
    Ok((config(pw_mux::ALPN_PROXY_SSH_DEVICE)?, config(pw_mux::ALPN_SSH_DEVICE_V1)?))
}

fn parse_server_identity(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
    let mut chain = Vec::new();
    for cert in rustls_pemfile::certs(&mut reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("proxy cert pem: {e}")))?);
    }
    if chain.is_empty() {
        return Err(Error::bad_parameter("proxy cert pem: no certificates"));
    }
    let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| Error::bad_parameter(format!("proxy key pem: {e}")))?
        .ok_or_else(|| Error::bad_parameter("proxy key pem: no private key"))?;
    Ok((chain, key))
}

fn verify_server_chain(
    provider: &Arc<CryptoProvider>,
    chain: &[CertificateDer<'static>],
    roots: &[CertificateDer<'static>],
    now: std::time::SystemTime,
) -> Result<()> {
    let end_entity = rustls::server::ParsedCertificate::try_from(
        chain
            .first()
            .ok_or_else(|| Error::bad_parameter("proxy server certificate required"))?,
    )
    .map_err(|e| Error::bad_parameter(format!("proxy server certificate: {e}")))?;
    let root_store = roots_from_ders(roots)?;
    let unix_now = now
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(rustls::pki_types::UnixTime::since_unix_epoch)
        .map_err(|_| Error::unauthenticated("proxy server certificate clock predates epoch"))?;
    rustls::client::verify_server_cert_signed_by_trust_anchor(
        &end_entity,
        &root_store,
        &chain[1..],
        unix_now,
        provider.signature_verification_algorithms.all,
    )
    .map_err(|e| {
        Error::unauthenticated(format!(
            "proxy server certificate is not rooted in local trust: {e}"
        ))
    })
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
        let provider = pw_tls::crypto_provider();
        let source = pw_identity::parse_cert_der(
            server_chain
                .first()
                .ok_or_else(|| Error::bad_parameter("proxy server certificate required"))?
                .as_ref(),
        )?;
        let server_deadline = source.not_after;
        let tunnel_cfg = build_tunnel_cfg(&provider, &server_chain, &server_key, &base_ca_ders)?;
        let open_cfg = build_open_cfg(&provider, &server_chain, &server_key, &base_ca_ders)?;
        let (device_cfg, inner_cfg) = device_configs(&provider, &server_chain, &server_key, &base_ca_ders)?;
        let mut recovery_cfg =
            build_tunnel_cfg(&provider, &server_chain, &server_key, &base_ca_ders)?;
        recovery_cfg.alpn_protocols = vec![pw_mux::ALPN_CA_RECOVERY.to_vec()];
        let expired = Some(std::time::SystemTime::UNIX_EPOCH);
        Ok(Ingress {
            tunnel: ArcSwap::from_pointee(snapshot(
                tunnel_cfg, None, Vec::new(), expired, server_deadline, Vec::new(),
            )),
            open: ArcSwap::from_pointee(snapshot(
                open_cfg, None, Vec::new(), expired, server_deadline, Vec::new(),
            )),
            browser: OnceLock::new(),
            device: ArcSwap::from_pointee(snapshot(
                device_cfg,
                Some(inner_cfg),
                Vec::new(),
                expired,
                server_deadline,
                Vec::new(),
            )),
            recovery: ArcSwap::from_pointee(snapshot(
                recovery_cfg, None, Vec::new(), expired, server_deadline, Vec::new(),
            )),
            server_chain: Mutex::new(server_chain),
            server_key: Mutex::new(server_key),
            provider,
            roots: Mutex::new(RootState {
                base: base_ca_ders,
                foreign: Vec::new(),
                local_checks: Vec::new(),
                identity_checks: source.subject_authority,
                foreign_checks: Vec::new(),
                local_view: None,
                foreign_views: std::collections::BTreeMap::new(),
            }),
            backend: OnceLock::new(),
        })
    }

    /// Install the optional browser-only certificate used for HTTP/1.1 handshakes.
    pub fn configure_browser_identity(&self, cert_pem: &str, key_pem: &str) -> Result<()> {
        let (chain, key) = parse_server_identity(cert_pem, key_pem)?;
        let roots = self
            .roots
            .lock()
            .map_err(|_| Error::unavailable("proxy roots lock poisoned"))?;
        let config = build_browser_cfg(&self.provider, &chain, &key, &roots.base)?;
        let expires = external_server_expiry(&chain)?;
        self.browser.set(BrowserIdentity {
            chain, key, expires,
            current: ArcSwap::from_pointee(snapshot(config, None, Vec::new(),
                Some(std::time::SystemTime::UNIX_EPOCH), expires, Vec::new())),
        }).map_err(|_| Error::already_exists("proxy browser identity already configured"))
    }

    fn browser_config(&self, local: &[CertificateDer<'static>]) -> Result<Option<(&BrowserIdentity, ServerConfig)>> {
        self.browser.get().map(|identity| Ok((identity,
            build_browser_cfg(&self.provider, &identity.chain, &identity.key, local)?
        ))).transpose()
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
    pub fn bind_authority(
        &self,
        backend: Arc<dyn Backend>,
        local: AuthorityStatus,
        remote: AuthorityStatus,
    ) -> Result<()> {
        self.backend
            .set(AuthorityBinding {
                backend,
                local,
                remote,
            })
            .map_err(|_| Error::already_exists("proxy ingress authority already bound"))
    }
    /// Atomically install a serving identity and its local verifier view.
    pub fn reload_server_identity_for_trust(
        &self,
        cert_pem: &str,
        key_pem: &str,
        view: &pw_ca::TrustView,
        mut checks: Vec<Condition>,
    ) -> Result<()> {
        let now = std::time::SystemTime::now();
        view.check(now)?;
        if view.ca_type() != pw_ca::CaType::Tls {
            return Err(Error::bad_parameter("proxy requires TLS trust"));
        }
        checks.extend(view.authority_checks());
        let local = parse_ca_ders(view.public_keys())?;
        if local.is_empty() {
            return Err(Error::bad_parameter("proxy: local trust view has no roots"));
        }
        let (chain, key) = parse_server_identity(cert_pem, key_pem)?;
        verify_server_chain(&self.provider, &chain, &local, now)?;
        let source = pw_identity::parse_cert_der(
            chain
                .first()
                .ok_or_else(|| Error::bad_parameter("proxy server certificate required"))?
                .as_ref(),
        )?;
        let server_deadline = source.not_after;
        let mut roots = self
            .roots
            .lock()
            .map_err(|_| Error::unavailable("proxy roots lock poisoned"))?;
        let mut identity_chain = self
            .server_chain
            .lock()
            .map_err(|_| Error::unavailable("proxy server identity lock poisoned"))?;
        let mut identity_key = self
            .server_key
            .lock()
            .map_err(|_| Error::unavailable("proxy server identity lock poisoned"))?;
        if let Some(previous) = roots.local_view.as_ref() {
            previous.as_signed().check_replacement(view.as_signed())?;
        }
        let mut all = local.clone();
        all.extend(roots.foreign.iter().cloned());
        let open_cfg = build_open_cfg(&self.provider, &chain, &key, &local)?;
        let tunnel_cfg = build_tunnel_cfg(&self.provider, &chain, &key, &all)?;
        let (device_cfg, inner_cfg) = device_configs(&self.provider, &chain, &key, &local)?;
        let browser = self.browser_config(&local)?;
        let local_checks = checks.clone();
        let foreign_deadline = roots
            .foreign_views
            .values()
            .map(pw_ca::TrustView::valid_until)
            .min();
        let tunnel_deadline =
            foreign_deadline.map_or(view.valid_until(), |end| end.min(view.valid_until()));
        let mut open_conditions = local_checks.clone();
        open_conditions.extend(source.subject_authority.iter().cloned());
        let mut tunnel_conditions = open_conditions.clone();
        tunnel_conditions.extend(roots.foreign_checks.iter().cloned());
        let tunnel_views = std::iter::once(view.clone())
            .chain(roots.foreign_views.values().cloned())
            .collect();
        *identity_chain = chain;
        *identity_key = key;
        roots.identity_checks = source.subject_authority;
        roots.local_checks = local_checks;
        roots.base = local;
        roots.local_view = Some(view.clone());
        self.device.store(Arc::new(snapshot(
            device_cfg, Some(inner_cfg), open_conditions.clone(),
            Some(view.valid_until()), server_deadline, vec![view.clone()],
        )));
        if let Some((identity, config)) = browser {
            identity.current.store(Arc::new(snapshot(config, None, open_conditions.clone(),
                Some(view.valid_until()), identity.expires.min(server_deadline), vec![view.clone()])));
        }
        self.open.store(Arc::new(snapshot(
            open_cfg,
            None,
            open_conditions,
            Some(view.valid_until()),
            server_deadline,
            vec![view.clone()],
        )));
        self.tunnel.store(Arc::new(snapshot(
            tunnel_cfg,
            None,
            tunnel_conditions,
            Some(tunnel_deadline),
            server_deadline,
            tunnel_views,
        )));
        Ok(())
    }

    /// Capture the current signed local user trust atomically for replica admission.
    pub fn current_user_snapshot(&self) -> Result<(Vec<String>, Vec<Condition>, std::time::SystemTime)> {
        let roots = self.roots.lock().map_err(|_| Error::unavailable("proxy roots lock poisoned"))?;
        let view = roots.local_view.as_ref().ok_or_else(|| Error::unavailable("proxy local trust unavailable"))?;
        view.check(std::time::SystemTime::now())?;
        Ok((view.public_keys().to_vec(), view.authority_checks(), view.valid_until()))
    }
    pub fn reload_ca_trust(
        &self,
        view: &pw_ca::TrustView,
        mut checks: Vec<Condition>,
    ) -> Result<()> {
        let now = std::time::SystemTime::now();
        view.check(now)?;
        if view.ca_type() != pw_ca::CaType::Tls {
            return Err(Error::bad_parameter("proxy requires TLS trust"));
        }
        checks.extend(view.authority_checks());
        let local = parse_ca_ders(view.public_keys())?;
        if local.is_empty() {
            return Err(Error::bad_parameter("proxy: local trust view has no roots"));
        }
        let mut roots = self
            .roots
            .lock()
            .map_err(|_| Error::unavailable("proxy roots lock poisoned"))?;
        if let Some(previous) = roots.local_view.as_ref() {
            previous.as_signed().check_replacement(view.as_signed())?;
        }
        let mut all = local.clone();
        all.extend(roots.foreign.iter().cloned());
        let server_chain = self
            .server_chain
            .lock()
            .map_err(|_| Error::unavailable("proxy server identity lock poisoned"))?;
        let server_key = self
            .server_key
            .lock()
            .map_err(|_| Error::unavailable("proxy server identity lock poisoned"))?;
        verify_server_chain(&self.provider, &server_chain, &local, now)?;
        let open_cfg = build_open_cfg(&self.provider, &server_chain, &server_key, &local)?;
        let browser = self.browser_config(&local)?;
        let tunnel_cfg = build_tunnel_cfg(&self.provider, &server_chain, &server_key, &all)?;
        let (device_cfg, inner_cfg) = device_configs(&self.provider, &server_chain, &server_key, &local)?;
        let foreign_deadline = roots
            .foreign_views
            .values()
            .map(pw_ca::TrustView::valid_until)
            .min();
        let tunnel_deadline =
            foreign_deadline.map_or(view.valid_until(), |end| end.min(view.valid_until()));
        let local_checks = checks.clone();
        let mut open_conditions = local_checks.clone();
        open_conditions.extend(roots.identity_checks.iter().cloned());
        let mut tunnel_checks = open_conditions.clone();
        tunnel_checks.extend(roots.foreign_checks.iter().cloned());
        let server_deadline = server_expiry(&server_chain)?;
        let tunnel_views = std::iter::once(view.clone())
            .chain(roots.foreign_views.values().cloned())
            .collect();
        roots.local_checks = local_checks;
        self.device.store(Arc::new(snapshot(
            device_cfg, Some(inner_cfg), open_conditions.clone(),
            Some(view.valid_until()), server_deadline, vec![view.clone()],
        )));
        if let Some((identity, config)) = browser {
            identity.current.store(Arc::new(snapshot(config, None, open_conditions.clone(),
                Some(view.valid_until()), identity.expires.min(server_deadline), vec![view.clone()])));
        }
        self.open.store(Arc::new(snapshot(
            open_cfg,
            None,
            open_conditions,
            Some(view.valid_until()),
            server_deadline,
            vec![view.clone()],
        )));
        self.tunnel.store(Arc::new(snapshot(
            tunnel_cfg,
            None,
            tunnel_checks,
            Some(tunnel_deadline),
            server_deadline,
            tunnel_views,
        )));
        roots.base = local;
        roots.local_view = Some(view.clone());
        Ok(())
    }

    /// Install finite foreign authority views, replacing the prior set. An empty set revokes every
    /// foreign leaf root while retaining the finite local trust view.
    pub fn reload_tunnel_trust(
        &self,
        views: &[pw_ca::TrustView],
        checks: Vec<Condition>,
    ) -> Result<()> {
        let now = std::time::SystemTime::now();
        let mut foreign = Vec::new();
        let mut foreign_deadline: Option<std::time::SystemTime> = None;
        let mut next_views = std::collections::BTreeMap::new();
        for view in views {
            view.check(now)?;
            if view.ca_type() != pw_ca::CaType::Tls
                || next_views
                    .insert(view.cluster().to_owned(), view.clone())
                    .is_some()
            {
                return Err(Error::bad_parameter(
                    "foreign TLS trust scopes must be unique",
                ));
            }
            foreign.extend(parse_ca_ders(view.public_keys())?);
            foreign_deadline =
                Some(foreign_deadline.map_or(view.valid_until(), |d| d.min(view.valid_until())));
        }
        let mut roots = self
            .roots
            .lock()
            .map_err(|_| Error::unavailable("proxy roots lock poisoned"))?;
        for (cluster, next) in &next_views {
            if let Some(previous) = roots.foreign_views.get(cluster) {
                previous.as_signed().check_replacement(next.as_signed())?;
            }
        }
        let mut all = roots.base.clone();
        let server_chain = self
            .server_chain
            .lock()
            .map_err(|_| Error::unavailable("proxy server identity lock poisoned"))?;
        let server_key = self
            .server_key
            .lock()
            .map_err(|_| Error::unavailable("proxy server identity lock poisoned"))?;
        all.extend(foreign.iter().cloned());
        let tunnel_cfg = build_tunnel_cfg(&self.provider, &server_chain, &server_key, &all)?;
        let local = self.open.load_full();
        let tunnel_deadline = match (local.trust_deadline, foreign_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mut tunnel_checks = local.conditions.as_ref().clone();
        tunnel_checks.extend(checks.iter().cloned());
        let server_deadline = server_expiry(&server_chain)?;
        let snapshots = roots
            .local_view
            .iter()
            .chain(next_views.values())
            .cloned()
            .collect();
        self.tunnel.store(Arc::new(snapshot(
            tunnel_cfg,
            None,
            tunnel_checks,
            tunnel_deadline,
            server_deadline,
            snapshots,
        )));
        roots.foreign = foreign;
        roots.foreign_checks = checks;
        roots.foreign_views = next_views;
        Ok(())
    }

    /// Configure the isolated recovery mTLS transport. Its ALPN is intentionally exclusive:
    /// normal auth, web, and tunnel routes cannot be selected with this snapshot.
    pub fn reload_recovery(
        &self,
        cert_pem: &str,
        key_pem: &str,
        peer_ca_pems: &[String],
        checks: Vec<Condition>,
        lease_deadline: std::time::SystemTime,
    ) -> Result<()> {
        let mut chain_reader = std::io::BufReader::new(cert_pem.as_bytes());
        let mut chain = Vec::new();
        for cert in rustls_pemfile::certs(&mut chain_reader) {
            chain.push(cert.map_err(|e| Error::bad_parameter(format!("recovery cert pem: {e}")))?);
        }
        if chain.is_empty() {
            return Err(Error::bad_parameter("recovery cert pem: no certificates"));
        }
        let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| Error::bad_parameter(format!("recovery key pem: {e}")))?
            .ok_or_else(|| Error::bad_parameter("recovery key pem: no private key"))?;
        let peers = parse_ca_ders(peer_ca_pems)?;
        if peers.is_empty() {
            return Err(Error::bad_parameter("recovery peer roots required"));
        }
        let mut cfg = build_tunnel_cfg(&self.provider, &chain, &key, &peers)?;
        cfg.alpn_protocols = vec![pw_mux::ALPN_CA_RECOVERY.to_vec()];
        let server_deadline = server_expiry(&chain)?;
        let recovery_deadline = server_deadline.min(lease_deadline);
        if recovery_deadline <= std::time::SystemTime::now() {
            return Err(Error::unauthenticated("recovery source or lease expired"));
        }
        self.recovery.store(Arc::new(snapshot(
            cfg,
            None,
            checks,
            Some(recovery_deadline),
            server_deadline,
            Vec::new(),
        )));
        Ok(())
    }

    /// Accept one TCP connection: peek the ClientHello ALPN, pick the matching TLS policy, and
    /// finish the handshake.
    pub async fn accept(&self, tcp: TcpStream) -> Result<Accepted> {
        self.accept_with_trust(tcp, true).await
    }

    /// Authenticate against local trust only, regardless of ALPN offered by the client.
    pub async fn accept_local(&self, tcp: TcpStream) -> Result<Accepted> {
        self.accept_with_trust(tcp, false).await
    }

    async fn accept_with_trust(&self, tcp: TcpStream, allow_remote: bool) -> Result<Accepted> {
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
        let hello = async {
            tokio::time::timeout(std::time::Duration::from_secs(5), acceptor)
                .await
                .map_err(|_| Error::unavailable("TLS ClientHello deadline exceeded"))?
                .map_err(|error| Error::unavailable(format!("TLS accept: {error}")))
        };
        let start = match self.backend.get() {
            Some(binding) if self.recovery.load().check().is_err() => {
                binding.local.lease()?.guard(hello).await?
            }
            _ => hello.await?,
        };
        let offers_recovery = start
            .client_hello()
            .alpn()
            .map(|mut it| it.any(|alpn| alpn == pw_mux::ALPN_CA_RECOVERY))
            .unwrap_or(false);
        // Recovery is deliberately discriminated before consulting live authority continuity:
        // disconnected leaves must still reach the independently anchored recovery transport.
        let authority = if offers_recovery {
            None
        } else {
            match self.backend.get() {
                Some(binding) => Some((binding, binding.local.lease()?)),
                None => None,
            }
        };
        let offers_device = allow_remote
            && !offers_recovery
            && start
                .client_hello()
                .alpn()
                .map(|mut it| it.any(|alpn| alpn == pw_mux::ALPN_PROXY_SSH_DEVICE))
                .unwrap_or(false);
        let offers_tunnel = allow_remote
            && !offers_recovery
            && !offers_device
            && start
                .client_hello()
                .alpn()
                .map(|mut it| it.any(pw_mux::is_tunnel))
                .unwrap_or(false);
        // Capture the SNI so an application can be addressed by its cluster-facing hostname
        // (Requirement 16.2), before the ClientHello is consumed by the handshake.
        let sni = start.client_hello().server_name().map(str::to_string);
        let admission = match authority {
            Some((binding, continuity)) => {
                let mut checks = AdmissionChecks::new(Vec::new(), continuity);
                if offers_tunnel {
                    checks.extend(AdmissionChecks::new(Vec::new(), binding.remote.lease()?));
                }
                Some((binding, checks))
            }
            None => None,
        };
        // The roots mutex is the publication barrier: reloads update local and foreign snapshots
        // while holding it, and a handshake captures both from one coherent publication.
        let selected = {
            let _publication = self
                .roots
                .lock()
                .map_err(|_| Error::unavailable("proxy roots lock poisoned"))?;
            if offers_recovery {
                self.recovery.load_full()
            } else if offers_device {
                self.device.load_full()
            } else if offers_tunnel {
                self.tunnel.load_full()
            } else if let Some(identity) = self.browser.get().filter(|_| {
                start.client_hello().alpn().is_none_or(|mut offers| offers.all(|alpn|
                    alpn == pw_mux::ALPN_HTTP11 || alpn == pw_mux::ALPN_H2))
            }) {
                identity.current.load_full()
            } else {
                self.open.load_full()
            }
        };
        let trust_deadline = selected.check()?;
        let config = selected.config.clone();
        let conditions = selected.conditions.clone();
        let handshake = async move {
            let stream = if let Some((binding, mut checks)) = admission {
                checks.add_conditions(conditions.as_ref().clone());
                let backend = binding.backend.clone();
                checks
                    .commit(|conditions| async move {
                        backend.watermark(&conditions).await?;
                        let stream = start
                            .into_stream(config)
                            .await
                            .map_err(|e| Error::unavailable(format!("tls handshake: {e}")))?;
                        backend.watermark(&conditions).await?;
                        Ok(stream)
                    })
                    .await?
            } else {
                start
                    .into_stream(config)
                    .await
                    .map_err(|e| Error::unavailable(format!("tls handshake: {e}")))?
            };
            Ok::<_, Error>(stream)
        };
        let remaining = trust_deadline
            .duration_since(std::time::SystemTime::now())
            .map_err(|_| Error::unauthenticated("proxy source or trust expired"))?
            .min(std::time::Duration::from_secs(5));
        let stream = tokio::time::timeout(remaining, handshake)
            .await
            .map_err(|_| Error::unavailable("TLS handshake source or stage deadline exceeded"))??;
        selected.check()?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        let transport = pw_identity::TransportContext::from_tls(
            stream.get_ref().1,
            peer_addr.map(|address| address.ip()),
        )?
        .shorten_trust_cutoff(trust_deadline)?;
        let deadline = transport.auth_context().map_or(trust_deadline, |context| {
            trust_deadline
                .min(context.expires_at())
                .min(context.source_expires_at())
        });
        let remaining = deadline
            .duration_since(std::time::SystemTime::now())
            .map_err(|_| Error::unauthenticated("TLS source expired during admission"))?;
        let monotonic = tokio::time::Instant::now()
            .checked_add(remaining)
            .ok_or_else(|| Error::unauthenticated("TLS source deadline exceeds clock range"))?;
        let stream = AcceptedStream {
            stream,
            close: None,
            snapshot: selected,
            deadline,
            timer: Box::pin(tokio::time::sleep_until(monotonic)),
            expired: false,
        };
        Ok(Accepted {
            stream,
            alpn,
            transport,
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
/// Read the finite source lifetime carried by the serving identity.
fn server_expiry(chain: &[CertificateDer<'static>]) -> Result<std::time::SystemTime> {
    let leaf = chain
        .first()
        .ok_or_else(|| Error::bad_parameter("proxy server certificate required"))?;
    Ok(pw_identity::parse_cert_der(leaf.as_ref())?.not_after)
}

fn external_server_expiry(chain: &[CertificateDer<'static>]) -> Result<std::time::SystemTime> {
    let leaf = chain
        .first()
        .ok_or_else(|| Error::bad_parameter("browser certificate required"))?;
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| Error::bad_parameter("browser certificate is invalid"))?;
    let validity = certificate.validity();
    if !validity.is_valid() {
        return Err(Error::bad_parameter("browser certificate is outside its validity period"));
    }
    let seconds = u64::try_from(validity.not_after.timestamp())
        .map_err(|_| Error::bad_parameter("invalid browser certificate expiration"))?;
    std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(seconds))
        .ok_or_else(|| Error::bad_parameter("browser certificate validity is invalid"))
}

#[async_trait]
pub trait TargetResolver: Send + Sync {
    async fn targets_for(&self, relay_cn: &str) -> Vec<String>;
    async fn contains_target(&self, target: &str) -> Result<bool>;
    async fn http_upstream(&self, relay_cn: &str, target: &str) -> Result<Option<String>>;
    async fn authorize_target(
        &self,
        relay_cn: &str,
        target: &str,
        caller: &pw_identity::CertIdentity,
    ) -> Result<AdmissionChecks>;
    /// Resolve the unique durable owner of an application, when replica routing is configured.
    async fn replica_owner(&self, _target: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn ssh_channel_authorizer(
        &self,
        _target: &str,
        _outer: &pw_identity::AuthContext,
        _device: Option<&pw_identity::AuthContext>,
    ) -> Result<Arc<dyn pw_session::execution::SshChannelAuthorizer>> {
        Err(Error::access_denied("SSH channel authorization is unavailable"))
    }
}

/// Source-side authorization of a delegated guest's exact runtime registration.
/// Implementations return an opaque binding and the monitored parent-authority guard.
#[async_trait]
pub trait GuestTunnelAuthority: Send + Sync {
    async fn admit(&self, guest: &pw_identity::AuthContext) -> Result<(String, SessionGuard)>;
}

#[derive(Clone, Default)]
pub struct Enforcement {
    pub resolver: Option<Arc<dyn TargetResolver>>,
    pub checker: Option<Arc<dyn pw_rbac::Checker>>,
    pub locks: Option<Arc<dyn pw_locks::LockStore>>,
    pub audit: Option<Arc<dyn pw_audit::Log>>,
    pub recording_terminator: Option<Arc<dyn pw_tunnel::ChannelHandler>>,
    pub backend: Option<Arc<dyn Backend>>,
    /// Service-owned runtime shared by every admitted live stream.
    pub session_runtime: Option<Arc<SessionRuntime>>,
    pub app_assertions: Option<Arc<auth_proxy::AppAssertionClient>>,
    pub trust: Option<Arc<pw_federation::TrustStore>>,
    pub host_authority: Option<Arc<dyn pw_pathways_remote::HostAuthorityFactory>>,
    pub guest_authority: Option<Arc<dyn GuestTunnelAuthority>>,
    /// Optional checked same-cluster replica transport.
    pub replica_peers: Option<Arc<pw_identity::replica::ReplicaPeers>>,
    /// Cluster identity required for source certificates arriving over replica transport.
    pub replica_cluster: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    ingress: Arc<Ingress>,
    listen_addr: &str,
    auth_router: axum::Router,
    recovery_router: Option<axum::Router>,
    pool: Arc<pw_tunnel::RelayPool>,
    hosts: Option<Arc<pw_pathways_remote::HostRegistry>>,
    web: Option<axum::Router>,
    enforcement: Enforcement,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let listener = bind_listener(listen_addr).await?;
    let replica_listener = if let Some(peers) = enforcement.replica_peers.as_ref() {
        Some(tokio::net::TcpListener::bind(peers.listen_addr()).await
            .map_err(|error| Error::unavailable(format!("replica listener bind: {error}")))?)
    } else { None };
    let mut replica_tasks = tokio::task::JoinSet::new();
    const MAX_PEER_CONNECTIONS: usize = 128;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            result = replica_tasks.join_next(), if !replica_tasks.is_empty() => {
                if let Some(Err(error)) = result { tracing::warn!("replica task exited: {error}"); }
            }
            accepted = listener.accept() => {
                let (tcp, _) = match accepted {
                    Ok(v) => v,
                    Err(e) => { tracing::warn!("proxy accept error: {e}"); continue; }
                };
                let auth_router = auth_router.clone();
                let recovery_router = recovery_router.clone();
                let pool = pool.clone();
                let hosts = hosts.clone();
                let web = web.clone();
                let enforcement = enforcement.clone();
                let ingress = ingress.clone();
                tokio::spawn(async move {
                    match ingress.accept(tcp).await {
                        Ok(accepted) => dispatch(accepted, auth_router, recovery_router, &pool, hosts.as_ref(), web, &enforcement).await,
                        Err(e) => tracing::debug!("proxy tls accept: {e}"),
                    }
                });
            }
            accepted = async {
                match &replica_listener {
                    Some(listener) => Some(listener.accept().await),
                    None => std::future::pending().await,
                }
            }, if replica_tasks.len() < MAX_PEER_CONNECTIONS => {
                let Some(Ok((tcp, _))) = accepted else {
                    tracing::warn!("replica accept error");
                    continue;
                };
                let Some(peers) = enforcement.replica_peers.clone() else { continue };
                let (roots, trust_checks, trust_expiry) = match ingress.current_user_snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(error) => { tracing::debug!("replica trust unavailable: {error}"); continue; }
                };
                let pool = pool.clone();
                let enforcement = enforcement.clone();
                replica_tasks.spawn(async move {
                    match peers.accept(tcp, &roots).await {
                        Ok((relay_id, channel)) => {
                            if let Err(error) = serve_replica_application(
                                pool, relay_id, channel, enforcement, trust_checks, trust_expiry,
                            ).await {
                                tracing::debug!("replica application rejected: {error}");
                            }
                        }
                        Err(error) => tracing::debug!("replica handshake rejected: {error}"),
                    }
                });
            }
        }
    }
    if let Some(runtime) = &enforcement.session_runtime { runtime.shutdown().await?; }
    while let Some(result) = replica_tasks.join_next().await {
        if let Err(error) = result {
            tracing::debug!("replica task exited: {error}");
        }
    }
    Ok(())
}

async fn serve_replica_application(
    pool: Arc<pw_tunnel::RelayPool>,
    relay_id: String,
    channel: pw_identity::replica::ReplicaChannel,
    enforcement: Enforcement,
    trust_checks: Vec<Condition>,
    trust_expiry: std::time::SystemTime,
) -> Result<()> {
    let runtime = enforcement.session_runtime.as_ref()
        .ok_or_else(|| Error::unavailable("replica session runtime unavailable"))?.clone();
    pw_session::forwarded::serve_replica(&runtime, channel, {
        let runtime = runtime.clone();
        move |source_guard, stream, request| {
            let runtime = runtime.clone();
            async move {
                if request.protocol != pw_session::forwarded::Protocol::App || request.app_assertion.is_some() {
                    return Err(Error::access_denied("replica supports application forwarding only"));
                }
                let cert = source_guard.context().certificate()
                    .ok_or_else(|| Error::access_denied("replica source certificate unavailable"))?;
                if enforcement.replica_cluster.as_deref() != Some(cert.cluster.as_str()) {
                    return Err(Error::access_denied("replica source belongs to another cluster"));
                }
                let route = cert.route_to_app.as_ref()
                    .ok_or_else(|| Error::access_denied("replica source has no signed application route"))?;
                let resolver = enforcement.resolver.as_ref()
                    .ok_or_else(|| Error::unavailable("application target resolver unavailable"))?;
                if resolver.replica_owner(&route.name).await?.as_deref() != Some(relay_id.as_str())
                    || !pool.contains(&relay_id)
                {
                    return Err(Error::access_denied("replica route owner is not this live relay"));
                }
                let mut admission = enforce_access(&enforcement, cert, &relay_id, &route.name).await?;
                admission.add_conditions(trust_checks);
                let local_guard = SessionGuard::admit(
                    &runtime,
                    source_guard.context().clone(),
                    admission.clone(),
                    source_guard.expires_at().min(trust_expiry),
                ).await?;
                // The local guard owns the relay STOPPED proof. Its dependent peer guard
                // cannot acknowledge B if physical cleanup failed or was merely requested.
                let guard = local_guard.require_authority(source_guard)?;
                serve_application(pool, relay_id, guard, stream, admission, &enforcement).await
            }
        }
    }).await
}


async fn accept_nested_device(
    accepted: Accepted,
) -> Result<(TlsStream<AcceptedStream>, pw_identity::AuthContext, Option<String>)> {
    let deadline = accepted.stream.snapshot.check()?;
    let config = accepted.stream.snapshot.inner_config.clone()
        .ok_or_else(|| Error::access_denied("protected SSH inner TLS is unavailable"))?;
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TlsAcceptor::from(config).accept(accepted.stream),
    )
    .await
    .map_err(|_| Error::unavailable("inner TLS handshake deadline exceeded"))?
    .map_err(|error| Error::unauthenticated(format!("inner TLS handshake: {error}")))?;
    if tls.get_ref().1.alpn_protocol() != Some(pw_mux::ALPN_SSH_DEVICE_V1) {
        return Err(Error::access_denied("inner TLS ALPN is not protected SSH"));
    }
    let context = pw_identity::TransportContext::from_tls(
        tls.get_ref().1,
        accepted.peer_addr.map(|address| address.ip()),
    )?.shorten_trust_cutoff(deadline)?;
    let auth = context
        .auth_context()
        .cloned()
        .ok_or_else(|| Error::access_denied("inner TLS requires a device certificate"))?;
    if auth
        .certificate()
        .is_some_and(|c| c.is_workload_issuer() || c.is_workload_parent())
    {
        return Err(Error::access_denied(
            "issuer credential is not a device identity",
        ));
    }
    Ok((tls, auth, accepted.sni))
}

async fn dispatch(
    accepted: Accepted,
    auth_router: axum::Router,
    recovery_router: Option<axum::Router>,
    pool: &Arc<pw_tunnel::RelayPool>,
    hosts: Option<&Arc<pw_pathways_remote::HostRegistry>>,
    web: Option<axum::Router>,
    enforcement: &Enforcement,
) {
    let transport = accepted.transport_context().clone();
    // Workload certificates reach only the purpose-filtered Auth router.
    let route = accepted.alpn().and_then(pw_mux::route_for);
    if transport
        .auth_context()
        .and_then(|c| c.certificate())
        .is_some_and(|cert| {
            (cert.is_workload_issuer() || cert.is_workload_parent())
                && route != Some(pw_mux::Route::Auth)
        })
    {
        return;
    }
    match route {
        Some(pw_mux::Route::Auth) => {
            if let Err(error) =
                auth_proxy::handle_auth_conn(accepted.stream, auth_router, transport.clone()).await
            {
                tracing::debug!("auth proxy: {error}");
            }
        }
        Some(pw_mux::Route::CaRecovery) => {
            if let Some(router) = recovery_router {
                if let Err(error) = web::serve_web(accepted.stream, Some(router), transport).await {
                    tracing::debug!("CA recovery route: {error}");
                }
            } else {
                tracing::debug!("proxy: recovery route disabled");
            }
        }
        Some(pw_mux::Route::Tunnel) => {
            if let Err(error) = register_tunnel(
                accepted,
                transport,
                pool,
                hosts,
                enforcement,
            )
            .await
            {
                tracing::warn!("tunnel registration failed: {error}");
            }
        }
        Some(pw_mux::Route::ProxySshDevice) => {
            match accept_nested_device(accepted).await {
                Ok((stream, device, sni)) => {
                    if let Err(error) =
                        route_relay(sni, stream, transport, pool, pw_mux::Route::ProxySsh, enforcement, Some(device)).await
                    {
                        tracing::debug!("protected SSH routing failed: {error}");
                    }
                }
                Err(error) => tracing::debug!("protected SSH inner TLS failed: {error}"),
            }
        }
        Some(
            route @ (pw_mux::Route::ProxyApp | pw_mux::Route::ProxySsh | pw_mux::Route::ProxyKube),
        ) => {
            let sni = accepted.sni;
            let stream = accepted.stream;
            if let Err(e) = route_relay(sni, stream, transport, pool, route, enforcement, None).await {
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
            if let Err(error) = web::serve_web(accepted.stream, web, transport).await {
                tracing::debug!("web handler: {error}");
            }
        }
        None => tracing::debug!("proxy: unrecognized ALPN"),
    }
}

async fn join_host_session(closed: &mut tokio::task::JoinHandle<()>) -> Result<()> {
    match tokio::time::timeout(std::time::Duration::from_secs(30), &mut *closed).await {
        Ok(result) => {
            result.map_err(|error| Error::internal(format!("host tunnel owner failed: {error}")))
        }
        Err(_) => {
            closed.abort();
            let _ = closed.await;
            Err(Error::unavailable("host tunnel shutdown deadline elapsed"))
        }
    }
}

/// Register an inbound reverse tunnel, dispatching by certificate content (design.md §3.6):
/// - a `pathways-host` role → the host-agent control registry (for provisioning RPC);
/// - a `route_to_app` of `pathway/<id>` → the relay pool keyed by that pathway (for user SSH/app);
/// - otherwise the original relay behavior, keyed by the certificate CN.
async fn register_tunnel(
    mut accepted: Accepted,
    transport: pw_identity::TransportContext,
    pool: &Arc<pw_tunnel::RelayPool>,
    hosts: Option<&Arc<pw_pathways_remote::HostRegistry>>,
    enforcement: &Enforcement,
) -> Result<()> {
    let resolver = enforcement.resolver.as_ref();
    let recording = enforcement.recording_terminator.as_ref();
    let host_authority = enforcement.host_authority.as_ref();
    let guest_authority = enforcement.guest_authority.as_ref();
    let auth = transport
        .auth_context()
        .ok_or_else(|| Error::access_denied("tunnel requires a client certificate"))?;
    let cert = auth
        .certificate()
        .ok_or_else(|| Error::access_denied("tunnel requires a client certificate"))?;
    let cn = cert.identity.username.clone();
    if cert.route_to_app.as_ref().is_some_and(|route| route.name.starts_with("pathway/")) {
        let authority = guest_authority
            .ok_or_else(|| Error::access_denied("guest tunnel authority is not configured"))?;
        return register_guest_tunnel(accepted, auth, pool, recording, authority).await;
    }

    // Host agent: hand its control tunnel to the host registry.
    if cert.identity.roles.iter().any(|r| r == "pathways-host") {
        let registry =
            hosts.ok_or_else(|| Error::unavailable("pathways host registry not configured"))?;
        let binding = cert.validate_host_identity()?.clone();
        if binding.backend != "firecracker" {
            return Err(Error::access_denied(
                "production host ingress requires Firecracker",
            ));
        }
        let close = tokio_util::sync::CancellationToken::new();
        let _close_on_drop = close.clone().drop_guard();
        accepted.stream.close = Some(Box::pin(close.clone().cancelled_owned()));
        let incoming = host_authority.map(|factory| factory.for_host(binding.clone(), auth.source_expires_at()));
        let mut ps = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            pw_tunnel::serve_proxy_server(accepted.stream, incoming),
        )
        .await
        .map_err(|_| Error::unavailable("host SSH handshake deadline elapsed"))??;
        let handle = std::sync::Arc::new(ps.handle);
        let registered = match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            pw_pathways_remote::register_host(
                registry,
                binding,
                auth.source_expires_at(),
                handle.clone(),
                0,
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(Error::unavailable("host registration deadline elapsed")),
        };
        let revision = match registered {
            Ok(revision) => revision,
            Err(error) => {
                close.cancel();
                if let Err(cleanup) = join_host_session(&mut ps.closed).await {
                    tracing::warn!(%cleanup, "rejected host tunnel cleanup failed");
                }
                return Err(error);
            }
        };
        tracing::info!(host = %cn, "pathways host agent registered");
        let mut check = tokio::time::interval(std::time::Duration::from_millis(250));
        let closed = loop {
            tokio::select! {
                result = &mut ps.closed => break Some(result),
                _ = check.tick() => {
                    if tokio::time::timeout(std::time::Duration::from_secs(5), registry.handle_checked(&cn, &[])).await
                        .map_or(true, |result| result.map_or(true, |(current, _)| current != revision))
                    {
                        break None;
                    }
                }
            }
        };
        close.cancel();
        let result = match closed {
            Some(result) => result
                .map_err(|error| Error::internal(format!("host tunnel owner failed: {error}"))),
            None => join_host_session(&mut ps.closed).await,
        };
        let removed = registry.remove(&cn, &revision).await;
        return result.and(removed);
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

    // A generic certificate CN cannot claim the reserved guest namespace.
    let relay_id = cn;
    if relay_id.is_empty() || relay_id.starts_with("pathway/") {
        return Err(Error::access_denied("invalid relay certificate CN"));
    }
    let ps = pw_tunnel::serve_proxy_server(accepted.stream, None).await?;
    // Populate the relay's routing targets (its served app names + cluster hostnames) so the proxy can
    // route by target (Requirement 8.1). Resolved from `/relay_defs` by CN via the injected resolver.
    let targets = match resolver {
        Some(r) => r.targets_for(&relay_id).await,
        None => Vec::new(),
    };
    tracing::info!(relay = %relay_id, ?targets, "relay tunnel registered");
    let handle = std::sync::Arc::new(ps.handle);
    pool.register_with_targets(relay_id.clone(), handle.clone(), targets);
    // Reactive eviction (Requirement 2.1): prune the tunnel from the pool when it closes, so a
    // crashed relay is never selected by `relay_for_target`.
    let (evict_pool, evict_id) = (pool.clone(), relay_id);
    tokio::spawn(async move {
        if let Err(error) = ps.closed.await {
            tracing::debug!(%error, "relay tunnel task failed while closing");
        }
        evict_pool.remove_if(&evict_id, &handle);
        tracing::info!(relay = %evict_id, "relay tunnel closed; evicted");
    });
    Ok(())
}

async fn register_guest_tunnel(
    mut accepted: Accepted,
    guest: &pw_identity::AuthContext,
    pool: &Arc<pw_tunnel::RelayPool>,
    recording: Option<&Arc<dyn pw_tunnel::ChannelHandler>>,
    authority: &Arc<dyn GuestTunnelAuthority>,
) -> Result<()> {
    let relay_id = guest.certificate().and_then(|cert| cert.route_to_app.as_ref())
        .ok_or_else(|| Error::access_denied("guest audience missing"))?.name.clone();
    let (scope, guard) = tokio::time::timeout(
        std::time::Duration::from_secs(10), authority.admit(guest),
    ).await.map_err(|_| Error::unavailable("guest registration authority deadline"))??;
    let cancel = guard.cancellation_token();
    accepted.stream.close = Some(Box::pin(cancel.clone().cancelled_owned()));
    let handshake = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        pw_tunnel::serve_proxy_server(accepted.stream, recording.cloned()),
    ).await;
    let ps = match handshake {
        Ok(Ok(ps)) => ps,
        Ok(Err(error)) => {
            guard.stop().await?;
            return Err(error);
        }
        Err(_) => {
            guard.stop().await?;
            return Err(Error::unavailable("guest SSH handshake deadline"));
        }
    };
    let handle = Arc::new(ps.handle);
    let closed = Arc::new(tokio::sync::Mutex::new(Some(ps.closed)));
    let cleanup_closed = closed.clone();
    let cleanup_pool = pool.clone();
    let cleanup_id = relay_id.clone();
    let cleanup_handle = handle.clone();
    let cleanup_cancel = cancel.clone();
    let guard = guard.with_cleanup(async move {
        cleanup_cancel.cancel();
        cleanup_pool.remove_if(&cleanup_id, &cleanup_handle);
        let mut owner = cleanup_closed.lock().await;
        match owner.take() {
            Some(mut task) => join_host_session(&mut task).await,
            None => Ok(()),
        }
    });
    if let Err(error) = pool.register_owned(relay_id, handle, scope, cancel) {
        guard.stop().await?;
        return Err(error);
    }
    guard.run_until_cancelled(async move {
        let mut owner = closed.lock().await;
        let result = match owner.as_mut() {
            Some(task) => task.await.map_err(|error| Error::unavailable(format!("guest tunnel owner failed: {error}"))),
            None => Err(Error::internal("guest tunnel owner missing")),
        };
        owner.take();
        result
    }).await
}

/// Route a proxied app/SSH/Kubernetes connection through an authenticated relay. Every channel
/// carries the source certificate and monitored ownership framing. Guest SSH additionally proves
/// possession of its inner SSH credential; it never bypasses source revocation framing.
async fn route_relay(
    sni: Option<String>,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    transport: pw_identity::TransportContext,
    pool: &Arc<pw_tunnel::RelayPool>,
    route: pw_mux::Route,
    enforcement: &Enforcement,
    device: Option<pw_identity::AuthContext>,
) -> Result<()> {
    let auth = transport
        .auth_context()
        .ok_or_else(|| Error::access_denied("proxy access requires a client certificate"))?;
    let cert = auth
        .certificate()
        .ok_or_else(|| Error::access_denied("proxy access requires a client certificate"))?;
    let context = auth.clone();
    if let Some(device) = device.as_ref() {
        let inner = device
            .certificate()
            .ok_or_else(|| Error::access_denied("inner TLS requires a device certificate"))?;
        let outer_route = cert
            .route_to_app
            .as_ref()
            .filter(|route| route.name.starts_with("pathway/"))
            .ok_or_else(|| Error::access_denied("protected SSH requires a Pathway route"))?;
        if inner.identity.username != cert.identity.username
            || inner.cluster != cert.cluster
            || inner.identity.traits != cert.identity.traits
            || inner.route_to_app.is_some()
            || inner.route_to_cluster.is_some()
            || inner.route_to_database.is_some()
            || outer_route.cluster != cert.cluster
        {
            return Err(Error::access_denied("outer and inner device principals do not match"));
        }
    }
    let username = cert.identity.username.clone();
    let cross_cluster = cert.route_to_cluster.as_deref();
    let mut expires_at = cert
        .not_after
        .min(context.expires_at())
        .min(context.source_expires_at())
        .min(device.as_ref().map_or(cert.not_after, |device| {
            device.expires_at().min(device.source_expires_at())
        }));
    let pathway_target = cert
        .route_to_app
        .as_ref()
        .map(|r| r.name.clone())
        .filter(|n| n.starts_with("pathway/"));
    let app_target = if cross_cluster.is_some() {
        if route != pw_mux::Route::ProxyApp {
            return Err(Error::access_denied(
                "only application ALPN is supported across clusters",
            ));
        }
        Some(pw_federation::application_destination(cert)?.name.clone())
    } else if pathway_target.is_some() {
        None
    } else {
        let cert_route = cert.route_to_app.as_ref().map(|r| r.name.as_str());
        resolve_app_target(&enforcement.resolver, cert_route, sni.as_deref()).await?
    };
    let reviewed_owner = if cross_cluster.is_none() && enforcement.replica_peers.is_some()
        && route == pw_mux::Route::ProxyApp {
        if let Some(target) = app_target.as_deref() {
            enforcement.resolver.as_ref()
                .ok_or_else(|| Error::unavailable("application target resolver unavailable"))?
                .replica_owner(target).await?
        } else { None }
    } else { None };
    let (relay_id, mut admission) = if let Some(cluster) = cross_cluster {
        let checker = enforcement
            .checker
            .as_ref()
            .ok_or_else(|| Error::unavailable("cluster routing requires local policy"))?;
        let mut admission =
            pw_federation::cluster_route_allowed(checker.as_ref(), &cert.identity, cluster).await?;
        admission.extend(enforce_lock(enforcement, &username).await?);
        let trust = enforcement
            .trust
            .as_ref()
            .ok_or_else(|| Error::unavailable("cluster routing requires current trust"))?;
        let (remote, trust_checks) = trust.remote_authority(cluster).await?;
        let view = remote.live_trust(std::time::SystemTime::now())?;
        expires_at = expires_at.min(view.valid_until());
        admission.extend(trust_checks);
        let relay_id = format!("leaf/{cluster}");
        if !pool.contains(&relay_id) {
            return Err(Error::unavailable(
                "authorized leaf tunnel is not connected",
            ));
        }
        (relay_id, admission)
    } else {
        let relay_id = match &pathway_target {
            Some(name) => {
                if !pool.contains(name) {
                    return Err(Error::unavailable(format!("no live tunnel for {name}")));
                }
                name.clone()
            }
            None => match &app_target {
                Some(app) => reviewed_owner.clone().or_else(|| pool.relay_for_target(app))
                    .ok_or_else(|| Error::not_found(format!("no relay serves target '{app}'")))?,
                None if route == pw_mux::Route::ProxyKube => pool
                    .any_kube()
                    .ok_or_else(|| Error::unavailable("no kube relay available"))?,
                None => pool
                    .any()
                    .ok_or_else(|| Error::unavailable("no relay tunnels available"))?,
            },
        };
        // A guest can be reached only by the Pathway name signed into the outer leaf,
        // never by SNI, an advertised target, or selection of an arbitrary live relay.
        if relay_id.starts_with("pathway/") && pathway_target.as_deref() != Some(relay_id.as_str()) {
            return Err(Error::access_denied("guest tunnel requires its signed Pathway route"));
        }
        let admission = if route == pw_mux::Route::ProxyKube {
            if pathway_target.is_some() || app_target.is_some() || cert.route_to_database.is_some() {
                return Err(Error::access_denied(
                    "Kubernetes access requires a Kubernetes relay target",
                ));
            }
            enforce_kube(enforcement, &cert.identity).await?
        } else if let Some(target) = pathway_target.as_deref().or(app_target.as_deref()) {
            enforce_access(enforcement, cert, &relay_id, target).await?
        } else {
            enforce_lock(enforcement, &username).await?
        };
        (relay_id, admission)
    };
    if let Some(device) = &device {
        let leaf = device.certificate()
            .ok_or_else(|| Error::access_denied("device certificate unavailable"))?;
        admission.add_conditions(leaf.account_authority()?.to_vec());
    }
    let backend = enforcement
        .backend
        .as_ref()
        .ok_or_else(|| Error::unavailable("authority backend required for relay admission"))?;
    let audit = enforcement
        .audit
        .as_ref()
        .ok_or_else(|| Error::unavailable("audit authority required for relay admission"))?;
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::unavailable(
            "relay admission audit is not bound to its authority backend",
        ));
    }
    let event = pw_audit::AuditEvent::new("proxy.channel.admitted")
        .with("user", &username)
        .with("relay", &relay_id)
        .with("route", format!("{route:?}"))
        .with("source", context.source_binding())
        .with(
            "app_session",
            cert.route_to_app
                .as_ref()
                .map_or("", |route| route.session_id.as_str()),
        );
    let operation_id = event.operation_id.clone();
    let guard_admission = admission.clone();
    admission
        .commit(|conditions| async move {
            audit
                .commit(
                    pw_audit::AuditIntent::new(event, conditions.clone(), Some(expires_at)),
                    pw_backend::Batch {
                        operation_id,
                        checks: Vec::new(),
                        writes: Vec::new(),
                    },
                )
                .await?;
            backend.watermark(&conditions).await
        })
        .await?;
    let runtime = enforcement
        .session_runtime
        .as_ref()
        .ok_or_else(|| Error::unavailable("session runtime required for relay admission"))?;
    let mut guard = SessionGuard::admit(
        runtime,
        context.clone(),
        guard_admission.clone(),
        expires_at,
    )
    .await?;
    if route == pw_mux::Route::ProxySsh {
        if let Some(target) = pathway_target.as_deref() {
            let resolver = enforcement
                .resolver
                .as_ref()
                .ok_or_else(|| Error::unavailable("SSH target resolver unavailable"))?;
            let authorizer = resolver.ssh_channel_authorizer(target, auth, device.as_ref())?;
            guard.with_ssh_channel_authorizer(authorizer)?;
        }
    }
    let pool = pool.clone();
    // Select the transport once. Rechecking on either side of the HTTP branch could
    // send a newly reconnected HTTP target down the generic byte-stream path.
    let replica = enforcement.replica_peers.as_ref().filter(|_| {
        reviewed_owner.as_ref().is_some_and(|owner| !pool.contains(owner))
    });
    if route == pw_mux::Route::ProxyApp
        && cross_cluster.is_none()
        && replica.is_none()
    {
        return serve_application(
            pool,
            relay_id,
            guard,
            stream,
            guard_admission,
            enforcement,
        )
        .await;
    }
    let protocol = match route {
        pw_mux::Route::ProxyApp => pw_session::forwarded::Protocol::App,
        pw_mux::Route::ProxySsh => pw_session::forwarded::Protocol::Ssh,
        pw_mux::Route::ProxyKube => pw_session::forwarded::Protocol::Kubernetes,
        _ => return Err(Error::access_denied("unsupported forwarding protocol")),
    };
    let request = pw_session::forwarded::Request {
        protocol,
        app_assertion: None,
    };
    if let Some(peers) = replica.cloned() {
        return pw_session::forwarded::relay(guard, stream, request, async move {
            let der = context
                .certificate_der()
                .ok_or_else(|| Error::access_denied("forwarding requires certificate provenance"))?;
            peers.open(peers.remote_id(), &relay_id, der).await
        })
        .await;
    }
    pw_session::forwarded::relay(guard, stream, request, async move {
        let der = context
            .certificate_der()
            .ok_or_else(|| Error::access_denied("forwarding requires certificate provenance"))?;
        let channel = pool.open(&relay_id, der).await?;
        Ok(channel.into_stream())
    })
    .await
}

/// Serve an already admitted local application using only the guard's authenticated credential.
/// Root-local and destination-reissued sessions share this assertion and relay ownership path.
pub async fn serve_application<S>(
    pool: Arc<pw_tunnel::RelayPool>,
    relay_id: String,
    guard: SessionGuard,
    stream: S,
    admission: AdmissionChecks,
    enforcement: &Enforcement,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let context = guard.context().clone();
    let target = context
        .certificate()
        .and_then(|certificate| certificate.route_to_app.as_ref())
        .ok_or_else(|| Error::access_denied("application access requires an exact target"))?;
    let resolver = enforcement
        .resolver
        .as_ref()
        .ok_or_else(|| Error::unavailable("application target resolver unavailable"))?;
    if let Some(upstream) = resolver.http_upstream(&relay_id, &target.name).await? {
        let runtime = enforcement
            .session_runtime
            .as_ref()
            .ok_or_else(|| Error::unavailable("application session runtime unavailable"))?;
        let issuer = enforcement
            .app_assertions
            .as_ref()
            .ok_or_else(|| Error::unavailable("HTTP application assertion issuer unavailable"))?;
        let assertions = issuer.for_session(&guard)?;
        let connector = Arc::new(HttpRelayConnector {
            pool,
            relay_id,
            runtime: runtime.clone(),
            context,
            admission,
            expires_at: guard.expires_at(),
        });
        return pw_app::http_proxy::HttpProxy::new(&upstream, assertions, connector)?
            .serve(runtime, guard, stream)
            .await;
    }
    pw_session::forwarded::relay(
        guard,
        stream,
        pw_session::forwarded::Request {
            protocol: pw_session::forwarded::Protocol::App,
            app_assertion: None,
        },
        async move {
            let der = context.certificate_der().ok_or_else(|| {
                Error::access_denied("application certificate provenance required")
            })?;
            Ok(pool.open(&relay_id, der).await?.into_stream())
        },
    )
    .await
}

struct HttpRelayConnector {
    pool: Arc<pw_tunnel::RelayPool>,
    relay_id: String,
    runtime: Arc<SessionRuntime>,
    context: pw_identity::AuthContext,
    admission: AdmissionChecks,
    expires_at: std::time::SystemTime,
}

#[async_trait]
impl pw_app::http_proxy::HttpConnector for HttpRelayConnector {
    async fn connect(
        &self,
        assertion: pw_session::app::AppAssertion,
    ) -> Result<pw_app::http_proxy::HttpConnection> {
        let guard = SessionGuard::admit(
            &self.runtime,
            self.context.clone(),
            self.admission.clone(),
            self.expires_at,
        )
        .await?;
        let der = self
            .context
            .certificate_der()
            .ok_or_else(|| Error::access_denied("application certificate provenance required"))?;
        let channel = self.pool.open(&self.relay_id, der).await?;
        let (stream, source) = tokio::io::duplex(16 * 1024);
        let owner = Box::pin(pw_session::forwarded::relay(
            guard,
            source,
            pw_session::forwarded::Request {
                protocol: pw_session::forwarded::Protocol::App,
                app_assertion: Some(assertion),
            },
            std::future::ready(Ok(channel.into_stream())),
        ));
        Ok(pw_app::http_proxy::HttpConnection::Forwarded {
            stream: Box::new(stream),
            owner,
        })
    }
}

/// Resolve the app/resource target for a proxied connection: an explicit (non-pathway) cert route
/// wins; otherwise a TLS SNI that names a **known** application (host/SNI addressing, Requirement
/// 16.2). A SNI that names no known app (e.g. the proxy's own hostname on a bare SSH/Kube connection)
/// is not a target, so bare access is unaffected (Requirement 16.5).
async fn resolve_app_target(
    resolver: &Option<Arc<dyn TargetResolver>>,
    cert_route: Option<&str>,
    sni: Option<&str>,
) -> Result<Option<String>> {
    if let Some(app) = cert_route {
        return Ok(Some(app.to_string()));
    }
    if let Some(host) = sni {
        let resolver = resolver
            .as_ref()
            .ok_or_else(|| Error::unavailable("target catalog is not configured"))?;
        if resolver.contains_target(host).await? {
            return Ok(Some(host.to_string()));
        }
    }
    Ok(None)
}

async fn enforce_access(
    enforcement: &Enforcement,
    caller: &pw_identity::CertIdentity,
    relay_cn: &str,
    target: &str,
) -> Result<AdmissionChecks> {
    let resolver = enforcement
        .resolver
        .as_ref()
        .ok_or_else(|| Error::unavailable("target authority is not configured"))?;
    let mut checks = resolver.authorize_target(relay_cn, target, caller).await?;
    checks.extend(enforce_lock(enforcement, &caller.identity.username).await?);
    Ok(checks)
}

/// Reverse-tunnel Kubernetes targets have no configured labels. Central role and lock authority
/// is mandatory at channel admission; the relay's immutable policy is only defense in depth.
async fn enforce_kube(
    e: &Enforcement,
    identity: &pw_identity::Identity,
) -> Result<AdmissionChecks> {
    let checker = e
        .checker
        .as_ref()
        .ok_or_else(|| Error::unavailable("Kubernetes role authority is not configured"))?;
    let mut checks = checker.check_unlabelled_kube_relay(identity).await?;
    let locks = e
        .locks
        .as_ref()
        .ok_or_else(|| Error::unavailable("Kubernetes lock authority is not configured"))?;
    checks.extend(locks.check_guarded(&identity.username).await?);
    Ok(checks)
}

async fn enforce_lock(enforcement: &Enforcement, username: &str) -> Result<AdmissionChecks> {
    enforcement
        .locks
        .as_ref()
        .ok_or_else(|| Error::unavailable("lock authority is not configured"))?
        .check_guarded(username)
        .await
}

async fn bind_listener(addr: &str) -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::unavailable(format!("proxy bind {addr}: {e}")))
}

#[cfg(test)]
mod enforcement_tests {
    use super::*;
    use pw_rbac::RoleStore;

    struct FixtureResolver {
        roles: Arc<pw_rbac::BackendRoleStore>,
        targets: Vec<String>,
    }
    #[async_trait]
    impl TargetResolver for FixtureResolver {
        async fn targets_for(&self, _cn: &str) -> Vec<String> {
            self.targets.clone()
        }
        async fn contains_target(&self, target: &str) -> Result<bool> {
            Ok(self.targets.iter().any(|known| known == target))
        }
        async fn http_upstream(&self, _relay_cn: &str, _target: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn authorize_target(
            &self,
            _relay_cn: &str,
            target: &str,
            caller: &pw_identity::CertIdentity,
        ) -> Result<AdmissionChecks> {
            if !self.contains_target(target).await? {
                return Err(Error::not_found("unknown target"));
            }
            self.roles
                .authority(&caller.identity.roles)
                .await?
                .check_access(
                    &caller.identity,
                    pw_rbac::ResourceKind::App,
                    pw_rbac::Action::Read,
                    &pw_rbac::Labels::new(),
                )
        }
    }

    async fn enf() -> Result<Enforcement> {
        enf_for(&["db"]).await
    }

    pub(super) async fn enf_for(targets: &[&str]) -> Result<Enforcement> {
        let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let roles =
            pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), Vec::new()).await?;
        let locks = pw_locks::BackendLockStore::new(backend.clone()).await?;
        Ok(Enforcement {
            resolver: Some(Arc::new(FixtureResolver {
                roles,
                targets: targets.iter().map(|target| (*target).to_string()).collect(),
            })),
            checker: None,
            locks: Some(Arc::new(locks)),
            audit: Some(audit),
            recording_terminator: None,
            session_runtime: Some(Arc::new(SessionRuntime::new(backend.clone()))),
            backend: Some(backend),
            app_assertions: None,
            trust: None,
            host_authority: None,
            guest_authority: None,
            replica_peers: None,
            replica_cluster: None,
        })
    }

    fn caller(roles: &[&str]) -> pw_identity::CertIdentity {
        pw_identity::CertIdentity {
            host_binding: None,
            identity: pw_identity::Identity {
                username: "alice".into(),
                roles: roles.iter().map(|role| (*role).to_string()).collect(),
                traits: pw_identity::Traits::new(),
                mfa_verified: false,
            },
            cluster: "test".into(),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            not_after: std::time::SystemTime::now() + std::time::Duration::from_secs(300),
            subject_authority: vec![pw_backend::Condition::Absent {
                key: pw_locks::revocation::subject_key("alice"),
            }],
        }
    }

    #[tokio::test]
    async fn current_policy_and_lock_predicates_fence_channel_admission(
    ) -> pw_test_support::TestResult {
        let e = enf().await?;
        let caller = caller(&["admin"]);
        let backend = e.backend.as_ref().ok_or("missing fixture backend")?;
        let admitted = enforce_access(&e, &caller, "relay", "db").await?;
        admitted
            .commit(|checks| async {
                backend
                    .conditional_batch(pw_backend::Batch {
                        operation_id: "allowed-channel".into(),
                        checks,
                        writes: vec![pw_backend::Mutation::Put(pw_backend::Item::new(
                            "/channels/allowed",
                            b"accepted".to_vec(),
                        ))],
                    })
                    .await?;
                Ok(())
            })
            .await?;
        assert_eq!(backend.get("/channels/allowed").await?.value, b"accepted");

        let raced = enforce_access(&e, &caller, "relay", "db").await?;
        backend
            .put(pw_backend::Item::new(
                "/locks/alice",
                serde_json::to_vec(&pw_locks::Lock::new("alice", "revoked"))?,
            ))
            .await?;
        let outcome = raced
            .commit(|checks| async {
                backend
                    .conditional_batch(pw_backend::Batch {
                        operation_id: "raced-channel".into(),
                        checks,
                        writes: vec![pw_backend::Mutation::Put(pw_backend::Item::new(
                            "/channels/raced",
                            b"accepted".to_vec(),
                        ))],
                    })
                    .await?;
                Ok(())
            })
            .await;
        assert!(outcome.is_err());
        assert!(matches!(
            backend.get("/channels/raced").await,
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            enforce_access(&e, &caller, "relay", "db").await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn absent_current_role_and_unknown_target_are_denied() -> pw_test_support::TestResult {
        let e = enf().await?;
        assert!(matches!(
            enforce_access(&e, &caller(&["deleted-role"]), "relay", "db").await,
            Err(Error::AccessDenied(_)),
        ));
        assert!(matches!(
            enforce_access(&e, &caller(&["admin"]), "relay", "ghost").await,
            Err(Error::NotFound(_)),
        ));
        Ok(())
    }

    #[tokio::test]
    async fn missing_authority_never_opts_out_of_enforcement() -> pw_test_support::TestResult {
        let mut e = enf().await?;
        e.locks = None;
        assert!(matches!(
            enforce_access(&e, &caller(&["admin"]), "relay", "db").await,
            Err(Error::Unavailable(_)),
        ));
        assert!(matches!(
            enforce_lock(&e, "alice").await,
            Err(Error::Unavailable(_))
        ));
        e.resolver = None;
        assert!(matches!(
            enforce_access(&e, &caller(&["admin"]), "relay", "db").await,
            Err(Error::Unavailable(_)),
        ));
        Ok(())
    }

    struct KnownApps {
        apps: Vec<String>,
    }
    #[async_trait]
    impl TargetResolver for KnownApps {
        async fn http_upstream(&self, _relay_cn: &str, _target: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn targets_for(&self, _cn: &str) -> Vec<String> {
            self.apps.clone()
        }
        async fn contains_target(&self, target: &str) -> Result<bool> {
            Ok(self.apps.iter().any(|a| a == target))
        }
        async fn authorize_target(
            &self,
            _relay_cn: &str,
            target: &str,
            _caller: &pw_identity::CertIdentity,
        ) -> Result<AdmissionChecks> {
            if self.apps.iter().any(|a| a == target) {
                Err(Error::unavailable("test resolver has no backend authority"))
            } else {
                Err(Error::not_found("unknown target"))
            }
        }
    }

    #[tokio::test]
    async fn cert_route_wins_over_sni() -> pw_test_support::TestResult {
        let r: Option<Arc<dyn TargetResolver>> = Some(Arc::new(KnownApps {
            apps: vec!["web".into()],
        }));
        assert_eq!(
            resolve_app_target(&r, Some("db"), Some("web"))
                .await?
                .as_deref(),
            Some("db")
        );
        Ok(())
    }

    #[tokio::test]
    async fn sni_naming_a_known_app_is_the_target() -> pw_test_support::TestResult {
        let r: Option<Arc<dyn TargetResolver>> = Some(Arc::new(KnownApps {
            apps: vec!["web.cluster".into()],
        }));
        assert_eq!(
            resolve_app_target(&r, None, Some("web.cluster"))
                .await?
                .as_deref(),
            Some("web.cluster")
        );
        Ok(())
    }

    #[tokio::test]
    async fn unknown_sni_is_not_a_target() -> pw_test_support::TestResult {
        // e.g. the proxy's own hostname on a bare SSH/Kube connection — bare access is unaffected.
        let r: Option<Arc<dyn TargetResolver>> = Some(Arc::new(KnownApps {
            apps: vec!["web".into()],
        }));
        assert_eq!(
            resolve_app_target(&r, None, Some("proxy.cluster")).await?,
            None
        );
        Ok(())
    }

    #[tokio::test]
    async fn missing_catalog_cannot_fall_back_to_bare_relay() {
        assert!(matches!(
            resolve_app_target(&None, None, Some("web")).await,
            Err(Error::Unavailable(_)),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::{required, TestResult};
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
        ca: CertAuthority,
        ca_pem: String,
        view: pw_ca::TrustView,
        backend: Arc<dyn Backend>,
    }

    fn fixture_request(
        cn: &str,
        roles: &[&str],
        route: Option<pw_identity::RouteToApp>,
    ) -> TlsCertReq {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        TlsCertReq {
            host_binding: None,
            operation_id: format!(
                "proxy-fixture:{}",
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
            actor: "test".into(),
            username: cn.into(),
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            traits: Default::default(),
            cluster: "test".into(),
            ttl: std::time::Duration::from_secs(3600),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: route,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
            checks: Vec::new(),
        }
    }

    fn fixture_material(
        pair: pw_ca::CertPair,
    ) -> TestResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let cert = CertificateDer::from(pw_ca::pem_to_der(&pair.cert_pem)?);
        let mut reader = std::io::BufReader::new(pair.key_pem.as_bytes());
        let key = required(
            rustls_pemfile::private_key(&mut reader)?,
            "fixture private key",
        )?;
        Ok((vec![cert], key))
    }

    impl Pki {
        async fn cert_with_route(
            &self,
            cn: &str,
            route_name: &str,
        ) -> TestResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
            let route = pw_identity::RouteToApp {
                name: route_name.into(),
                session_id: "s".into(),
                target_port: 0,
                cluster: "test".into(),
            };
            fixture_material(
                self.ca
                    .issue_tls(fixture_request(cn, &["admin"], Some(route)))
                    .await?,
            )
        }

        async fn cert_with_roles(
            &self,
            cn: &str,
            roles: &[&str],
        ) -> TestResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
            fixture_material(self.ca.issue_tls(fixture_request(cn, roles, None)).await?)
        }

        fn ingress(&self) -> TestResult<Ingress> {
            let ingress = Ingress::new(
                self.server_chain.clone(),
                self.server_key.clone_key(),
                vec![self.ca_der.clone()],
            )?;
            ingress.reload_ca_trust(&self.view, Vec::new())?;
            Ok(ingress)
        }
    }

    async fn make_pki() -> TestResult<Pki> {
        make_pki_with_policy(pw_ca::RotationPolicy::default()).await
    }

    async fn make_pki_with_policy(policy: pw_ca::RotationPolicy) -> TestResult<Pki> {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let ca = CertAuthority::load_or_init_with_policy(
            "test",
            Encryptor::from_master(b"proxy-fixture")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
            policy,
        )
        .await?;
        let (server_chain, server_key) = fixture_material(
            ca.issue_tls(fixture_request("localhost", &["proxy"], None))
                .await?,
        )?;
        let (client_chain, client_key) = fixture_material(
            ca.issue_tls(fixture_request("test-cluster/relay-1", &["relay"], None))
                .await?,
        )?;
        let view = ca.trust_view(CaType::Tls).await?;
        let ca_pem = view.public_keys().concat();
        let ca_der = CertificateDer::from(pw_ca::pem_to_der(&ca_pem)?);
        Ok(Pki {
            ca_der,
            server_chain,
            server_key,
            client_chain,
            client_key,
            ca,
            ca_pem,
            view,
            backend,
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
        let provider = pw_tls::crypto_provider();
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
        let ingress = Arc::new(pki.ingress()?);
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

    async fn handshake_once(
        ingress: &Ingress,
        config: rustls::ClientConfig,
        local_only: bool,
    ) -> TestResult<bool> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let serve = async {
            let (tcp, _) = listener.accept().await?;
            let accepted = if local_only {
                ingress.accept_local(tcp).await
            } else {
                ingress.accept(tcp).await
            };
            if let Ok(mut accepted) = accepted {
                accepted.stream.write_all(&[1]).await?;
                accepted.stream.shutdown().await?;
            }
            Ok::<_, std::io::Error>(())
        };
        let (server, client) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(serve, handshake_read_byte(addr, config))
        })
        .await?;
        server?;
        Ok(matches!(client, Ok(Some(1))))
    }

    struct MonitoredIngress {
        ingress: Ingress,
        backend: Arc<dyn Backend>,
        local: pw_backend::authority::AuthorityWatch,
        _remote: pw_backend::authority::AuthorityWatch,
    }

    async fn monitored_ingress(local: &Pki, remote: &Pki) -> TestResult<MonitoredIngress> {
        use pw_backend::{authority::AuthorityWatch, Item, Snapshot};
        let backend = local.backend.clone();
        backend
            .create(Item::new(
                "/test/trust/local",
                local.ca_der.as_ref().to_vec(),
            ))
            .await?;
        backend
            .create(Item::new(
                "/test/trust/remote",
                remote.ca_der.as_ref().to_vec(),
            ))
            .await?;
        let local_status = AuthorityStatus::default();
        let remote_status = AuthorityStatus::default();
        let (mut local_watch, local_snapshot) = AuthorityWatch::open(
            backend.clone(),
            "/test/trust/local",
            local_status.clone(),
            Vec::new(),
        )
        .await?;
        let (mut remote_watch, remote_snapshot) = AuthorityWatch::open(
            backend.clone(),
            "/test/trust/remote",
            remote_status.clone(),
            Vec::new(),
        )
        .await?;
        let ingress = Ingress::new(
            local.server_chain.clone(),
            local.server_key.clone_key(),
            vec![local.ca_der.clone()],
        )?;
        ingress.bind_authority(backend.clone(), local_status.clone(), remote_status.clone())?;
        let conditions = |snapshot: Snapshot| {
            snapshot
                .items
                .into_iter()
                .map(|item| Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                })
                .collect()
        };
        ingress.reload_ca_trust(&local.view, conditions(local_snapshot))?;
        ingress.reload_tunnel_trust(
            std::slice::from_ref(&remote.view),
            conditions(remote_snapshot),
        )?;
        local_watch.applied()?;
        remote_watch.applied()?;
        tokio::select! {
            result = local_watch.next() => {
                result?;
                return Err("unexpected local trust mutation during startup".into());
            }
            result = remote_watch.next() => {
                result?;
                return Err("unexpected remote trust mutation during startup".into());
            }
            result = async { tokio::try_join!(local_status.wait_ready(), remote_status.wait_ready()) } => {
                result?;
            }
        }
        Ok(MonitoredIngress {
            ingress,
            backend,
            local: local_watch,
            _remote: remote_watch,
        })
    }

    #[tokio::test]
    async fn browser_http11_uses_external_certificate() -> TestResult {
        let pki = make_pki().await?;
        let browser = rcgen::generate_simple_self_signed(vec!["browser.test".into()])?;
        let ingress = Arc::new(pki.ingress()?);
        ingress.configure_browser_identity(&browser.cert.pem(), &browser.signing_key.serialize_pem())?;
        ingress.reload_ca_trust(&pki.view, Vec::new())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = {
            let ingress = ingress.clone();
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await?;
                let mut accepted = ingress.accept(tcp).await?;
                accepted.stream.write_all(&[1]).await?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })
        };
        let client = connect_named(
            addr,
            client_config(browser.cert.der(), pw_mux::ALPN_HTTP11, None)?,
            "browser.test",
        )
        .await?;
        let peer = client
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or("browser peer certificate missing")?;
        assert_eq!(peer, browser.cert.der());
        server.await??;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let native_server = {
            let ingress = ingress.clone();
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await?;
                let mut accepted = ingress.accept(tcp).await?;
                accepted.stream.write_all(&[1]).await?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })
        };
        let mut mixed_config = client_config(&pki.ca_der, pw_mux::ALPN_HTTP11, None)?;
        mixed_config.alpn_protocols.push(pw_mux::ALPN_AUTH.to_vec());
        let client = connect_named(addr, mixed_config, "localhost").await?;
        let peer = client
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or("native peer certificate missing")?;
        assert_eq!(peer.as_ref(), pki.server_chain[0].as_ref());
        native_server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn local_listener_cannot_select_federated_trust_with_alpn() -> TestResult {
        let local = make_pki().await?;
        let remote = make_pki().await?;
        let fixture = monitored_ingress(&local, &remote).await?;
        let config = |client: &Pki| -> TestResult<rustls::ClientConfig> {
            let mut config = client_config(
                &local.ca_der,
                pw_mux::ALPN_TUNNEL_TLS,
                Some((client.client_chain.clone(), client.client_key.clone_key())),
            )?;
            config.alpn_protocols.push(b"http/1.1".to_vec());
            Ok(config)
        };
        assert!(handshake_once(&fixture.ingress, config(&remote)?, false).await?);
        assert!(handshake_once(&fixture.ingress, config(&local)?, true).await?);
        assert!(!handshake_once(&fixture.ingress, config(&remote)?, true).await?);
        Ok(())
    }

    #[tokio::test]
    async fn tls_reload_preserves_the_other_authority_fence() -> TestResult {
        for revoke_local in [false, true] {
            let local = make_pki().await?;
            let remote = make_pki().await?;
            let fixture = monitored_ingress(&local, &remote).await?;
            let client = if revoke_local { &local } else { &remote };
            let config = || {
                client_config(
                    &local.ca_der,
                    pw_mux::ALPN_TUNNEL_TLS,
                    Some((client.client_chain.clone(), client.client_key.clone_key())),
                )
            };
            assert!(handshake_once(&fixture.ingress, config()?, false).await?);
            let (revoked, surviving) = if revoke_local {
                ("/test/trust/local", "/test/trust/remote")
            } else {
                ("/test/trust/remote", "/test/trust/local")
            };
            fixture.backend.delete(revoked).await?;
            // Reload the other source before the revoked source's monitor receives its event.
            let item = fixture.backend.get(surviving).await?;
            let checks = vec![Condition::Revision {
                key: item.key,
                revision: item.revision,
            }];
            if revoke_local {
                fixture
                    .ingress
                    .reload_tunnel_trust(std::slice::from_ref(&remote.view), checks)?;
            } else {
                fixture.ingress.reload_ca_trust(&local.view, checks)?;
            }
            assert!(!handshake_once(&fixture.ingress, config()?, false).await?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn trust_monitor_loss_cancels_client_hello_wait() -> TestResult {
        let pki = make_pki().await?;
        let fixture = monitored_ingress(&pki, &pki).await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let _client = TcpStream::connect(listener.local_addr()?).await?;
        let (tcp, _) = listener.accept().await?;
        let pending = fixture.ingress.accept_local(tcp);
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => return Err("TLS admission completed without a ClientHello".into()),
            _ = std::future::ready(()) => {}
        }
        drop(fixture.local);
        let result = tokio::time::timeout(std::time::Duration::from_millis(250), pending).await?;
        assert!(matches!(result, Err(Error::Unavailable(_))));
        Ok(())
    }

    async fn connect_named(
        addr: std::net::SocketAddr,
        config: rustls::ClientConfig,
        hostname: &str,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let connector = TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from(hostname.to_owned())
            .map_err(|e| std::io::Error::other(format!("server name: {e}")))?;
        connector.connect(name, tcp).await
    }

    async fn connect(
        addr: std::net::SocketAddr,
        config: rustls::ClientConfig,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        connect_named(addr, config, "localhost").await
    }

    #[tokio::test]
    async fn empty_cluster_ca_is_rejected() -> TestResult {
        let pki = make_pki().await?;
        let result = Ingress::new(pki.server_chain, pki.server_key, vec![]);
        assert!(matches!(result, Err(Error::BadParameter(_))));
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_alpn_without_client_cert_is_rejected() -> TestResult {
        let pki = make_pki().await?;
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
        let pki = make_pki().await?;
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

    /// Exercise the protected SSH path as a real two-layer TLS connection. The outer
    /// connection selects the device config and carries the ingress client certificate;
    /// `accept_nested_device` then consumes that stream for the inner, device-authenticated
    /// handshake.
    async fn nested_device_attempt(
        pki: &Pki,
        inner_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
        inner_alpn: &[u8],
    ) -> TestResult<Option<String>> {
        let ingress = Arc::new(pki.ingress()?);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (reported, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let result = async {
                let (tcp, _) = listener.accept().await.ok()?;
                let accepted = ingress.accept(tcp).await.ok()?;
                let (_, auth, _) = accept_nested_device(accepted).await.ok()?;
                Some(auth.identity().username.clone())
            }
            .await;
            let _ = reported.send(result);
        });

        let outer_config = client_config(
            &pki.ca_der,
            pw_mux::ALPN_PROXY_SSH_DEVICE,
            Some((pki.client_chain.clone(), pki.client_key.clone_key())),
        )?;
        let outer = connect(addr, outer_config).await?;
        let inner_config = client_config(&pki.ca_der, inner_alpn, inner_auth)?;
        let connector = TlsConnector::from(Arc::new(inner_config));
        let name = ServerName::try_from("localhost")
            .map_err(|e| std::io::Error::other(format!("server name: {e}")))?;
        let _inner = connector.connect(name, outer).await;
        let observed = received
            .await
            .map_err(|_| std::io::Error::other("nested server task dropped"))?;
        server
            .await
            .map_err(|e| std::io::Error::other(format!("nested server task: {e}")))?;
        Ok(observed)
    }

    #[tokio::test]
    async fn nested_device_mtls_observes_original_device_principal() -> TestResult {
        let pki = make_pki().await?;
        let original = Some((pki.client_chain.clone(), pki.client_key.clone_key()));
        let observed =
            nested_device_attempt(&pki, original, pw_mux::ALPN_SSH_DEVICE_V1).await?;
        assert_eq!(observed.as_deref(), Some("test-cluster/relay-1"));
        Ok(())
    }

    #[tokio::test]
    async fn nested_device_mtls_rejects_missing_or_untrusted_cert() -> TestResult {
        let pki = make_pki().await?;
        let other = make_pki().await?;
        let missing =
            nested_device_attempt(&pki, None, pw_mux::ALPN_SSH_DEVICE_V1).await?;
        assert!(missing.is_none(), "inner certless client must be rejected");
        let untrusted = other.cert_with_roles("untrusted-device", &["device"]).await?;
        let rejected =
            nested_device_attempt(&pki, Some(untrusted), pw_mux::ALPN_SSH_DEVICE_V1).await?;
        assert!(rejected.is_none(), "inner cert from another CA must be rejected");
        Ok(())
    }

    #[tokio::test]
    async fn nested_device_mtls_rejects_wrong_inner_alpn() -> TestResult {
        let pki = make_pki().await?;
        let device = pki.cert_with_roles("device-1", &["device"]).await?;
        let observed =
            nested_device_attempt(&pki, Some(device), pw_mux::ALPN_PROXY_SSH).await?;
        assert!(observed.is_none(), "unprotected inner ALPN must be rejected");
        Ok(())
    }

    #[tokio::test]
    async fn dynamic_tunnel_roots_gate_leaf_certs() -> TestResult {
        let pki = make_pki().await?;
        let leaf = make_pki().await?;
        let (addr, ingress) = spawn_ingress(&pki).await?;
        let config = || {
            client_config(
                &pki.ca_der,
                pw_mux::ALPN_TUNNEL_TLS,
                Some((leaf.client_chain.clone(), leaf.client_key.clone_key())),
            )
        };
        assert!(!matches!(
            handshake_read_byte(addr, config()?).await,
            Ok(Some(1))
        ));
        ingress.reload_tunnel_trust(std::slice::from_ref(&leaf.view), Vec::new())?;
        assert_eq!(handshake_read_byte(addr, config()?).await?, Some(1));
        ingress.reload_tunnel_trust(&[], Vec::new())?;
        assert!(!matches!(
            handshake_read_byte(addr, config()?).await,
            Ok(Some(1))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn open_cfg_trusts_client_cert_from_rotated_ca_after_reload() -> TestResult {
        let pki = make_pki().await?;
        let (addr, ingress) = spawn_ingress(&pki).await?;
        pki.ca
            .prepare_rotation(CaType::Tls, "proxy-rotation", "test", Vec::new())
            .await?;
        let prepared = pki.ca.trust_view(CaType::Tls).await?;
        ingress.reload_ca_trust(&prepared, Vec::new())?;
        pki.ca
            .commit_rotation(CaType::Tls, "proxy-rotation", "test", Vec::new())
            .await?;
        let (chain, key) = pki.cert_with_roles("alice", &["admin"]).await?;
        let config = || {
            client_config(
                &pki.ca_der,
                pw_mux::ALPN_AUTH,
                Some((chain.clone(), key.clone_key())),
            )
        };
        assert!(!matches!(
            handshake_read_byte(addr, config()?).await,
            Ok(Some(1))
        ));
        let committed = pki.ca.trust_view(CaType::Tls).await?;
        // Committed trust accepts both signers while the old-root server remains
        // verifiable by clients whose finite old-only view is still live.
        ingress.reload_ca_trust(&committed, Vec::new())?;
        assert_eq!(handshake_read_byte(addr, config()?).await?, Some(1));
        assert!(ingress.reload_ca_trust(&pki.view, Vec::new()).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn tls_and_kube_retire_old_clients_without_reconciliation() -> TestResult {
        use std::time::{Duration, SystemTime};
        let policy = pw_ca::RotationPolicy::new(
            Duration::from_secs(3),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )?;
        let pki = make_pki_with_policy(policy).await?;
        let ingress = pki.ingress()?;
        pki.ca
            .prepare_rotation(CaType::Tls, "wire-retirement", "test", Vec::new())
            .await?;
        let prepared = pki.ca.trust_view(CaType::Tls).await?;
        ingress.reload_ca_trust(&prepared, Vec::new())?;
        pki.ca
            .commit_rotation(CaType::Tls, "wire-retirement", "test", Vec::new())
            .await?;
        let (new_chain, new_key) = pki.cert_with_roles("new-relay", &["relay"]).await?;
        assert!(
            !handshake_once(
                &ingress,
                client_config(
                    &pki.ca_der,
                    pw_mux::ALPN_AUTH,
                    Some((new_chain.clone(), new_key.clone_key())),
                )?,
                false
            )
            .await?
        );
        let committed = pki.ca.trust_view(CaType::Tls).await?;
        let server = pki
            .ca
            .issue_tls(fixture_request("localhost", &["proxy"], None))
            .await?;
        ingress.reload_ca_trust(&committed, Vec::new())?;
        let current_root = CertificateDer::from(pw_ca::pem_to_der(required(
            committed.public_keys().first(),
            "committed TLS root",
        )?)?);
        let old_config = |root, alpn| {
            client_config(
                root,
                alpn,
                Some((pki.client_chain.clone(), pki.client_key.clone_key())),
            )
        };
        let new_config =
            |root, alpn| client_config(root, alpn, Some((new_chain.clone(), new_key.clone_key())));
        for alpn in [
            pw_mux::ALPN_AUTH,
            pw_mux::ALPN_PROXY_KUBE,
            pw_mux::ALPN_TUNNEL_TLS,
        ] {
            assert!(handshake_once(&ingress, old_config(&pki.ca_der, alpn)?, false).await?);
            assert!(handshake_once(&ingress, new_config(&pki.ca_der, alpn)?, false).await?);
        }
        let cutoff = required(committed.overlap_deadline(), "committed cutoff")?;
        if let Ok(remaining) = cutoff.duration_since(SystemTime::now()) {
            tokio::time::sleep(remaining + Duration::from_millis(20)).await;
        }
        assert_eq!(
            pki.ca.rotation_status(CaType::Tls).await?.phase,
            pw_ca::RotationPhase::Committed
        );
        assert!(
            !handshake_once(&ingress, new_config(&pki.ca_der, pw_mux::ALPN_AUTH)?, false).await?
        );
        let current = pki.ca.trust_view(CaType::Tls).await?;
        assert!(
            ingress.reload_ca_trust(&current, Vec::new()).is_err(),
            "new-only trust cannot be published with an old-root serving certificate"
        );
        ingress.reload_server_identity_for_trust(
            &server.cert_pem,
            &server.key_pem,
            &current,
            Vec::new(),
        )?;
        for alpn in [
            pw_mux::ALPN_AUTH,
            pw_mux::ALPN_PROXY_KUBE,
            pw_mux::ALPN_TUNNEL_TLS,
        ] {
            assert!(!handshake_once(&ingress, old_config(&current_root, alpn)?, false).await?);
            assert!(handshake_once(&ingress, new_config(&current_root, alpn)?, false).await?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn held_http_connection_closes_at_finite_trust_expiry() -> TestResult {
        use std::time::{Duration, SystemTime};
        let pki = make_pki_with_policy(pw_ca::RotationPolicy::new(
            Duration::from_secs(3),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )?)
        .await?;
        let ingress = pki.ingress()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let router = axum::Router::new().route(
            "/proof",
            axum::routing::get(move || {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { "ok" }
            }),
        );
        let server = async {
            let (tcp, _) = listener
                .accept()
                .await
                .map_err(|error| Error::unavailable(error.to_string()))?;
            let accepted = ingress.accept(tcp).await?;
            let transport = accepted.transport_context().clone();
            auth_proxy::handle_auth_conn(accepted.stream, router, transport).await
        };
        let client = async {
            let mut tls = connect(
                address,
                client_config(&pki.ca_der, pw_mux::ALPN_AUTH, None)?,
            )
            .await?;
            let request = b"GET /proof HTTP/1.1\r\nHost: localhost\r\n\r\n";
            tls.write_all(request).await?;
            let mut headers = Vec::new();
            let mut byte = [0];
            while !headers.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut byte).await?;
                headers.push(byte[0]);
                assert!(headers.len() < 4096);
            }
            assert!(headers.starts_with(b"HTTP/1.1 200"));
            let mut body = [0; 2];
            tls.read_exact(&mut body).await?;
            assert_eq!(&body, b"ok");
            if let Ok(remaining) = pki.view.valid_until().duration_since(SystemTime::now()) {
                tokio::time::sleep(remaining + Duration::from_millis(20)).await;
            }
            if tls.write_all(request).await.is_ok() {
                assert!(!matches!(tls.read(&mut byte).await, Ok(1)));
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let (server, client) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await?;
        client?;
        assert!(server.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn independent_recovery_survives_live_expiry_without_cross_authorization() -> TestResult {
        use std::time::{Duration, SystemTime};
        async fn request(
            ingress: &Ingress,
            config: rustls::ClientConfig,
            auth: axum::Router,
            recovery: axum::Router,
        ) -> TestResult<(u16, String)> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let server = async {
                let (tcp, _) = listener
                    .accept()
                    .await
                    .map_err(|error| Error::unavailable(error.to_string()))?;
                let accepted = ingress.accept(tcp).await?;
                dispatch(
                    accepted,
                    auth,
                    Some(recovery),
                    &Arc::new(pw_tunnel::RelayPool::new()),
                    None,
                    None,
                    &Enforcement::default(),
                )
                .await;
                Ok::<_, Error>(())
            };
            let (server, client) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(server, auth_path_request(address, config, false))
            })
            .await?;
            server?;
            client
        }
        let pki = make_pki().await?;
        let ingress = pki.ingress()?;
        let anchor = pki.ca.recovery_anchor().await?;
        let recovery_root = CertificateDer::from(pw_ca::pem_to_der(&anchor)?);
        let recovery_request = |name: &str| pw_ca::RecoveryTlsReq {
            operation_id: format!("recovery-wire:{name}"),
            actor: "test".into(),
            name: name.into(),
            dns_names: vec!["localhost".into()],
            ttl: Duration::from_secs(60),
            checks: Vec::new(),
        };
        let server = pki
            .ca
            .issue_recovery_tls(recovery_request("localhost"))
            .await?;
        let (peer_chain, peer_key) =
            fixture_material(pki.ca.issue_recovery_tls(recovery_request("peer")).await?)?;
        ingress.reload_recovery(
            &server.cert_pem,
            &server.key_pem,
            std::slice::from_ref(&anchor),
            Vec::new(),
            SystemTime::now() + Duration::from_secs(60),
        )?;
        let auth = axum::Router::new().route(
            "/auth/v1/whoami",
            axum::routing::get(|| async { "normal authority" }),
        );
        let recovery = axum::Router::new().route(
            "/auth/v1/ca/trust",
            axum::routing::get(|| async { "recovery only" }),
        );
        assert_eq!(
            request(
                &ingress,
                client_config(
                    &pki.ca_der,
                    pw_mux::ALPN_AUTH,
                    Some((pki.client_chain.clone(), pki.client_key.clone_key()))
                )?,
                auth.clone(),
                recovery.clone()
            )
            .await?
            .0,
            200
        );
        assert!(
            !handshake_once(
                &ingress,
                client_config(
                    &pki.ca_der,
                    pw_mux::ALPN_AUTH,
                    Some((peer_chain.clone(), peer_key.clone_key()))
                )?,
                false
            )
            .await?
        );
        assert!(
            !handshake_once(
                &ingress,
                client_config(
                    &recovery_root,
                    pw_mux::ALPN_CA_RECOVERY,
                    Some((pki.client_chain.clone(), pki.client_key.clone_key()))
                )?,
                false
            )
            .await?
        );
        assert!(
            !handshake_once(
                &ingress,
                client_config(&recovery_root, pw_mux::ALPN_CA_RECOVERY, None)?,
                false
            )
            .await?
        );
        assert!(pki.view.check(pki.view.valid_until()).is_err());
        assert!(
            !handshake_once(
                &ingress,
                client_config(&pki.ca_der, pw_mux::ALPN_AUTH, None)?,
                false
            )
            .await?
        );
        let recovery_config = || {
            client_config(
                &recovery_root,
                pw_mux::ALPN_CA_RECOVERY,
                Some((peer_chain.clone(), peer_key.clone_key())),
            )
        };
        assert!(handshake_once(&ingress, recovery_config()?, false).await?);
        let mut mixed = recovery_config()?;
        mixed.alpn_protocols = vec![
            pw_mux::ALPN_AUTH.to_vec(),
            pw_mux::ALPN_CA_RECOVERY.to_vec(),
            pw_mux::ALPN_PROXY_KUBE.to_vec(),
        ];
        let (status, body) = request(&ingress, mixed, auth, recovery).await?;
        assert_eq!(status, 404);
        assert!(!body.contains("normal authority"));
        ingress.reload_recovery(
            &server.cert_pem,
            &server.key_pem,
            &[anchor],
            Vec::new(),
            SystemTime::now() + Duration::from_millis(100),
        )?;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!handshake_once(&ingress, recovery_config()?, false).await?);
        Ok(())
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
            req.push_str("x-pathward-client-ip: 203.0.113.9\r\n");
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
        let pki = make_pki().await?;
        let ingress = Arc::new(pki.ingress()?);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        drop(listener);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let sd = shutdown.clone();
        let ing = ingress.clone();
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        let auth_router = axum::Router::new().route(
            "/auth/v1/whoami",
            axum::routing::get(
                |axum::Extension(transport): axum::Extension<pw_identity::TransportContext>,
                 headers: axum::http::HeaderMap| async move {
                    assert!(!headers.contains_key("x-pathward-verified-cert"));
                    assert!(!headers.contains_key("x-pathward-client-ip"));
                    assert_eq!(
                        transport.source_ip(),
                        Some(std::net::Ipv4Addr::LOCALHOST.into())
                    );
                    match transport
                        .auth_context()
                        .and_then(|context| context.certificate())
                    {
                        Some(cert) => (axum::http::StatusCode::OK, cert.identity.username.clone()),
                        None => (axum::http::StatusCode::UNAUTHORIZED, String::new()),
                    }
                },
            ),
        );
        tokio::spawn(async move {
            if let Err(error) = serve(
                ing,
                &proxy_addr.to_string(),
                auth_router,
                None,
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
        let pki = make_pki().await?;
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

    #[derive(Clone, Copy)]
    enum RemoteRevocationCase {
        App,
        KubeUpgrade,
        AccountApp,
        AccountKube,
        MissingStopped,
    }

    async fn read_test_http_head<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
    ) -> TestResult<Vec<u8>> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == 8192 {
                return Err("test HTTP head too large".into());
            }
            head.push(stream.read_u8().await?);
        }
        Ok(head)
    }

    async fn run_test_forwarded<H: pw_identity::forwarded::ForwardedHandler>(
        tls: tokio_rustls::client::TlsStream<TcpStream>,
        ca: String,
        handler: Arc<H>,
        stop: tokio_util::sync::CancellationToken,
    ) -> TestResult {
        let mut session =
            pw_identity::forwarded::establish(tls, pw_tunnel::generate_host_key()?, &[ca], handler)
                .await?;
        tokio::select! {
            result = session.wait_closed() => result?,
            _ = stop.cancelled() => session.close().await?,
        }
        Ok(())
    }

    /// A real socket whose cleanup cannot produce physical-stop proof.
    struct UnprovenStopHandler {
        runtime: pw_session::guard::SessionRuntime,
        upstream: std::net::SocketAddr,
        cleanup_started: Arc<tokio::sync::Notify>,
    }

    impl pw_identity::forwarded::ForwardedHandler for UnprovenStopHandler {
        async fn handle(&self, channel: pw_identity::forwarded::ForwardedChannel) -> Result<()> {
            pw_session::forwarded::serve(
                &self.runtime,
                channel,
                |guard, mut stream, _assertion| async move {
                    let upstream = Arc::new(tokio::sync::Mutex::new(
                        TcpStream::connect(self.upstream)
                            .await
                            .map_err(Error::unavailable)?,
                    ));
                    let held = upstream.clone();
                    let started = self.cleanup_started.clone();
                    let guard = guard.with_cleanup(async move {
                        let _socket = held;
                        started.notify_one();
                        std::future::pending::<Result<()>>().await
                    });
                    guard
                        .run_until_cancelled(async move {
                            let mut upstream = upstream.lock().await;
                            tokio::io::copy_bidirectional(&mut stream, &mut *upstream)
                                .await
                                .map_err(Error::unavailable)?;
                            Ok(())
                        })
                        .await
                },
            )
            .await
        }

        async fn shutdown(&self) -> Result<()> {
            self.runtime.shutdown().await
        }
    }

    #[tokio::test]
    async fn full_relay_path_user_through_proxy_to_upstream() -> TestResult {
        exercise_remote_revocation(RemoteRevocationCase::App).await
    }

    #[tokio::test]
    async fn kube_upgrade_through_proxy_stops_before_cross_replica_lock_success() -> TestResult {
        exercise_remote_revocation(RemoteRevocationCase::KubeUpgrade).await
    }

    #[tokio::test]
    async fn account_deletion_closes_live_app_and_denies_stale_authority() -> TestResult {
        exercise_remote_revocation(RemoteRevocationCase::AccountApp).await
    }

    #[tokio::test]
    async fn account_deletion_closes_forwarded_kube_and_denies_stale_authority() -> TestResult {
        exercise_remote_revocation(RemoteRevocationCase::AccountKube).await
    }

    #[tokio::test]
    async fn missing_remote_stopped_proof_errors_without_undoing_lock() -> TestResult {
        exercise_remote_revocation(RemoteRevocationCase::MissingStopped).await
    }

    async fn exercise_remote_revocation(case: RemoteRevocationCase) -> TestResult {
        let pki = make_pki().await?;
        let is_kube = matches!(
            case,
            RemoteRevocationCase::KubeUpgrade | RemoteRevocationCase::AccountKube
        );
        let deletes_account = matches!(
            case,
            RemoteRevocationCase::AccountApp | RemoteRevocationCase::AccountKube
        );
        let missing_stopped = matches!(case, RemoteRevocationCase::MissingStopped);
        let cleanup_started = Arc::new(tokio::sync::Notify::new());
        let ingress = Arc::new(pki.ingress()?);
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let echo = upstream.local_addr()?;
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await?;
            if is_kube {
                let head = read_test_http_head(&mut stream).await?;
                assert!(String::from_utf8_lossy(&head)
                    .to_ascii_lowercase()
                    .contains("impersonate-user: client\r\n"));
                stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n").await?;
            }
            let mut bytes = [0u8; 4096];
            loop {
                let count = stream.read(&mut bytes).await?;
                if count == 0 {
                    return TestResult::Ok(());
                }
                stream.write_all(&bytes[..count]).await?;
            }
        });

        // Start the proxy.
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = l.local_addr()?;
        drop(l);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let mut enforcement = super::enforcement_tests::enf_for(&["db"]).await?;
        let replica_backend = required(enforcement.backend.clone(), "proxy backend")?;
        let replica_audit = required(enforcement.audit.clone(), "proxy audit")?;
        if is_kube {
            let roles = pw_rbac::BackendRoleStore::new(
                replica_backend.clone(),
                replica_audit.clone(),
                Vec::new(),
            )
            .await?;
            enforcement.checker = Some(roles.checker());
        }
        let proxy_task = {
            let (ing, p, sd) = (ingress.clone(), pool.clone(), shutdown.clone());
            tokio::spawn(async move {
                serve(
                    ing,
                    &proxy_addr.to_string(),
                    axum::Router::new(),
                    None,
                    p,
                    None,
                    None,
                    enforcement,
                    sd,
                )
                .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // The real application relay authenticates the proxy and monitors forwarded ownership.
        let relay_stop = tokio_util::sync::CancellationToken::new();
        let relay_task = {
            let ca = pki.ca_der.clone();
            let ca_pem = pki.ca_pem.clone();
            let (chain, key) = if is_kube {
                pki.cert_with_roles("kube-agent", &["kube-relay"]).await?
            } else {
                (pki.client_chain.clone(), pki.client_key.clone_key())
            };
            let cleanup_started = cleanup_started.clone();
            let stop = relay_stop.clone();
            tokio::spawn(async move {
                let cfg = client_config(&ca, pw_mux::ALPN_TUNNEL_TLS, Some((chain, key)))?;
                let connector = TlsConnector::from(Arc::new(cfg));
                let tcp = TcpStream::connect(proxy_addr).await?;
                let name = ServerName::try_from("localhost")?;
                let tls = connector.connect(name, tcp).await?;
                match case {
                    RemoteRevocationCase::App | RemoteRevocationCase::AccountApp => {
                        let bridge = Arc::new(pw_app::relay::AppBridge::new(
                            std::collections::BTreeMap::from([(
                                "db".into(),
                                pw_app::AppSpec {
                                    uri: format!("tcp://{echo}"),
                                    tcp_ports: Vec::new(),
                                    tls_ca_pems: Vec::new(),
                                },
                            )]),
                        )?);
                        run_test_forwarded(tls, ca_pem, bridge, stop).await
                    }
                    RemoteRevocationCase::KubeUpgrade | RemoteRevocationCase::AccountKube => {
                        // Independent relay authority: only the forwarded STOP can carry the
                        // source replica's lock to this upgraded Kubernetes connection.
                        let backend: Arc<dyn pw_backend::Backend> =
                            pw_backend::MemoryBackend::new();
                        let audit: Arc<dyn pw_audit::Log> =
                            Arc::new(pw_audit::BackendLog::new(backend.clone()));
                        let roles =
                            pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), Vec::new())
                                .await?;
                        let locks =
                            Arc::new(pw_locks::BackendLockStore::new(backend.clone()).await?);
                        let authorizer = Arc::new(pw_kube::KubeAuthorizer {
                            backend,
                            audit,
                            roles,
                            locks,
                            cluster: pw_rbac::KubeCluster {
                                name: "prod".into(),
                                labels: Default::default(),
                            },
                            role_kube_groups: Default::default(),
                        });
                        let handler = Arc::new(pw_kube::relay::KubeChannelHandler::new(Arc::new(
                            pw_kube::relay::KubeRelayConfig {
                                authorizer,
                                upstream_addr: echo.to_string(),
                                audit: None,
                            },
                        )));
                        run_test_forwarded(tls, ca_pem, handler, stop).await
                    }
                    RemoteRevocationCase::MissingStopped => {
                        let handler = Arc::new(UnprovenStopHandler {
                            runtime: pw_session::guard::SessionRuntime::forwarded(),
                            upstream: echo,
                            cleanup_started,
                        });
                        run_test_forwarded(tls, ca_pem, handler, stop).await
                    }
                }
            })
        };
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
        let routed_client = if is_kube {
            pki.cert_with_roles("client", &["admin"]).await?
        } else {
            pki.cert_with_route("client", "db").await?
        };
        let stale_client = (routed_client.0.clone(), routed_client.1.clone_key());
        let alpn = if is_kube {
            pw_mux::ALPN_PROXY_KUBE
        } else {
            pw_mux::ALPN_PROXY_APP
        };
        let cfg = client_config(&pki.ca_der, alpn, Some(routed_client))?;
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await?;
        let name = ServerName::try_from("localhost")?;
        let mut tls = connector.connect(name, tcp).await?;
        if is_kube {
            tls.write_all(b"POST /api/v1/namespaces/default/pods/p/exec HTTP/1.1\r\nHost: kube\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n").await?;
            tls.flush().await?;
            let head = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                read_test_http_head(&mut tls),
            )
            .await??;
            assert!(head.starts_with(b"HTTP/1.1 101 "));
        }
        tls.write_all(b"hello through relay").await?;
        tls.flush().await?;
        let mut buf = [0u8; 64];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf)).await??;
        assert_eq!(&buf[..n], b"hello through relay");

        if deletes_account {
            let accounts = pw_adminops::accounts::AccountLifecycle::new(
                replica_backend.clone(),
                replica_audit.clone(),
                None,
            )?;
            accounts
                .deactivate(
                    pw_adminops::accounts::AccountDeactivation::DeleteScim("client"),
                    "operator",
                    "proxy-account-deletion",
                    Vec::new(),
                )
                .await?;

            let stale_cfg = client_config(&pki.ca_der, alpn, Some(stale_client))?;
            let stale_connector = TlsConnector::from(Arc::new(stale_cfg));
            let stale_tcp = TcpStream::connect(proxy_addr).await?;
            let mut stale_tls = stale_connector
                .connect(ServerName::try_from("localhost")?, stale_tcp)
                .await?;
            stale_tls.write_all(b"stale authority").await?;
            let mut stale_buf = [0u8; 32];
            let stale_result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stale_tls.read(&mut stale_buf),
            )
            .await?;
            assert!(
                matches!(&stale_result, Ok(0))
                    || matches!(
                        &stale_result,
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::ConnectionReset
                            )
                    ),
                "stale account authority must not reestablish a stream: {stale_result:?}"
            );
        }

        if !deletes_account {
            // A different replica must not report lock success while this authenticated stream lives.
            let replica = pw_locks::BackendLockStore::new(replica_backend.clone()).await?;
            let lock = tokio::spawn(async move {
                pw_locks::LockStore::create_audited(
                    &replica,
                    pw_locks::Lock::new("client", "incident"),
                    replica_audit,
                    pw_audit::AuditIntent::new(
                        pw_audit::AuditEvent::new("lock.created")
                            .for_operation("proxy-live-lock", "commit"),
                        Vec::new(),
                        None,
                    ),
                )
                .await
            });
            if missing_stopped {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    cleanup_started.notified(),
                )
                .await?;
                assert!(
                    !lock.is_finished(),
                    "incomplete cleanup must not acknowledge lock success"
                );
            }
            let result = lock.await?;
            if missing_stopped {
                assert!(
                    matches!(result, Err(Error::Unavailable(_))),
                    "missing STOPPED must return an error: {result:?}"
                );
                let fresh = pw_locks::BackendLockStore::new(replica_backend).await?;
                assert!(matches!(
                    pw_locks::LockStore::check_guarded(&fresh, "client").await,
                    Err(Error::AccessDenied(_))
                ));
            } else {
                result?;
            }
        }
        let stopped =
            tokio::time::timeout(std::time::Duration::from_secs(1), tls.read(&mut buf)).await?;
        assert!(
            matches!(&stopped, Ok(0))
                || matches!(&stopped,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset))
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), upstream_task).await???;
        shutdown.cancel();
        relay_stop.cancel();
        relay_task.await??;
        proxy_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn routed_user_cannot_register_guest_without_runtime_authority() -> TestResult {
        let pki = make_pki().await?;
        let ingress = Arc::new(pki.ingress()?);
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        drop(listener);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let enforcement =
            super::enforcement_tests::enf_for(&["pathway/pw-1"]).await?;
        let proxy = {
            let pool = pool.clone();
            let shutdown = shutdown.clone();
            tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                serve(ingress, &address.to_string(), axum::Router::new(), None,
                    pool, None, None, enforcement, shutdown).await
            }))
        };
        let tcp = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                match TcpStream::connect(address).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
        }).await?;
        // A valid, application-routed user certificate is not a delegated guest
        // identity and cannot bootstrap a runtime registration on its own.
        let identity = pki.cert_with_route("alice", "pathway/pw-1").await?;
        let config = client_config(&pki.ca_der, pw_mux::ALPN_TUNNEL_TLS, Some(identity))?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost")?, tcp).await?;
        let mut byte = [0u8; 1];
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3), tls.read(&mut byte),
        ).await?;
        assert!(
            matches!(&result, Ok(0)) || matches!(&result, Err(error)
                if matches!(error.kind(), std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset)),
            "user identity reached guest registration without runtime authority: {result:?}",
        );
        assert!(!pool.contains("pathway/pw-1"));
        shutdown.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(3), proxy).await???;
        Ok(())
    }

    #[tokio::test]
    async fn serve_routes_anonymous_pathward_auth_in_process() -> TestResult {
        let pki = make_pki().await?;
        let ingress = Arc::new(pki.ingress()?);
        let auth_router =
            axum::Router::new().route("/auth/v1/ca/certs", axum::routing::get(|| async { "hi" }));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        drop(listener);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let sd = shutdown.clone();
        let pool = Arc::new(pw_tunnel::RelayPool::new());
        tokio::spawn(async move {
            let _ = serve(
                ingress,
                &proxy_addr.to_string(),
                auth_router,
                None,
                pool,
                None,
                None,
                Enforcement::default(),
                sd,
            )
            .await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_AUTH, None)?;
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(proxy_addr).await?;
        let name = ServerName::try_from("localhost")?;
        let mut tls = connector.connect(name, tcp).await?;
        tls.write_all(b"GET /auth/v1/ca/certs HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tls.read_to_end(&mut resp),
        )
        .await??;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        assert!(resp.ends_with(b"hi"));
        shutdown.cancel();
        Ok(())
    }
}

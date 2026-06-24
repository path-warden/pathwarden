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

use pw_errs::{Error, Result};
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
}

/// The proxy's port-443 ingress.
pub struct Ingress {
    tunnel_cfg: Arc<ServerConfig>,
    open_cfg: Arc<ServerConfig>,
}

impl Ingress {
    /// Build the ingress from the proxy's server certificate chain/key and the cluster CA used to
    /// verify relay client certificates. Returns an error when the cluster CA is absent — tunnel
    /// mTLS must never run unverified (Requirement 1.6).
    pub fn new(
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        cluster_ca: Option<RootCertStore>,
    ) -> Result<Self> {
        let roots = cluster_ca.ok_or_else(|| {
            Error::bad_parameter(
                "proxy: cluster CA certs required for tunnel mTLS; refusing to serve unverified",
            )
        })?;
        let roots = Arc::new(roots);
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        // Tunnel connections require a verified client cert.
        let tunnel_verifier =
            WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(|e| Error::internal(format!("tunnel verifier: {e}")))?;
        let mut tunnel_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::internal(format!("tls versions: {e}")))?
            .with_client_cert_verifier(tunnel_verifier)
            .with_single_cert(server_chain.clone(), server_key.clone_key())
            .map_err(|e| Error::internal(format!("tunnel server cert: {e}")))?;
        tunnel_cfg.alpn_protocols = pw_mux::tunnel_alpns();

        // Everything else: client cert optional (browser-compatible).
        let open_verifier =
            WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
                .allow_unauthenticated()
                .build()
                .map_err(|e| Error::internal(format!("open verifier: {e}")))?;
        let mut open_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::internal(format!("tls versions: {e}")))?
            .with_client_cert_verifier(open_verifier)
            .with_single_cert(server_chain, server_key)
            .map_err(|e| Error::internal(format!("open server cert: {e}")))?;
        open_cfg.alpn_protocols = pw_mux::open_alpns();

        Ok(Ingress {
            tunnel_cfg: Arc::new(tunnel_cfg),
            open_cfg: Arc::new(open_cfg),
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

        let mut roots = RootCertStore::empty();
        for pem in ca_pems {
            let mut reader = std::io::BufReader::new(pem.as_bytes());
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
            }
        }
        Ingress::new(chain, key, Some(roots))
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
            self.tunnel_cfg.clone()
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

/// Serve the proxy ingress on `listen_addr`, routing each accepted connection by negotiated ALPN.
/// Currently routes `pathward-auth` to the auth service via [`auth_proxy::handle_auth_conn`]; other
/// ALPNs are accepted but logged as unhandled until their handlers are wired.
pub async fn serve(
    ingress: Arc<Ingress>,
    listen_addr: &str,
    auth_addr: String,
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
                tokio::spawn(async move {
                    match ingress.accept(tcp).await {
                        Ok(accepted) => {
                            let route = accepted.alpn().and_then(pw_mux::route_for);
                            match route {
                                Some(pw_mux::Route::Auth) => {
                                    if let Err(e) =
                                        auth_proxy::handle_auth_conn(accepted.stream, &auth_addr).await
                                    {
                                        tracing::debug!("auth proxy: {e}");
                                    }
                                }
                                other => {
                                    tracing::debug!(?other, "proxy: no handler wired for ALPN");
                                }
                            }
                        }
                        Err(e) => tracing::debug!("proxy tls accept: {e}"),
                    }
                });
            }
        }
    }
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
                Some(cluster_roots(&pki.ca_der)),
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
        let result = Ingress::new(pki.server_chain, pki.server_key, None);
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
    async fn open_alpn_without_client_cert_succeeds() {
        let pki = make_pki();
        let (addr, _ing) = spawn_ingress(&pki).await;
        // Browser-style: h2 ALPN, no client cert -> must succeed.
        let cfg = client_config(&pki.ca_der, pw_mux::ALPN_H2, None);
        let got = handshake_read_byte(addr, cfg).await;
        assert_eq!(
            got.ok().flatten(),
            Some(1),
            "optional-cert client must complete the session"
        );
    }

    #[tokio::test]
    async fn serve_routes_pathward_auth_to_upstream() {
        let pki = make_pki();
        let ingress = Arc::new(
            Ingress::new(
                pki.server_chain.clone(),
                pki.server_key.clone_key(),
                Some(cluster_roots(&pki.ca_der)),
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
        tokio::spawn(async move {
            let _ = serve(ing, &proxy_addr.to_string(), auth_addr, sd).await;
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

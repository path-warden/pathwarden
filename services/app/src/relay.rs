//! Application relay: the runnable reverse-tunnel relay (design.md §2.4, §3.10; Requirement 10, 13).
//!
//! The relay dials the proxy over `pathward-tunnel-tls` (mTLS) and runs the inner SSH server
//! ([`pw_tunnel::serve_relay`]). Each channel's app-certificate header is verified against the
//! cluster CA ([`AppCertVerifier`]) and bridged to the configured upstream ([`AppDialer`]). The
//! reconnect loop re-establishes the tunnel with backoff.

use crate::http_proxy::serve_http;
use crate::{pick_dial_target, AppSpec};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::RouteToApp;
use pw_tunnel::{ChannelBridge, ChannelVerifier, RelayConfig, RwStream};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const ALPN_TUNNEL_TLS: &[u8] = b"pathward-tunnel-tls";

/// Verifies a forwarded app certificate against the cluster CA and extracts its route.
pub struct AppCertVerifier {
    /// Cluster CA certificates in DER form.
    ca_der: Vec<Vec<u8>>,
}

impl AppCertVerifier {
    /// Build from cluster CA certificates in PEM form.
    pub fn from_pem(ca_pems: &[String]) -> Result<Self> {
        let mut ca_der = Vec::new();
        for pem in ca_pems {
            ca_der.push(pem_to_der(pem)?);
        }
        Ok(AppCertVerifier { ca_der })
    }
}

#[async_trait]
impl ChannelVerifier for AppCertVerifier {
    async fn verify(&self, cert_der: &[u8]) -> Result<RouteToApp> {
        use x509_parser::prelude::*;

        let (_, leaf) = X509Certificate::from_der(cert_der)
            .map_err(|e| Error::bad_parameter(format!("app cert parse: {e}")))?;

        // Must be signed by one of the cluster CAs (defense-in-depth: the cert already traveled
        // inside the proxy's verified mTLS tunnel).
        let mut signed_by_ca = false;
        for ca in &self.ca_der {
            let (_, ca_cert) = X509Certificate::from_der(ca)
                .map_err(|error| Error::internal(format!("configured app CA parse: {error}")))?;
            if leaf.verify_signature(Some(ca_cert.public_key())).is_ok() {
                signed_by_ca = true;
                break;
            }
        }
        if !signed_by_ca {
            return Err(Error::access_denied("app cert not signed by cluster CA"));
        }
        if !leaf.validity().is_valid() {
            return Err(Error::access_denied("app cert expired"));
        }

        pw_identity::parse_cert_der(cert_der)?
            .route_to_app
            .ok_or_else(|| Error::bad_parameter("app cert missing route"))
    }
}

/// Bridges a verified channel to the configured app upstream: a raw TCP copy for `tcp://` apps, or
/// an HTTP reverse-proxy (with JWT injection) for `http(s)://` apps.
pub struct AppBridge {
    apps: BTreeMap<String, AppSpec>,
    /// JWT injected into HTTP upstream requests; production fetches a per-session token from auth.
    app_jwt: String,
}

impl AppBridge {
    pub fn new(apps: BTreeMap<String, AppSpec>) -> Self {
        AppBridge {
            apps,
            app_jwt: String::new(),
        }
    }

    /// Set the app JWT injected into HTTP upstream requests.
    pub fn with_jwt(mut self, jwt: impl Into<String>) -> Self {
        self.app_jwt = jwt.into();
        self
    }
}

#[async_trait]
impl ChannelBridge for AppBridge {
    async fn bridge(&self, mut stream: Box<dyn RwStream>, route: RouteToApp) -> Result<()> {
        let spec = self
            .apps
            .get(&route.name)
            .ok_or_else(|| Error::not_found(format!("unknown app: {}", route.name)))?;
        let target = pick_dial_target(spec, route.target_port)?;
        let addr = authority_of(&target);

        if spec.uri.starts_with("http://") || spec.uri.starts_with("https://") {
            // HTTP app: terminate HTTP/1.1 and inject the app JWT on every request.
            serve_http(&mut *stream, &addr, &self.app_jwt, &route.name).await
        } else {
            // TCP app: raw bidirectional copy.
            let mut upstream = TcpStream::connect(&addr)
                .await
                .map_err(|e| Error::unavailable(format!("dial upstream {addr}: {e}")))?;
            tokio::io::copy_bidirectional(&mut *stream, &mut upstream)
                .await
                .map_err(|e| Error::unavailable(format!("tcp bridge: {e}")))?;
            Ok(())
        }
    }
}

/// Strip the `scheme://` and any path from a URI, leaving `host:port` for dialing.
fn authority_of(uri: &str) -> String {
    let rest = uri.split_once("://").map(|(_, r)| r).unwrap_or(uri);
    rest.split('/').next().unwrap_or(rest).to_string()
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| Error::bad_parameter("ca pem: no certificate"))?
        .map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
    Ok(cert.as_ref().to_vec())
}

/// Build the relay's mTLS client config for dialing the proxy tunnel listener.
fn tunnel_client_config(
    relay_cert_pem: &str,
    relay_key_pem: &str,
    ca_pems: &[String],
) -> Result<ClientConfig> {
    // The shared client-config builder (fail-closed on empty roots / missing key).
    pw_tls::client_config(
        ca_pems,
        Some((relay_cert_pem, relay_key_pem)),
        &[ALPN_TUNNEL_TLS],
    )
}

/// Dial the proxy once and serve the relay's SSH transport until the tunnel closes.
pub async fn connect_and_serve(
    proxy_addr: &str,
    proxy_sni: &str,
    relay_cert_pem: &str,
    relay_key_pem: &str,
    ca_pems: &[String],
    apps: BTreeMap<String, AppSpec>,
) -> Result<()> {
    let config = tunnel_client_config(relay_cert_pem, relay_key_pem, ca_pems)?;
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(proxy_sni.to_string())
        .map_err(|e| Error::bad_parameter(format!("proxy sni {proxy_sni}: {e}")))?;
    let tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| Error::unavailable(format!("dial proxy {proxy_addr}: {e}")))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| Error::unavailable(format!("tunnel tls: {e}")))?;

    let relay_cfg = Arc::new(RelayConfig {
        verifier: Arc::new(AppCertVerifier::from_pem(ca_pems)?),
        bridge: Arc::new(AppBridge::new(apps)),
    });
    let host_key = pw_tunnel::generate_host_key()?;
    pw_tunnel::serve_relay(tls, host_key, relay_cfg).await
}

/// Run the relay with a reconnect loop (backoff 1s→60s) until `shutdown` fires.
pub async fn run_relay(
    proxy_addr: String,
    proxy_sni: String,
    relay_cert_pem: String,
    relay_key_pem: String,
    ca_pems: Vec<String>,
    apps: BTreeMap<String, AppSpec>,
    shutdown: CancellationToken,
) -> Result<()> {
    // The shared reconnect primitive drives dial+backoff+shutdown; we clone per attempt so the future
    // is self-owned (the helper holds the closure across the whole loop).
    pw_tunnel::run_reconnecting(shutdown, pw_tunnel::Backoff::default(), || {
        let (pa, ps, cert, key, ca, apps) = (
            proxy_addr.clone(),
            proxy_sni.clone(),
            relay_cert_pem.clone(),
            relay_key_pem.clone(),
            ca_pems.clone(),
            apps.clone(),
        );
        async move { connect_and_serve(&pa, &ps, &cert, &key, &ca, apps).await }
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::{required, TestResult};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn ca_and_app_cert(route_port: u16) -> TestResult<(CertAuthority, String, Vec<u8>)> {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let pair = ca
            .issue_tls(TlsCertReq {
                username: "alice".into(),
                roles: vec!["viewer".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: Some(RouteToApp {
                    name: "echo".into(),
                    session_id: "s".into(),
                    target_port: route_port,
                    cluster: "test".into(),
                }),
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
            })
            .await?;
        let der = pw_ca::pem_to_der(&pair.cert_pem)?;
        let ca_pem = required(
            ca.ca_certs(CaType::Tls).await?.into_iter().next(),
            "test CA certificate",
        )?;
        Ok((ca, ca_pem, der))
    }

    #[tokio::test]
    async fn verifier_accepts_ca_signed_cert_and_extracts_route() -> TestResult {
        let (_ca, ca_pem, app_der) = ca_and_app_cert(0).await?;
        let verifier = AppCertVerifier::from_pem(&[ca_pem])?;
        let route = verifier.verify(&app_der).await?;
        assert_eq!(route.name, "echo");
        Ok(())
    }

    #[tokio::test]
    async fn verifier_rejects_cert_from_other_ca() -> TestResult {
        let (_ca, _ca_pem, app_der) = ca_and_app_cert(0).await?;
        // A verifier trusting a *different* CA must reject the cert.
        let other = CertAuthority::new("other", Encryptor::from_master(b"x")?)?;
        let other_ca_pem = required(
            other.ca_certs(CaType::Tls).await?.into_iter().next(),
            "other CA certificate",
        )?;
        let verifier = AppCertVerifier::from_pem(&[other_ca_pem])?;
        assert!(matches!(
            verifier.verify(&app_der).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    fn route(name: &str) -> RouteToApp {
        RouteToApp {
            name: name.into(),
            session_id: "s".into(),
            target_port: 0,
            cluster: "test".into(),
        }
    }

    #[tokio::test]
    async fn bridge_tcp_app_to_upstream() -> TestResult {
        // Upstream echo on a fixed port.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            let result: TestResult = async {
                let (mut sock, _) = listener.accept().await?;
                let mut buf = [0u8; 16];
                let n = sock.read(&mut buf).await?;
                sock.write_all(&buf[..n]).await?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "app relay echo fixture stopped");
            }
        });

        let mut apps = BTreeMap::new();
        apps.insert(
            "echo".to_string(),
            AppSpec {
                uri: format!("tcp://127.0.0.1:{port}"),
                tcp_ports: Vec::new(),
            },
        );
        let bridge = AppBridge::new(apps);

        // The channel side is one end of a duplex; bridge the other end to the upstream.
        let (mut client, server) = tokio::io::duplex(1024);
        let handle =
            tokio::spawn(async move { bridge.bridge(Box::new(server), route("echo")).await });
        client.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        drop(client);
        handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn bridge_rejects_unknown_app() -> TestResult {
        let bridge = AppBridge::new(BTreeMap::new());
        let (_client, server) = tokio::io::duplex(64);
        assert!(matches!(
            bridge.bridge(Box::new(server), route("nope")).await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    #[test]
    fn authority_of_strips_scheme_and_path() {
        assert_eq!(authority_of("tcp://host:5432"), "host:5432");
        assert_eq!(authority_of("http://host:8080/path"), "host:8080");
        assert_eq!(authority_of("host:9000"), "host:9000");
    }
}

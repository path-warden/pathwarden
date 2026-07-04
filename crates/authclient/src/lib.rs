//! Shared auth API client over ALPN `pathward-auth` with CA bootstrap (design.md §3.6; Requirement 2).
//!
//! Non-proxy services reach the auth API only via `proxy_addr`: this client dials it with ALPN
//! `pathward-auth` and speaks plain HTTP/1.1 over the resulting TLS connection (the proxy
//! TCP-proxies it to auth). On first start a service has no cluster CA, so the very first CA-fetch
//! call runs with certificate-chain verification disabled (bootstrap only); [`Client::set_ca`] then
//! upgrades to full verification for every later call.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod noverify;

use arc_swap::ArcSwap;
use pw_errs::{Error, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const ALPN_AUTH: &[u8] = b"pathward-auth";

/// A minimal HTTP response: status code and body bytes.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    /// Map a non-2xx response to the matching [`Error`]; 2xx returns the body.
    pub fn into_result(self) -> Result<Vec<u8>> {
        match self.status {
            200..=299 => Ok(self.body),
            400 => Err(Error::bad_parameter(self.body_text())),
            401 => Err(Error::unauthenticated(self.body_text())),
            403 => Err(Error::access_denied(self.body_text())),
            404 => Err(Error::not_found(self.body_text())),
            409 => Err(Error::already_exists(self.body_text())),
            503 => Err(Error::unavailable(self.body_text())),
            other => Err(Error::internal(format!("unexpected status {other}"))),
        }
    }
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

type ClientAuth = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// The shared auth API client.
pub struct Client {
    proxy_addr: String,
    client_auth: Option<ClientAuth>,
    config: ArcSwap<ClientConfig>,
}

impl Client {
    /// Construct a client. `ca_pem == None` enables the bootstrap (chain-verification-disabled)
    /// mode for the initial CA fetch; pass the client cert/key for mTLS once available.
    pub fn new(
        proxy_addr: impl Into<String>,
        client_auth: Option<ClientAuth>,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self> {
        let config = build_config(ca_pem, &client_auth)?;
        Ok(Client {
            proxy_addr: proxy_addr.into(),
            client_auth,
            config: ArcSwap::from_pointee(config),
        })
    }

    /// Build a client that authenticates by presenting `cert_pem`/`key_pem` as its TLS client
    /// certificate (mTLS), verifying the proxy against `ca_pem`. This is the client half of the
    /// trusted-header model: the proxy CA-verifies the presented certificate and injects the verified
    /// identity downstream, so callers no longer send an `Authorization: Bearer` credential — proof of
    /// possession comes from the TLS handshake, not a copyable header (Requirement 1.3-1.4).
    pub fn with_identity(
        proxy_addr: impl Into<String>,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &[u8],
    ) -> Result<Self> {
        let mut chain = Vec::new();
        let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut cert_reader) {
            chain.push(cert.map_err(|e| Error::bad_parameter(format!("client cert pem: {e}")))?);
        }
        if chain.is_empty() {
            return Err(Error::bad_parameter("client cert pem: no certificates"));
        }
        let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| Error::bad_parameter(format!("client key pem: {e}")))?
            .ok_or_else(|| Error::bad_parameter("client key pem: no private key"))?;
        Client::new(proxy_addr, Some((chain, key)), Some(ca_pem))
    }

    /// Upgrade to full verification against the cluster CA. Called after the bootstrap CA fetch.
    pub fn set_ca(&self, ca_pem: &[u8]) -> Result<()> {
        let config = build_config(Some(ca_pem), &self.client_auth)?;
        self.config.store(Arc::new(config));
        Ok(())
    }

    /// Perform a request, returning the parsed response.
    pub async fn do_req(&self, method: http::Method, path: &str, body: &[u8]) -> Result<Response> {
        self.do_with_headers(method, path, body, &[]).await
    }

    /// Perform a request with extra headers (e.g. `Authorization`).
    pub async fn do_with_headers(
        &self,
        method: http::Method,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<Response> {
        let host = self
            .proxy_addr
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&self.proxy_addr)
            .to_string();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| Error::bad_parameter(format!("invalid server name {host}: {e}")))?;

        let connector = TlsConnector::from(self.config.load_full());
        let tcp = TcpStream::connect(&self.proxy_addr)
            .await
            .map_err(|e| Error::unavailable(format!("dial {}: {e}", self.proxy_addr)))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| Error::unavailable(format!("tls handshake: {e}")))?;

        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            method.as_str(),
            path,
            host,
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| Error::unavailable(format!("write request: {e}")))?;
        tls.write_all(body)
            .await
            .map_err(|e| Error::unavailable(format!("write body: {e}")))?;
        tls.flush()
            .await
            .map_err(|e| Error::unavailable(format!("flush: {e}")))?;

        let mut raw = Vec::new();
        tls.read_to_end(&mut raw)
            .await
            .map_err(|e| Error::unavailable(format!("read response: {e}")))?;
        parse_response(&raw)
    }
}

fn build_config(ca_pem: Option<&[u8]>, client_auth: &Option<ClientAuth>) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?;

    let verified = match ca_pem {
        Some(pem) => {
            let mut roots = RootCertStore::empty();
            let mut reader = std::io::BufReader::new(pem);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
            }
            builder.with_root_certificates(roots)
        }
        // SECURITY: bootstrap only — chain/name verification is disabled for the first CA fetch,
        // before the cluster CA is known. set_ca() upgrades every subsequent call.
        None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(noverify::NoVerify::new(provider))),
    };

    let mut config = match client_auth {
        Some((chain, key)) => {
            let key = key
                .clone_key();
            verified
                .with_client_auth_cert(chain.clone(), key)
                .map_err(|e| Error::internal(format!("client auth cert: {e}")))?
        }
        None => verified.with_no_client_auth(),
    };
    config.alpn_protocols = vec![ALPN_AUTH.to_vec()];
    Ok(config)
}

fn parse_response(raw: &[u8]) -> Result<Response> {
    let sep = b"\r\n\r\n";
    let split = raw
        .windows(sep.len())
        .position(|w| w == sep)
        .ok_or_else(|| Error::internal("malformed HTTP response (no header terminator)"))?;
    let head = &raw[..split];
    let body = raw[split + sep.len()..].to_vec();

    let first_line = head
        .split(|&b| b == b'\n')
        .next()
        .ok_or_else(|| Error::internal("empty HTTP response"))?;
    let line = String::from_utf8_lossy(first_line);
    // "HTTP/1.1 200 OK"
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::internal(format!("bad status line: {line}")))?;
    Ok(Response { status, body })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn server_cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        (vec![der], key, cert_pem)
    }

    async fn start_server(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> std::net::SocketAddr {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![ALPN_AUTH.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let body = b"{\"ok\":true}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn client_dials_alpn_and_reads_response() {
        let (chain, key, ca_pem) = server_cert();
        let addr = start_server(chain, key).await;
        // proxy_addr host "localhost" resolves to 127.0.0.1 and matches the cert SAN + SNI.
        let client =
            Client::new(format!("localhost:{}", addr.port()), None, Some(ca_pem.as_bytes()))
                .unwrap();
        let resp = client
            .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ok\":true}");
    }

    #[tokio::test]
    async fn bootstrap_mode_connects_without_known_ca() {
        let (chain, key, _ca_pem) = server_cert();
        let addr = start_server(chain, key).await;
        // ca_pem = None: bootstrap verifier accepts the unknown self-signed server cert.
        let client = Client::new(format!("localhost:{}", addr.port()), None, None).unwrap();
        let resp = client
            .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
    }

    #[test]
    fn parse_response_extracts_status_and_body() {
        let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nlocked";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, b"locked");
        assert!(matches!(
            resp.into_result(),
            Err(Error::AccessDenied(_))
        ));
    }

    #[test]
    fn set_ca_upgrades_config() {
        let (_chain, _key, ca_pem) = server_cert();
        let client = Client::new("localhost:443", None, None).unwrap();
        assert!(client.set_ca(ca_pem.as_bytes()).is_ok());
    }

    #[test]
    fn with_identity_builds_mtls_client_from_pems() {
        let ck = rcgen::generate_simple_self_signed(vec!["bot".to_string()]).unwrap();
        let cert_pem = ck.cert.pem();
        let key_pem = ck.key_pair.serialize_pem();
        let (_c, _k, ca_pem) = server_cert();
        assert!(
            Client::with_identity("localhost:443", &cert_pem, &key_pem, ca_pem.as_bytes()).is_ok()
        );
    }

    #[test]
    fn with_identity_rejects_empty_cert() {
        let ck = rcgen::generate_simple_self_signed(vec!["bot".to_string()]).unwrap();
        let key_pem = ck.key_pair.serialize_pem();
        let (_c, _k, ca_pem) = server_cert();
        assert!(matches!(
            Client::with_identity("localhost:443", "", &key_pem, ca_pem.as_bytes()),
            Err(Error::BadParameter(_))
        ));
    }

    /// Build a CA and a server cert signed by it, returning `(ca_pem, chain, key)`.
    fn ca_signed_server(sans: Vec<String>) -> (String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut cap = CertificateParams::new(Vec::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test CA");
        cap.distinguished_name = dn;
        cap.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = cap.self_signed(&ca_key).unwrap();
        let srv_key = KeyPair::generate().unwrap();
        let srv = CertificateParams::new(sans).unwrap().signed_by(&srv_key, &ca, &ca_key).unwrap();
        (
            ca.pem(),
            vec![CertificateDer::from(srv.der().to_vec())],
            PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
        )
    }

    #[tokio::test]
    async fn set_ca_pins_every_cert_in_a_bundle_for_rotation_grace() {
        // Rotation grace: two active CAs. The server presents a cert signed by the *second*. A client
        // that pins the concatenated bundle must still trust it — the regression guard for the
        // first-cert-only pinning bug the agents had (Requirement 10.2).
        let (ca_old_pem, _c, _k) = ca_signed_server(vec!["old".to_string()]);
        let (ca_new_pem, chain, key) = ca_signed_server(vec!["localhost".to_string()]);
        let addr = start_server(chain, key).await;
        let client = Client::new(format!("localhost:{}", addr.port()), None, None).unwrap();
        // Pin BOTH active CAs as a newest-first bundle (as `ca_certs` returns and the agents now join).
        client
            .set_ca(format!("{ca_new_pem}\n{ca_old_pem}").as_bytes())
            .unwrap();
        let resp = client
            .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
            .await
            .unwrap();
        assert_eq!(resp.status, 200, "server cert signed by the 2nd active CA must be trusted");
    }
}

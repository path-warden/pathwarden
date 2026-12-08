//! Trusted CP-side connector for internal application egress.
//!
//! This module deliberately has no fallback to an owner string, a guest supplied certificate, or a
//! synthetic [`AuthContext`].  The issuer is an authority-bound composition seam: its production
//! implementation must retain the source context and perform the reviewed app issuance operation.

use async_trait::async_trait;
use pw_backend::authority::AdmissionChecks;
use pw_ca::{CaType, CertPair, Issuer};
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, TransportContext};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::net::TcpStream;
use tokio_rustls::{client::TlsStream, TlsConnector};

/// Exact destination selected by an authoritative egress policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppEgressTarget {
    pub canonical_name: String,
    pub target_port: u16,
}

/// Source-bound app credential issuer.
///
/// Implementations MUST generate a fresh key in the CP, bind the request to `source`, and invoke
/// the existing reviewed app issuance path (including catalog, RBAC, CA and audit conditions).
/// The returned key is consumed only by [`TrustedAppConnector`] and is never serialized into an
/// egress request or sent to a guest/host.
#[async_trait]
pub trait AppCredentialIssuer: Send + Sync {
    async fn issue(
        &self,
        source: &AuthContext,
        target: &AppEgressTarget,
        operation_id: &str,
        expires_at: SystemTime,
        checks: AdmissionChecks,
        connection: &TcpStream,
    ) -> Result<CertPair>;
}

/// Connects an admitted source to the configured trusted proxy application ingress.
pub struct TrustedAppConnector<I> {
    issuer: Arc<I>,
    ingress: SocketAddr,
    server_name: ServerName<'static>,
    ca: Arc<dyn Issuer>,
}

impl<I> TrustedAppConnector<I>
where
    I: AppCredentialIssuer + 'static,
{
    pub fn new(
        issuer: Arc<I>,
        ingress: SocketAddr,
        server_name: impl Into<String>,
        ca: Arc<dyn Issuer>,
    ) -> Result<Self> {
        let server_name: String = server_name.into();
        let server_name = ServerName::try_from(server_name)
            .map_err(|error| Error::bad_parameter(format!("application ingress name: {error}")))?;
        Ok(Self { issuer, ingress, server_name, ca })
    }

    /// Issue and use one scoped credential, then establish verified mTLS to proxy ingress.
    pub async fn connect(
        &self,
        source: &AuthContext,
        target: AppEgressTarget,
        operation_id: &str,
        runtime_expires_at: SystemTime,
        mut checks: AdmissionChecks,
    ) -> Result<TlsStream<TcpStream>> {
        if target.canonical_name.is_empty() || target.target_port == 0 {
            return Err(Error::access_denied(
                "internal application requires canonical name and non-zero target port",
            ));
        }
        if operation_id.is_empty() {
            return Err(Error::bad_parameter("application operation id is empty"));
        }
        let now = SystemTime::now();
        if runtime_expires_at <= now || source.expires_at() <= now || source.source_expires_at() <= now {
            return Err(Error::access_denied("application egress authority expired"));
        }
        let trust = self.ca.trust_view(CaType::Tls).await?;
        checks.add_conditions(trust.authority_checks());
        let tcp = TcpStream::connect(self.ingress).await.map_err(Error::unavailable)?;
        let local_ip = tcp.local_addr().map_err(Error::unavailable)?.ip();
        let pair = self
            .issuer
            .issue(source, &target, operation_id, runtime_expires_at, checks, &tcp)
            .await?;
        let cert_der = pw_ca::pem_to_der(&pair.cert_pem)?;
        let issued = TransportContext::from_verified_der(
            &cert_der,
            trust.public_keys(),
            Some(local_ip),
        )?;
        let issued = issued
            .auth_context()
            .ok_or_else(|| Error::unauthenticated("issued app credential has no authenticated context"))?;
        let route = issued
            .certificate()
            .and_then(|identity| identity.route_to_app.clone())
            .ok_or_else(|| Error::access_denied("issued credential is not app scoped"))?;
        if route.name != target.canonical_name || route.target_port != target.target_port {
            return Err(Error::access_denied("issued app scope does not match destination"));
        }
        let source_cluster = source.certificate().map_or("", |identity| identity.cluster.as_str());
        if route.cluster != source_cluster || issued.identity().username != source.identity().username {
            return Err(Error::access_denied("issued app credential changed source identity"));
        }
        if issued.certificate().and_then(|identity| identity.pinned_ip) != Some(local_ip) {
            return Err(Error::access_denied("issued app credential is not bound to the CP connection"));
        }
        let cap = runtime_expires_at.min(source.expires_at()).min(source.source_expires_at());
        if issued.expires_at() <= now || issued.expires_at() > cap {
            return Err(Error::access_denied("issued app credential exceeds source lifetime"));
        }

        let mut roots = RootCertStore::empty();
        for pem in trust.public_keys() {
            for certificate in rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes())) {
                roots.add(certificate.map_err(Error::bad_parameter)?)
                    .map_err(Error::bad_parameter)?;
            }
        }
        if roots.is_empty() {
            return Err(Error::bad_parameter("application ingress CA has no certificates"));
        }
        let certs = rustls_pemfile::certs(&mut Cursor::new(pair.cert_pem.as_bytes()))
            .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(Error::bad_parameter)?;
        if certs.is_empty() {
            return Err(Error::bad_parameter("issued app certificate is empty"));
        }
        let mut key_reader = Cursor::new(pair.key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(Error::bad_parameter)?
            .ok_or_else(|| Error::bad_parameter("issued app private key is empty"))?;
        let mut config = ClientConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| Error::internal(format!("application TLS versions: {error}")))?
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .map_err(|error| Error::internal(format!("application client TLS config: {error}")))?;
        config.alpn_protocols = vec![pw_mux::ALPN_PROXY_APP.to_vec()];
        let tls = TlsConnector::from(Arc::new(config))
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|error| Error::unavailable(format!("application ingress TLS: {error}")))?;
        if tls.get_ref().1.alpn_protocol() != Some(pw_mux::ALPN_PROXY_APP) {
            return Err(Error::unavailable(
                "application ingress negotiated an unexpected ALPN",
            ));
        }
        Ok(tls)
    }
}


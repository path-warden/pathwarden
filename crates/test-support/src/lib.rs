#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use async_trait::async_trait;
use pw_ca::{Issuer, TlsCertReq};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// Drive a genuine rustls client/server handshake over an in-memory transport and derive the
/// possession-backed transport context from the completed server connection.
pub async fn transport_context(
    server: rustls::ServerConfig,
    client: rustls::ClientConfig,
    server_name: &str,
    source_ip: Option<std::net::IpAddr>,
) -> TestResult<pw_identity::TransportContext> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
    let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
    let name = rustls::pki_types::ServerName::try_from(server_name.to_string())?;
    let _client_stream = connector.connect(name, client_io).await?;
    let server_stream = server_task.await??;
    let connection = server_stream.get_ref().1;
    Ok(pw_identity::TransportContext::from_tls(
        connection, source_ip,
    )?)
}

/// Issue a server certificate and build a possession-backed context for the supplied client pair.
pub async fn certificate_transport(
    ca: &dyn Issuer,
    pair: &pw_ca::CertPair,
) -> TestResult<pw_identity::TransportContext> {
    let server = ca
        .issue_tls(TlsCertReq {
            operation_id: format!(
                "test-support-server-{}",
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
            ),
            actor: "test-support".into(),
            username: "pathway.test".into(),
            roles: vec!["server".into()],
            traits: Default::default(),
            cluster: "test".into(),
            ttl: Duration::from_secs(3600),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            host_binding: None,
            checks: Vec::new(),
        })
        .await?;
    let mut server_certs = std::io::BufReader::new(server.cert_pem.as_bytes());
    let server_chain = rustls_pemfile::certs(&mut server_certs).collect::<Result<Vec<_>, _>>()?;
    let mut server_key = std::io::BufReader::new(server.key_pem.as_bytes());
    let server_key = rustls_pemfile::private_key(&mut server_key)?
        .ok_or_else(|| std::io::Error::other("server certificate key is missing"))?;
    let mut roots = rustls::RootCertStore::empty();
    for pem in ca.ca_certs(pw_ca::CaType::Tls).await? {
        let mut reader = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            roots.add(cert?)?;
        }
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        pw_tls::crypto_provider(),
    ).build()?;
    let server_config = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_chain, server_key)?;
    let mut client_certs = std::io::BufReader::new(pair.cert_pem.as_bytes());
    let client_chain = rustls_pemfile::certs(&mut client_certs).collect::<Result<Vec<_>, _>>()?;
    let mut client_key = std::io::BufReader::new(pair.key_pem.as_bytes());
    let client_key = rustls_pemfile::private_key(&mut client_key)?
        .ok_or_else(|| std::io::Error::other("client certificate key is missing"))?;
    let client_config = rustls::ClientConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_chain, client_key)?;
    transport_context(server_config, client_config, "pathway.test", None).await
}

/// Build an anonymous transport context from a genuine completed TLS handshake.
pub async fn anonymous_transport_context(
    source_ip: Option<std::net::IpAddr>,
) -> TestResult<pw_identity::TransportContext> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};

    let cert = rcgen::generate_simple_self_signed(vec!["anonymous.test".to_string()])?;
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone())?;
    let client = ClientConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )?;
    transport_context(server, client, "anonymous.test", source_ip).await
}

#[derive(Debug)]
struct RequiredValueError {
    context: &'static str,
}

impl fmt::Display for RequiredValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "required value is missing: {}", self.context)
    }
}

impl Error for RequiredValueError {}

pub fn required<T>(value: Option<T>, context: &'static str) -> TestResult<T> {
    value.ok_or_else(|| Box::new(RequiredValueError { context }) as Box<dyn Error + Send + Sync>)
}
struct FixedProviderFactory {
    providers: BTreeMap<String, Arc<dyn pw_sso::registry::SsoProvider>>,
}

#[async_trait]
impl pw_sso::registry::ProviderFactory for FixedProviderFactory {
    async fn build(
        &self,
        resource: &pw_sso::resource::SsoConnectorResource,
        _secrets: pw_sso::registry::ResolvedConnectorSecrets,
    ) -> pw_errs::Result<Arc<dyn pw_sso::registry::SsoProvider>> {
        self.providers
            .get(&resource.name)
            .cloned()
            .ok_or_else(|| pw_errs::Error::bad_parameter("test SSO provider is missing"))
    }
}

/// Construct a provider registry for tests using the real backend continuity monitor.
///
/// Connector names already present as accepted backend rows are treated as backend authorities;
/// all other supplied resources are static and therefore freshly guarded by backend absence.
pub async fn sso_registry(
    backend: Arc<dyn pw_backend::Backend>,
    audit: Arc<dyn pw_audit::Log>,
    resources: Vec<pw_sso::resource::SsoConnectorResource>,
    providers: BTreeMap<String, Arc<dyn pw_sso::registry::SsoProvider>>,
    roles: BTreeSet<String>,
) -> TestResult<Arc<pw_sso::registry::ProviderRegistry>> {
    let accepted = pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?
        .list(&roles)
        .await?;
    let backend_names: BTreeSet<&str> = accepted
        .iter()
        .map(|row| row.resource.name.as_str())
        .collect();
    let static_resources = resources
        .into_iter()
        .filter(|resource| !backend_names.contains(resource.name.as_str()))
        .collect();
    let registry = Arc::new(pw_sso::registry::ProviderRegistry::new());
    registry
        .start_backend(
            backend,
            audit,
            static_resources,
            roles,
            Arc::new(pw_sso::registry::SecretMapResolver::new(
                std::iter::empty::<(String, String)>(),
            )?),
            Arc::new(FixedProviderFactory { providers }),
        )
        .await?;
    Ok(registry)
}

#[cfg(test)]
mod tests {
    use super::{required, TestResult};

    fn heterogeneous_failure() -> TestResult {
        Err(std::io::Error::other("heterogeneous failure"))?
    }

    #[test]
    fn present_required_value_is_preserved() -> TestResult {
        let value = required(Some(42_u8), "test value")?;
        assert_eq!(value, 42);
        Ok(())
    }

    #[test]
    fn missing_required_value_contains_context() {
        let result = required::<u8>(None, "database test record");
        assert!(result.is_err());
        if let Err(error) = result {
            assert!(error.to_string().contains("database test record"));
        }
    }

    #[tokio::test]
    async fn anonymous_transport_context_is_completed_and_stable() -> TestResult {
        let source_ip = Some("192.0.2.7".parse()?);
        let first = super::anonymous_transport_context(source_ip).await?;
        let second = super::anonymous_transport_context(source_ip).await?;
        assert!(first.auth_context().is_none());
        assert_eq!(first.source_ip(), source_ip);
        assert_eq!(first.source_binding(), second.source_binding());
        assert_eq!(
            first.source_binding(),
            "pathwarden-transport-v1:anonymous:192.0.2.7"
        );
        Ok(())
    }

    #[test]
    fn heterogeneous_errors_propagate() {
        let result = heterogeneous_failure();
        assert!(result.is_err());
        if let Err(error) = result {
            assert!(error.to_string().contains("heterogeneous failure"));
        }
    }
}

//! The single rustls **client** config builder (Requirement 11.3), replacing the per-crate copies in
//! the tunnel dialers and agents. Building one config in one place means the fail-closed invariants
//! hold everywhere: an empty trust store is rejected (a config that trusts nothing silently fails
//! every handshake), and a requested client identity must actually contain a cert + key.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::Arc;

/// Preserve permanent TLS identity/protocol rejection instead of retrying it as an outage.
pub fn transport_error(error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::InvalidData {
        Error::unauthenticated(format!("TLS peer identity or protocol rejected: {error}"))
    } else {
        Error::unavailable(format!("TLS transport unavailable: {error}"))
    }
}

fn parse_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut chain = Vec::new();
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("client cert pem: {e}")))?);
    }
    Ok(chain)
}

fn parse_client_identity(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = parse_chain(cert_pem)?;
    if chain.is_empty() {
        return Err(Error::bad_parameter("client cert pem: no certificates"));
    }
    let mut reader = std::io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|error| Error::bad_parameter(format!("client key pem: {error}")))?
        .ok_or_else(|| Error::bad_parameter("client key pem: no private key"))?;
    Ok((chain, key))
}

/// Check local certificate/key integrity only. This grants no issuer trust or live authority.
pub fn validate_client_identity(cert_pem: &str, key_pem: &str) -> Result<()> {
    let (chain, key) = parse_client_identity(cert_pem, key_pem)?;
    rustls::sign::CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
        .map(|_| ())
        .map_err(|error| Error::access_denied(format!("client identity key mismatch: {error}")))
}

/// Build a rustls client config trusting `ca_pems`, optionally presenting `client` = `(cert_pem,
/// key_pem)` for mTLS, and offering `alpn`. Fails **closed**:
/// - an empty resulting trust store is rejected (it would trust no server and fail every handshake);
/// - a requested client identity with no cert or no key is rejected.
///
/// Trusting **all** provided CA certs (not just the first) keeps callers rotation-safe.
pub fn client_config(
    ca_pems: &[String],
    client: Option<(&str, &str)>,
    alpn: &[&[u8]],
) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for pem in ca_pems {
        let mut r = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut r) {
            roots
                .add(cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?)
                .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
        }
    }
    if roots.is_empty() {
        return Err(Error::bad_parameter(
            "tls client config: no CA roots (would trust nothing)",
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_root_certificates(roots);

    let mut config = match client {
        Some((cert_pem, key_pem)) => {
            let (chain, key) = parse_client_identity(cert_pem, key_pem)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::internal(format!("client auth cert: {e}")))?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(config)
}

/// Build a rustls **server** config presenting `(cert_pem, key_pem)` and requiring a client
/// certificate verified against `ca_pems` (mutual TLS), offering `alpn`. Fails **closed**:
/// - a missing server certificate or key is rejected;
/// - an empty client-CA set is rejected (a verifier trusting nothing would reject every client).
///
/// Used by terminating mTLS listeners (e.g. the kube access service) that derive identity from the
/// verified client certificate rather than a header (Requirement 12.1).
pub fn server_config(
    cert_pem: &str,
    key_pem: &str,
    ca_pems: &[String],
    alpn: &[&[u8]],
) -> Result<ServerConfig> {
    let chain = parse_chain(cert_pem)?;
    if chain.is_empty() {
        return Err(Error::bad_parameter("server cert pem: no certificates"));
    }
    let mut kr = std::io::BufReader::new(key_pem.as_bytes());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut kr)
        .map_err(|e| Error::bad_parameter(format!("server key pem: {e}")))?
        .ok_or_else(|| Error::bad_parameter("server key pem: no private key"))?;

    let mut roots = RootCertStore::empty();
    for pem in ca_pems {
        let mut r = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut r) {
            roots
                .add(cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?)
                .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
        }
    }
    if roots.is_empty() {
        return Err(Error::bad_parameter(
            "tls server config: no client-CA roots (mutual TLS would reject every client)",
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| Error::internal(format!("client verifier: {e}")))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| Error::internal(format!("server cert: {e}")))?;
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn ca_and_leaf() -> TestResult<(String, String, String)> {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let ca_key = KeyPair::generate()?;
        let mut cap = CertificateParams::new(Vec::new())?;
        cap.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = cap.self_signed(&ca_key)?;
        let leaf_key = KeyPair::generate()?;
        let leaf =
            CertificateParams::new(vec!["leaf".to_string()])?.signed_by(&leaf_key, &ca, &ca_key)?;
        Ok((ca.pem(), leaf.pem(), leaf_key.serialize_pem()))
    }

    #[test]
    fn rejects_empty_roots_fail_closed() {
        assert!(matches!(
            client_config(&[], None, &[b"h2"]),
            Err(Error::BadParameter(_))
        ));
        // Junk CA that parses to zero certs is also empty → rejected.
        assert!(client_config(&["not a pem".to_string()], None, &[]).is_err());
    }

    #[tokio::test]
    async fn mutual_tls_negotiates_the_shared_application_protocol() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let client = client_config(
            std::slice::from_ref(&ca),
            Some((&cert, &key)),
            &[b"h2", b"http/1.1"],
        )?;
        let server = server_config(&cert, &key, &[ca], &[b"http/1.1"])?;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (client, server) = tokio::join!(
            connector.connect(rustls::pki_types::ServerName::try_from("leaf")?, client_io),
            acceptor.accept(server_io),
        );
        assert_eq!(
            client?.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        assert_eq!(
            server?.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        Ok(())
    }

    #[test]
    fn rejects_client_identity_missing_key() -> TestResult {
        let (ca, cert, _key) = ca_and_leaf()?;
        assert!(client_config(&[ca], Some((&cert, "")), &[]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn rejected_peer_identity_is_not_a_retryable_transport_outage() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let client = client_config(
            std::slice::from_ref(&ca),
            Some((&cert, &key)),
            &[b"http/1.1"],
        )?;
        let server = server_config(&cert, &key, &[ca], &[b"http/1.1"])?;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (client, server) = tokio::join!(
            connector.connect(
                rustls::pki_types::ServerName::try_from("wrong-host")?,
                client_io
            ),
            acceptor.accept(server_io),
        );
        assert!(matches!(
            client.map_err(transport_error),
            Err(Error::Unauthenticated(_))
        ));
        assert!(server.is_err());
        Ok(())
    }

    #[test]
    fn server_config_rejects_empty_client_ca_roots_fail_closed() -> TestResult {
        let (_ca, cert, key) = ca_and_leaf()?;
        // No client-CA roots → mutual TLS would reject every client → refuse to build.
        assert!(server_config(&cert, &key, &[], &[b"http/1.1"]).is_err());
        assert!(server_config(&cert, &key, &["not a pem".to_string()], &[]).is_err());
        Ok(())
    }

    #[test]
    fn server_config_rejects_missing_server_key() -> TestResult {
        let (ca, cert, _key) = ca_and_leaf()?;
        assert!(server_config(&cert, "", &[ca], &[]).is_err());
        Ok(())
    }
}

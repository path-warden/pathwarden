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

fn parse_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut chain = Vec::new();
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("client cert pem: {e}")))?);
    }
    Ok(chain)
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
            let chain = parse_chain(cert_pem)?;
            if chain.is_empty() {
                return Err(Error::bad_parameter("client cert pem: no certificates"));
            }
            let mut kr = std::io::BufReader::new(key_pem.as_bytes());
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut kr)
                .map_err(|e| Error::bad_parameter(format!("client key pem: {e}")))?
                .ok_or_else(|| Error::bad_parameter("client key pem: no private key"))?;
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

    #[test]
    fn builds_mtls_config_with_alpn() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let cfg = client_config(&[ca], Some((&cert, &key)), &[b"pathward-tunnel-tls"])?;
        assert_eq!(cfg.alpn_protocols, vec![b"pathward-tunnel-tls".to_vec()]);
        Ok(())
    }

    #[test]
    fn rejects_client_identity_missing_key() -> TestResult {
        let (ca, cert, _key) = ca_and_leaf()?;
        assert!(client_config(&[ca], Some((&cert, "")), &[]).is_err());
        Ok(())
    }

    #[test]
    fn builds_mtls_server_config_with_alpn() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let cfg = server_config(&cert, &key, &[ca], &[b"http/1.1"])?;
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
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

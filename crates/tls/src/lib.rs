//! The single rustls **client** config builder (Requirement 11.3), replacing the per-crate copies in
//! the tunnel dialers and agents. Building one config in one place means the fail-closed invariants
//! hold everywhere: an empty trust store is rejected (a config that trusts nothing silently fails
//! every handshake), and a requested client identity must actually contain a cert + key.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ca_and_leaf() -> (String, String, String) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut cap = CertificateParams::new(Vec::new()).unwrap();
        cap.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = cap.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["leaf".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        (ca.pem(), leaf.pem(), leaf_key.serialize_pem())
    }

    #[test]
    fn rejects_empty_roots_fail_closed() {
        let err = client_config(&[], None, &[b"h2"]).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
        // Junk CA that parses to zero certs is also empty → rejected.
        assert!(client_config(&["not a pem".to_string()], None, &[]).is_err());
    }

    #[test]
    fn builds_mtls_config_with_alpn() {
        let (ca, cert, key) = ca_and_leaf();
        let cfg = client_config(&[ca], Some((&cert, &key)), &[b"pathward-tunnel-tls"]).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"pathward-tunnel-tls".to_vec()]);
    }

    #[test]
    fn rejects_client_identity_missing_key() {
        let (ca, cert, _key) = ca_and_leaf();
        assert!(client_config(&[ca], Some((&cert, "")), &[]).is_err());
    }
}

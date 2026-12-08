//! The single rustls **client** config builder (Requirement 11.3), replacing the per-crate copies in
//! the tunnel dialers and agents. Building one config in one place means the fail-closed invariants
//! hold everywhere: an empty trust store is rejected (a config that trusts nothing silently fails
//! every handshake), and a requested client identity must actually contain a cert + key.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use rustls::crypto::{aws_lc_rs, ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::{Arc, LazyLock};

/// Prefer ML-KEM-1024 and support ML-DSA credentials while retaining ring's record suites.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        use aws_lc_rs::kx_group::{MLKEM1024, X25519MLKEM768};
        let auth = aws_lc_rs::default_provider();
        Arc::new(CryptoProvider {
            kx_groups: [MLKEM1024, X25519MLKEM768]
                .into_iter()
                .chain(ring::DEFAULT_KX_GROUPS.iter().copied())
                .collect(),
            cipher_suites: ring::DEFAULT_CIPHER_SUITES.to_vec(),
            ..auth
        })
    });
    Arc::clone(&PROVIDER)
}

/// Call once at executable startup, before dependencies such as reqwest build TLS clients.
pub fn install_crypto_provider() -> Result<()> {
    crypto_provider()
        .as_ref()
        .clone()
        .install_default()
        .map_err(|_| Error::internal("TLS crypto provider already installed before startup"))
}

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
    rustls::sign::CertifiedKey::from_der(chain, key, &crypto_provider())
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

    let provider = crypto_provider();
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

    let provider = crypto_provider();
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
        let issuer = rcgen::Issuer::new(cap, ca_key);
        let leaf = CertificateParams::new(vec!["leaf".to_string()])?.signed_by(&leaf_key, &issuer)?;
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
        assert_handshake(client, server, rustls::NamedGroup::MLKEM1024).await
    }

    async fn assert_handshake(
        client: ClientConfig,
        server: ServerConfig,
        group: rustls::NamedGroup,
    ) -> TestResult {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (client, server) = tokio::join!(
            connector.connect(rustls::pki_types::ServerName::try_from("leaf")?, client_io),
            acceptor.accept(server_io),
        );
        let client = client?;
        let server = server?;
        let peers: [&rustls::CommonState; 2] = [client.get_ref().1, server.get_ref().1];
        for peer in peers {
            assert_eq!(peer.alpn_protocol(), Some(b"http/1.1".as_slice()));
            if peer.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                assert_eq!(
                    peer.negotiated_cipher_suite().map(|s| s.suite()),
                    Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
                );
            }
            assert_eq!(
                peer.negotiated_key_exchange_group().map(|kx| kx.name()),
                Some(group)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn hybrid_only_peer_remains_compatible() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let mut hybrid = crypto_provider().as_ref().clone();
        hybrid.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        let (chain, private_key) = parse_client_identity(&cert, &key)?;
        let alpn = &[b"http/1.1".as_slice()];
        let mut server = ServerConfig::builder_with_provider(Arc::new(hybrid))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain, private_key)?;
        server.alpn_protocols = vec![alpn[0].to_vec()];
        let client = client_config(&[ca], None, alpn)?;
        assert_handshake(client, server, rustls::NamedGroup::X25519MLKEM768).await
    }

    #[tokio::test]
    async fn classical_clients_and_servers_remain_compatible() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let cas = std::slice::from_ref(&ca);
        let alpn = &[b"http/1.1".as_slice()];
        let classical = Arc::new(CryptoProvider {
            kx_groups: vec![ring::kx_group::X25519],
            ..aws_lc_rs::default_provider()
        });
        let mut roots = RootCertStore::empty();
        for cert in parse_chain(&ca)? {
            roots.add(cert)?;
        }
        let (chain, private_key) = parse_client_identity(&cert, &key)?;
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let mut client = ClientConfig::builder_with_provider(classical.clone())
                .with_protocol_versions(&[version])?
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(chain.clone(), private_key.clone_key())?;
            client.alpn_protocols = vec![alpn[0].to_vec()];
            assert_handshake(
                client,
                server_config(&cert, &key, cas, alpn)?,
                rustls::NamedGroup::X25519,
            )
            .await?;
        }

        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), classical.clone())
                .build()?;
        let mut server = ServerConfig::builder_with_provider(classical)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, private_key)?;
        server.alpn_protocols = vec![alpn[0].to_vec()];
        assert_handshake(
            client_config(cas, Some((&cert, &key)), alpn)?,
            server,
            rustls::NamedGroup::X25519,
        )
        .await
    }

    #[tokio::test]
    async fn hybrid_mtls_rejects_client_from_untrusted_ca() -> TestResult {
        let (ca, cert, key) = ca_and_leaf()?;
        let (_, foreign_cert, foreign_key) = ca_and_leaf()?;
        let client = client_config(
            std::slice::from_ref(&ca),
            Some((&foreign_cert, &foreign_key)),
            &[],
        )?;
        let server = server_config(&cert, &key, &[ca], &[])?;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (_, server) = tokio::join!(
            connector.connect(rustls::pki_types::ServerName::try_from("leaf")?, client_io),
            acceptor.accept(server_io),
        );
        assert!(matches!(
            server.map_err(transport_error),
            Err(Error::Unauthenticated(_))
        ));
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

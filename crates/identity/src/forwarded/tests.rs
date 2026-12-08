use super::*;
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType};
use russh::server::{self, Handler, VerifiedPublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::error::Error as StdError;
use std::sync::Arc;
use tokio::io::{duplex, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type TestResult<T = ()> = std::result::Result<T, Box<dyn StdError + Send + Sync>>;

fn certificate(roles: &[&str]) -> TestResult<rcgen::CertifiedKey<rcgen::KeyPair>> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["proxy.test".to_owned()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "proxy.test");
    params.distinguished_name = dn;
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 66208, 1, 6],
            serde_json::to_vec(roles)?,
        ));
    Ok(rcgen::CertifiedKey {
        cert: params.self_signed(&key)?,
        signing_key: key,
    })
}

fn relay_key() -> ssh_key::PrivateKey {
    ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]).into()
}

struct RelayServer;
impl Handler for RelayServer {
    type Error = russh::Error;
    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> std::result::Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }
}

async fn consumed_tls(
    roles: &[&str],
) -> TestResult<(
    TlsStream<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Receiver<server::Handle>,
)> {
    let cert = certificate(roles)?;
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let provider = pw_tls::crypto_provider();
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der)?;
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (client_io, server_io) = duplex(64 * 1024);
    let (ready, connected) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(server));
        if let Ok(stream) = acceptor.accept(server_io).await {
            let mut config = server::Config::default();
            config.keys.push(relay_key());
            if let Ok(running) = server::run_stream(Arc::new(config), stream, RelayServer).await {
                let _ = ready.send(running.handle());
                let _ = running.await;
            }
        }
    });
    let stream = TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("proxy.test")?, client_io)
        .await?;
    Ok((stream, server_task, connected))
}

struct NoopHandler;
impl ForwardedHandler for NoopHandler {
    async fn handle(&self, _channel: ForwardedChannel) -> Result<()> {
        Ok(())
    }
    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn establish_rejects_consumed_tls_peer_without_proxy_role() -> TestResult {
    let (tls, server_task, _connected) = consumed_tls(&["cluster-user"]).await?;
    let (ca, _) = signed_client("alice")?;
    let result = establish(tls, relay_key(), &[ca], Arc::new(NoopHandler)).await;
    assert!(result.is_err());
    server_task.await?;
    Ok(())
}

#[tokio::test]
async fn establish_requires_cluster_ca_after_proxy_tls_authentication() -> TestResult {
    let (tls, server_task, _connected) = consumed_tls(&["proxy"]).await?;
    let result = establish(tls, relay_key(), &[], Arc::new(NoopHandler)).await;
    assert!(result.is_err());
    server_task.await?;
    Ok(())
}

fn signed_client(username: &str) -> TestResult<(String, Vec<u8>)> {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("{username}-ca"));
    let ca = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, username);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let leaf = params.signed_by(&key, &issuer)?;
    Ok((ca.pem(), leaf.der().to_vec()))
}

struct EchoIdentity(tokio::sync::mpsc::UnboundedSender<String>);
impl ForwardedHandler for EchoIdentity {
    async fn handle(&self, mut channel: ForwardedChannel) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        self.0
            .send(channel.context().identity().username.clone())
            .map_err(Error::unavailable)?;
        let byte = channel.read_u8().await.map_err(Error::unavailable)?;
        channel.write_all(&[byte]).await.map_err(Error::unavailable)
    }
    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn forwarded_cert_header_accepts_maximum_length() -> TestResult {
    let (mut writer, mut reader) = tokio::io::duplex(MAX_CERT_LEN + 4);
    writer.write_u32(MAX_CERT_LEN as u32).await?;
    writer.write_all(&vec![0u8; MAX_CERT_LEN]).await?;
    let der = super::read_cert_header(&mut reader).await?;
    assert_eq!(der.len(), MAX_CERT_LEN);
    Ok(())
}

#[tokio::test]
async fn forwarded_cert_header_rejects_empty_and_oversized_lengths() -> TestResult {
    for length in [0, (MAX_CERT_LEN + 1) as u32] {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        writer.write_u32(length).await?;
        // Keep the write side open: a receiver that starts reading a body will time out.
        assert!(tokio::time::timeout(
            std::time::Duration::from_secs(1),
            super::read_cert_header(&mut reader),
        )
        .await?
        .is_err());
    }
    Ok(())
}
#[tokio::test]
async fn proxy_channels_reject_foreign_ca_before_exposing_identity_or_payload() -> TestResult {
    use tokio::io::AsyncWriteExt;
    let (ca, trusted) = signed_client("alice")?;
    let (_, foreign) = signed_client("mallory")?;
    let (tls, server_task, connected) = consumed_tls(&["proxy"]).await?;
    let (observed, mut identities) = tokio::sync::mpsc::unbounded_channel();
    let session = establish(tls, relay_key(), &[ca], Arc::new(EchoIdentity(observed))).await?;
    let server = connected.await?;
    let mut rejected = server.channel_open_session().await?.into_stream();
    rejected.write_u32(u32::try_from(foreign.len())?).await?;
    rejected.write_all(&foreign).await?;
    rejected.write_all(b"x").await?;
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(3), rejected.read_u8())
            .await?
            .is_err()
    );
    assert!(matches!(
        identities.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    let mut accepted = server.channel_open_session().await?.into_stream();
    accepted.write_u32(u32::try_from(trusted.len())?).await?;
    accepted.write_all(&trusted).await?;
    accepted.write_all(b"y").await?;
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(3), accepted.read_u8()).await??,
        b'y'
    );
    assert_eq!(identities.recv().await.as_deref(), Some("alice"));
    drop(accepted);
    drop(rejected);
    session.close().await?;
    server_task.await?;
    Ok(())
}

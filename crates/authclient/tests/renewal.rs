use pw_authclient::{Client, TrustEnrollment};
use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, RecoveryTlsReq, TlsCertReq};
use pw_test_support::TestResult;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{self, Cursor};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const CLUSTER: &str = "renewal-cluster";
const ALPN_AUTH: &[u8] = b"pathward-auth";
const ALPN_RECOVERY: &[u8] = b"pathward-ca-recovery";

async fn start_recovery_server(
    cert_pem: &str,
    key_pem: &str,
    recovery_anchor: &str,
    response: Vec<u8>,
    requests: usize,
) -> TestResult<(std::net::SocketAddr, JoinHandle<TestResult>)> {
    let (chain, key) = tls_material(cert_pem, key_pem)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(pw_ca::pem_to_der(recovery_anchor)?))?;
    let provider = pw_tls::crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    ).build()?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| io::Error::other(format!("TLS protocol versions: {error}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|error| io::Error::other(format!("TLS server certificate: {error}")))?;
    config.alpn_protocols = vec![ALPN_RECOVERY.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), async move {
            for index in 0..requests {
                let (tcp, _) = listener.accept().await?;
                let mut tls = acceptor.accept(tcp).await?;
                let mut request = [0_u8; 4096];
                let bytes = tls.read(&mut request).await?;
                if bytes == 0 {
                    return Err(
                        io::Error::new(io::ErrorKind::UnexpectedEof, "request missing").into(),
                    );
                }
                let expected_path = if index == 0 {
                    b"GET /auth/v1/ca/trust?type=tls" as &[u8]
                } else {
                    b"POST /auth/v1/ca/trust/ack"
                };
                if !request[..bytes]
                    .windows(expected_path.len())
                    .any(|window| window == expected_path)
                {
                    return Err(io::Error::other("unexpected recovery request path").into());
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                );
                tls.write_all(header.as_bytes()).await?;
                tls.write_all(&response).await?;
                tls.shutdown().await?;
            }
            Ok(())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "recovery server timed out"))?
    });
    Ok((address, task))
}

async fn authority(cluster: &str, key: &[u8]) -> TestResult<CertAuthority> {
    let backend = pw_backend::MemoryBackend::new();
    let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
    Ok(CertAuthority::load_or_init(cluster, Encryptor::from_master(key)?, backend, audit).await?)
}

fn request(operation_id: &str) -> TlsCertReq {
    TlsCertReq {
        operation_id: operation_id.to_owned(),
        actor: "renewal-test".to_owned(),
        username: "localhost".to_owned(),
        roles: vec!["bot".to_owned()],
        traits: Default::default(),
        cluster: CLUSTER.to_owned(),
        ttl: Duration::from_secs(3600),
        expires: None,
        renewable: true,
        bot_name: Some("renewal-bot".to_owned()),
        pinned_ip: None,
        route_to_app: None,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: Some("renewal-instance".to_owned()),
        generation: Some(1),
        mfa_verified: false,
        host_binding: None,
        checks: Vec::new(),
    }
}

fn tls_material(
    cert_pem: &str,
    key_pem: &str,
) -> TestResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut cursor = Cursor::new(cert_pem.as_bytes());
    let mut certs = rustls_pemfile::certs(&mut cursor);
    let cert = certs
        .next()
        .transpose()?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing server certificate"))?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_bytes()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing server key"))?;
    Ok((vec![cert], key))
}

async fn start_server(
    cert_pem: &str,
    key_pem: &str,
    response: Vec<u8>,
) -> TestResult<(std::net::SocketAddr, JoinHandle<TestResult>)> {
    let (chain, key) = tls_material(cert_pem, key_pem)?;
    let mut config = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| io::Error::other(format!("TLS protocol versions: {error}")))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|error| io::Error::other(format!("TLS server certificate: {error}")))?;
    config.alpn_protocols = vec![ALPN_AUTH.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), async move {
            let (tcp, _) = listener.accept().await?;
            let mut tls = acceptor.accept(tcp).await?;
            let mut request = [0_u8; 4096];
            let bytes = tls.read(&mut request).await?;
            if bytes == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request missing").into());
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response.len()
            );
            tls.write_all(header.as_bytes()).await?;
            tls.write_all(&response).await?;
            tls.shutdown().await?;
            Ok(())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server fixture timed out"))?
    });
    Ok((address, task))
}

async fn enrollment(
    ca: &CertAuthority,
    cert_pem: &str,
    operation_id: &str,
) -> TestResult<TrustEnrollment> {
    Ok(TrustEnrollment::issue_for_certificate(ca, cert_pem, operation_id).await?)
}

#[tokio::test]
async fn renewal_accepts_new_root_during_committed_overlap() -> TestResult {
    let ca = authority(CLUSTER, b"renewal-local").await?;
    let old = ca.issue_tls(request("old-identity")).await?;
    let old_roots = ca.ca_certs(CaType::Tls).await?;

    ca.prepare_rotation(CaType::Tls, "renewal-rotation", "renewal-test", Vec::new())
        .await?;
    ca.commit_rotation(CaType::Tls, "renewal-rotation", "renewal-test", Vec::new())
        .await?;
    let committed = ca.trust_view(CaType::Tls).await?;
    let renewed = ca.issue_tls(request("new-identity")).await?;
    let renewed_trust = enrollment(&ca, &renewed.cert_pem, "new-enrollment").await?;
    let new_root = committed.public_keys().first().cloned().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "committed view has no new root")
    })?;
    let response = serde_json::json!({
        "cert_pem": renewed.cert_pem,
        "key_pem": renewed.key_pem,
        "trust": renewed_trust,
    });

    let (address, server) =
        start_server(&old.cert_pem, &old.key_pem, serde_json::to_vec(&response)?).await?;
    let client = Client::with_trust_identity(
        format!("localhost:{}", address.port()),
        &old.cert_pem,
        &old.key_pem,
        committed.clone(),
    )?
    .with_dial_address(address);
    let issued = client
        .renew_tls_identity()
        .await
        .map_err(|error| io::Error::other(format!("renewal rejected: {error:?}")))?;
    let live = issued
        .trust
        .live_view(CLUSTER, std::time::SystemTime::now())?;
    pw_identity::TransportContext::from_verified_der(
        &pw_ca::pem_to_der(&issued.cert_pem)?,
        live.public_keys(),
        None,
    )?;
    pw_identity::TransportContext::from_verified_der(
        &pw_ca::pem_to_der(&old.cert_pem)?,
        &old_roots,
        None,
    )?;
    pw_identity::TransportContext::from_verified_der(
        &pw_ca::pem_to_der(&renewed.cert_pem)?,
        std::slice::from_ref(&new_root),
        None,
    )?;
    server.await??;
    Ok(())
}

#[tokio::test]
async fn renewal_rejects_unrelated_recovery_anchor_with_same_cluster() -> TestResult {
    let ca = authority(CLUSTER, b"renewal-local-attack").await?;
    let old = ca.issue_tls(request("old-identity-attack")).await?;
    ca.prepare_rotation(
        CaType::Tls,
        "renewal-rotation-attack",
        "renewal-test",
        Vec::new(),
    )
    .await?;
    ca.commit_rotation(
        CaType::Tls,
        "renewal-rotation-attack",
        "renewal-test",
        Vec::new(),
    )
    .await?;
    let committed = ca.trust_view(CaType::Tls).await?;

    let foreign = authority(CLUSTER, b"renewal-foreign").await?;
    let foreign_pair = foreign.issue_tls(request("foreign-identity")).await?;
    let foreign_trust = enrollment(&foreign, &foreign_pair.cert_pem, "foreign-enrollment").await?;
    let response = serde_json::json!({
        "cert_pem": foreign_pair.cert_pem,
        "key_pem": foreign_pair.key_pem,
        "trust": foreign_trust,
    });
    let (address, server) =
        start_server(&old.cert_pem, &old.key_pem, serde_json::to_vec(&response)?).await?;
    let client = Client::with_trust_identity(
        format!("localhost:{}", address.port()),
        &old.cert_pem,
        &old.key_pem,
        committed,
    )?
    .with_dial_address(address);
    let result = client.renew_tls_identity().await;
    assert!(
        result.is_err(),
        "same-cluster self-consistent foreign enrollment must be rejected"
    );
    server.await??;
    Ok(())
}

#[tokio::test]
async fn offline_agent_recovers_after_stale_view_without_fallback() -> TestResult {
    let ca = authority(CLUSTER, b"offline-rotation").await?;
    let old = ca.issue_tls(request("offline-old")).await?;
    let durable_enrollment = enrollment(&ca, &old.cert_pem, "offline-enrollment").await?;
    let durable_enrollment = serde_json::to_vec(&durable_enrollment)?;
    let mut enrolled = serde_json::from_slice::<TrustEnrollment>(&durable_enrollment)?;
    let initial = enrolled.live_view(CLUSTER, std::time::SystemTime::now())?;

    ca.prepare_rotation(CaType::Tls, "offline-rotation", "offline-test", Vec::new())
        .await?;
    ca.commit_rotation(CaType::Tls, "offline-rotation", "offline-test", Vec::new())
        .await?;
    let committed = ca.trust_view(CaType::Tls).await?;
    assert!(committed.generation() > initial.generation());
    let renewed = ca.issue_tls(request("offline-renewed")).await?;
    let renewed_enrollment = enrollment(&ca, &renewed.cert_pem, "offline-renewed-enrollment").await?;
    let response = serde_json::to_vec(&serde_json::json!({
        "cert_pem": renewed.cert_pem,
        "key_pem": renewed.key_pem,
        "trust": renewed_enrollment,
    }))?;
    let (address, stale_server) =
        start_server(&renewed.cert_pem, &renewed.key_pem, response).await?;
    let stale_client = Client::with_trust_identity(
        format!("localhost:{}", address.port()),
        &old.cert_pem,
        &old.key_pem,
        initial.clone(),
    )?
    .with_dial_address(address);
    assert!(
        stale_client.renew_tls_identity().await.is_err(),
        "stale trust must reject a real request signed by the new root"
    );
    let _ = stale_server.await;
    assert!(
        enrolled
            .live_view(CLUSTER, initial.valid_until() + Duration::from_secs(1))
            .is_err(),
        "an offline credential must be stale after its finite trust view expires"
    );

    let recovery_server = ca
        .issue_recovery_tls(RecoveryTlsReq {
            operation_id: "offline-recovery-server".into(),
            actor: "offline-test".into(),
            name: "offline-recovery-server".into(),
            dns_names: vec!["localhost".into()],
            ttl: Duration::from_secs(3600),
            checks: Vec::new(),
        })
        .await?;
    let recovery_anchor = ca.recovery_anchor().await?;
    let (address, recovery_server_task) = start_recovery_server(
        &recovery_server.cert_pem,
        &recovery_server.key_pem,
        &recovery_anchor,
        serde_json::to_vec(&committed.as_signed())?,
        2,
    )
    .await?;
    let recovery = enrolled
        .recovery_client(&format!("localhost:{}", address.port()), CLUSTER)?
        .with_server_name("localhost")?;
    let recovered = recovery.trust_view(CaType::Tls).await?;
    enrolled.install_view(recovered.clone())?;
    assert_eq!(enrolled.view_version().0, committed.generation());
    recovery.acknowledge(&recovered).await?;
    recovery_server_task.await??;
    let response = serde_json::to_vec(&serde_json::json!({
        "cert_pem": renewed.cert_pem,
        "key_pem": renewed.key_pem,
        "trust": renewed_enrollment,
    }))?;
    let (address, normal_server) =
        start_server(&renewed.cert_pem, &renewed.key_pem, response).await?;
    let recovered_client = Client::with_trust_identity(
        format!("localhost:{}", address.port()),
        &old.cert_pem,
        &old.key_pem,
        recovered,
    )?
    .with_dial_address(address);
    assert!(
        recovered_client.renew_tls_identity().await.is_ok(),
        "recovered trust must verify a real request signed by the new root"
    );
    normal_server.await??;

    let foreign = authority(CLUSTER, b"offline-foreign").await?;
    let foreign_view = foreign.trust_view(CaType::Tls).await?;
    let foreign_server = foreign
        .issue_recovery_tls(RecoveryTlsReq {
            operation_id: "offline-foreign-server".into(),
            actor: "offline-test".into(),
            name: "offline-foreign-server".into(),
            dns_names: vec!["localhost".into()],
            ttl: Duration::from_secs(3600),
            checks: Vec::new(),
        })
        .await?;
    let (address, foreign_server_task) = start_recovery_server(
        &foreign_server.cert_pem,
        &foreign_server.key_pem,
        &foreign.recovery_anchor().await?,
        serde_json::to_vec(&foreign_view.as_signed())?,
        1,
    )
    .await?;
    let foreign_recovery = enrolled
        .recovery_client(&format!("localhost:{}", address.port()), CLUSTER)?
        .with_server_name("localhost")?;
    assert!(
        foreign_recovery.trust_view(CaType::Tls).await.is_err(),
        "a foreign recovery anchor must not replace durable trust"
    );
    let _ = foreign_server_task.await;
    Ok(())
}

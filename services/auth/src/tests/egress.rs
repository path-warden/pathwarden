use super::*;
use pw_backend::authority::AdmissionChecks;
use pw_identity::{AuthContext, TransportContext};
use pw_proxy::egress_app::{AppCredentialIssuer, AppEgressTarget, TrustedAppConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct EgressIssuer(Arc<AuthState>);

#[async_trait::async_trait]
impl AppCredentialIssuer for EgressIssuer {
    async fn issue(
        &self,
        source: &AuthContext,
        target: &AppEgressTarget,
        operation_id: &str,
        expires_at: SystemTime,
        checks: AdmissionChecks,
        connection: &tokio::net::TcpStream,
    ) -> pw_errs::Result<pw_ca::CertPair> {
        issue_app_for_egress(
            &self.0,
            source,
            pw_identity::RouteToApp {
                name: target.canonical_name.clone(),
                target_port: target.target_port,
                session_id: operation_id.to_owned(),
                cluster: self.0.cluster.clone(),
            },
            expires_at,
            checks,
            connection,
        )
        .await
    }
}

async fn certificate(
    ca: &CertAuthority,
    name: &str,
    role: &str,
    pinned_ip: Option<std::net::IpAddr>,
) -> TestResult<pw_ca::CertPair> {
    Ok(ca.issue_tls(TlsCertReq {
        host_binding: None,
        operation_id: format!("egress-{name}-{}", pw_adminops::random_token()?),
        actor: "system".into(),
        expires: None,
        username: name.into(),
        roles: vec![role.into()],
        traits: Default::default(),
        cluster: "test".into(),
        ttl: Duration::from_secs(3600),
        renewable: false,
        bot_name: None,
        pinned_ip,
        route_to_app: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        mfa_verified: false,
        route_to_database: None,
        checks: Vec::new(),
    }).await?)
}

#[tokio::test]
async fn pinned_owner_app_egress_is_confined_to_the_cp_connection() -> TestResult {
    let (state, ca) = build_app().await?;
    let original_ip: std::net::IpAddr = "127.0.0.2".parse()?;
    let owner = certificate(&ca, "alice", "viewer", Some(original_ip)).await?;
    let proxy = certificate(&ca, "proxy", "proxy", None).await?;
    let roots = ca.ca_certs(CaType::Tls).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let client_config = pw_tls::client_config(
        &roots, Some((&owner.cert_pem, &owner.key_pem)), &[b"http/1.1"],
    )?;
    let source_client = tokio::spawn(async move {
        let socket = TcpSocket::new_v4()?;
        socket.bind((original_ip, 0).into())?;
        let tcp = socket.connect(address).await?;
        let mut tls = TlsConnector::from(Arc::new(client_config))
            .connect("proxy".try_into()?, tcp).await?;
        tls.shutdown().await?;
        TestResult::Ok(())
    });
    let (tcp, peer) = listener.accept().await?;
    assert_eq!(peer.ip(), original_ip);
    let tls = TlsAcceptor::from(Arc::new(pw_tls::server_config(
        &proxy.cert_pem, &proxy.key_pem, &roots, &[b"http/1.1"],
    )?)).accept(tcp).await?;
    let transport = TransportContext::from_tls(tls.get_ref().1, Some(peer.ip()))?;
    let source = required(transport.auth_context().cloned(), "verified pinned owner")?;
    source_client.await??;
    drop(tls);
    drop(listener);

    let mut ordinary_request = post(
        "/auth/v1/issue/tls/app",
        serde_json::json!({
            "app_name": "grafana", "target_port": 3000, "session_id": "ordinary-app",
        }),
    )?;
    ordinary_request.extensions_mut().insert(transport);
    let (status, body) = send(&state, ordinary_request).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let ordinary: CertResp = serde_json::from_slice(&body)?;
    let ordinary_config = pw_tls::client_config(
        &roots, Some((&ordinary.cert_pem, &ordinary.key_pem)), &[pw_mux::ALPN_PROXY_APP],
    )?;
    let ingress = TcpListener::bind("127.0.0.1:0").await?;
    let ingress_address = ingress.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::new(pw_tls::server_config(
        &proxy.cert_pem, &proxy.key_pem, &roots, &[pw_mux::ALPN_PROXY_APP],
    )?));
    let expires_at = SystemTime::now() + Duration::from_secs(60);
    let server = tokio::spawn(async move {
        let (tcp, peer) = ingress.accept().await?;
        let tls = acceptor.accept(tcp).await?;
        assert_ne!(peer.ip(), original_ip);
        assert!(matches!(
            TransportContext::from_tls(tls.get_ref().1, Some(peer.ip())),
            Err(pw_errs::Error::AccessDenied(_)),
        ), "ordinary app issuance must retain the owner's IP pin");
        drop(tls);
        let (tcp, peer) = ingress.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let transport = TransportContext::from_tls(tls.get_ref().1, Some(peer.ip()))?;
        let source = required(transport.auth_context(), "app credential possession")?;
        let certificate = required(source.certificate(), "app certificate")?;
        assert_ne!(peer.ip(), original_ip);
        assert_eq!(certificate.pinned_ip, Some(peer.ip()));
        assert_eq!(certificate.identity.username, "alice");
        let route = required(certificate.route_to_app.as_ref(), "exact app route")?;
        assert_eq!(route.name, "grafana");
        assert_eq!(route.target_port, 3000);
        assert_eq!(route.cluster, "test");
        assert!(certificate.not_after <= expires_at);
        assert!(!certificate.renewable);
        let mut payload = [0; 19];
        tls.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"scoped owner egress");
        tls.write_all(&payload).await?;
        tls.shutdown().await?;
        TestResult::Ok(())
    });
    let ordinary_tcp = tokio::net::TcpStream::connect(ingress_address).await?;
    let ordinary_tls = TlsConnector::from(Arc::new(ordinary_config))
        .connect("proxy".try_into()?, ordinary_tcp).await?;
    drop(ordinary_tls);
    let connector = TrustedAppConnector::new(
        Arc::new(EgressIssuer(state.clone())), ingress_address, "proxy", ca,
    )?;
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tls = connector.connect(
            &source,
            AppEgressTarget { canonical_name: "grafana".into(), target_port: 3000 },
            "pinned-egress-app",
            expires_at,
            state.locks.check_guarded("alice").await?,
        ).await?;
        tls.write_all(b"scoped owner egress").await?;
        let mut payload = [0; 19];
        tls.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"scoped owner egress");
        tls.shutdown().await?;
        TestResult::Ok(())
    }).await;
    match result {
        Ok(Ok(())) => server.await??,
        outcome => {
            server.abort();
            let _ = server.await;
            outcome??;
        }
    }
    Ok(())
}

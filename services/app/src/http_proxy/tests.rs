use super::*;
use http_body_util::{BodyExt, Full, StreamBody};
use pw_ca::{CertAuthority, Encryptor, Issuer, JwtAppReq, TlsCertReq};
use pw_locks::{BackendLockStore, LockStore};
use pw_test_support::{required, TestResult};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::task::AbortOnDropHandle;

type TestBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

struct SignedAssertions {
    ca: Arc<CertAuthority>,
    context: AuthContext,
    route: pw_identity::RouteToApp,
    sequence: AtomicU64,
}
#[async_trait]
impl AppAssertionProvider for SignedAssertions {
    async fn issue(&self) -> Result<AppAssertion> {
        let operation_id = format!(
            "http-assertion-{}",
            self.sequence.fetch_add(1, Ordering::SeqCst)
        );
        let identity = self.context.identity();
        let (token, expires_at) = self
            .ca
            .issue_jwt_app(JwtAppReq {
                operation_id: operation_id.clone(),
                actor: identity.username.clone(),
                username: identity.username.clone(),
                roles: identity.roles.clone(),
                traits: identity.traits.clone(),
                app_name: self.route.name.clone(),
                session_id: self.route.session_id.clone(),
                audience: self.route.name.clone(),
                ttl: Duration::from_secs(60),
                expires: Some(self.context.expires_at()),
                checks: Vec::new(),
            })
            .await?;
        Ok(AppAssertion {
            operation_id,
            token,
            username: identity.username.clone(),
            route: self.route.clone(),
            source_ip: self.context.source_ip(),
            expires_at,
        })
    }
}
struct Fixture {
    backend: Arc<dyn pw_backend::Backend>,
    runtime: Arc<SessionRuntime>,
    locks: BackendLockStore,
    assertions: Arc<SignedAssertions>,
}
impl Fixture {
    async fn new() -> TestResult<Self> {
        let backend = pw_backend::MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = Arc::new(
            CertAuthority::load_or_init(
                "test",
                Encryptor::from_master(b"app-http-fixture")?,
                backend.clone(),
                audit,
            )
            .await?,
        );
        let route = pw_identity::RouteToApp {
            name: "grafana".into(),
            session_id: "browser-session".into(),
            target_port: 0,
            cluster: "test".into(),
        };
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: "http-source-certificate".into(),
                actor: "fixture".into(),
                username: "alice".into(),
                roles: vec!["viewer".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(600),
                expires: None,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: Some(route.clone()),
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                host_binding: None,
                generation: None,
                mfa_verified: false,
                checks: Vec::new(),
            })
            .await?;
        let transport = pw_test_support::certificate_transport(ca.as_ref(), &pair).await?;
        let context = required(transport.auth_context().cloned(), "verified app source")?;
        Ok(Self {
            runtime: Arc::new(SessionRuntime::new(backend.clone())),
            locks: BackendLockStore::new(backend.clone()).await?,
            backend,
            assertions: Arc::new(SignedAssertions {
                ca,
                context,
                route,
                sequence: AtomicU64::new(0),
            }),
        })
    }

    async fn start(
        &self,
        upstream: &str,
        limits: Limits,
    ) -> TestResult<(DuplexStream, AbortOnDropHandle<Result<()>>)> {
        self.start_with_roots(upstream, &[], limits).await
    }

    async fn start_with_roots(
        &self,
        upstream: &str,
        roots: &[String],
        limits: Limits,
    ) -> TestResult<(DuplexStream, AbortOnDropHandle<Result<()>>)> {
        let context = self.assertions.context.clone();
        let guard = SessionGuard::admit(
            &self.runtime,
            context.clone(),
            self.locks.check_guarded("alice").await?,
            context.expires_at(),
        )
        .await?;
        let mut proxy = HttpProxy::new(
            upstream,
            self.assertions.clone(),
            Arc::new(UpstreamConnector::new(upstream, roots)?),
        )?;
        proxy.limits = limits;
        let runtime = self.runtime.clone();
        let (client, stream) = tokio::io::duplex(16 * 1024);
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            proxy.serve(&runtime, guard, stream).await
        }));
        Ok((client, task))
    }
}
async fn tls_upstream(
    expired: bool,
    attempts: usize,
) -> TestResult<(
    std::net::SocketAddr,
    String,
    AbortOnDropHandle<TestResult<usize>>,
)> {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
    if expired {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let cert_pem = cert.pem();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut requests = 0;
        for _ in 0..attempts {
            let (tcp, _) = listener.accept().await?;
            let Ok(mut stream) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await?);
                if request.len() > MAX_HEADERS {
                    return Err("oversized TLS request".into());
                }
            }
            requests += 1;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await?;
            stream.shutdown().await?;
        }
        Ok(requests)
    }));
    Ok((address, cert_pem, task))
}

#[tokio::test]
async fn upstream_connector_verifies_https_and_rejects_peer_failures() -> TestResult {
    let fixture = Fixture::new().await?;
    let (address, ca_pem, server) = tls_upstream(false, 3).await?;
    let uri = format!("https://localhost:{}", address.port());
    let connector = UpstreamConnector::new("https://localhost:1", std::slice::from_ref(&ca_pem))?
        .with_uri(&uri)?;
    assert!(connector.with_uri("http://localhost:80").is_err());
    assert!(connector.with_uri("https://another-host:443").is_err());
    let assertion = fixture.assertions.issue().await?;
    let HttpConnection::Direct(mut stream, _) = connector.connect(assertion).await? else {
        return Err("upstream connector did not return direct stream".into());
    };
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    assert!(response.ends_with(b"\r\n\r\nok"));
    let wrong_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let wrong_ca = UpstreamConnector::new(&uri, &[wrong_cert.cert.pem()])?;
    assert!(wrong_ca
        .connect(fixture.assertions.issue().await?)
        .await
        .is_err());
    let mismatch = UpstreamConnector::new(
        &format!("https://127.0.0.1:{}", address.port()),
        std::slice::from_ref(&ca_pem),
    )?;
    assert!(mismatch
        .connect(fixture.assertions.issue().await?)
        .await
        .is_err());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), server).await???,
        1
    );
    let (address, expired_ca, server) = tls_upstream(true, 1).await?;
    let expired = UpstreamConnector::new(
        &format!("https://localhost:{}", address.port()),
        &[expired_ca],
    )?;
    assert!(expired
        .connect(fixture.assertions.issue().await?)
        .await
        .is_err());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), server).await???,
        0
    );
    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn upstream_connector_rejects_plaintext_peer() -> TestResult {
    let fixture = Fixture::new().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
        Ok::<_, BoxError>(())
    });
    let uri = format!("https://localhost:{}", address.port());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let connector = UpstreamConnector::new(&uri, &[cert.cert.pem()])?;
    assert!(connector
        .connect(fixture.assertions.issue().await?)
        .await
        .is_err());
    server.await??;

    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn https_handshake_deadline_and_cross_replica_lock_close_both_transports() -> TestResult {
    for lock_during_handshake in [false, true] {
        let fixture = Fixture::new().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let uri = format!("https://localhost:{}", listener.local_addr()?.port());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let upstream = AbortOnDropHandle::new(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            assert_eq!(
                stream.read_u8().await?,
                0x16,
                "first bytes must be a TLS handshake"
            );
            started_tx
                .send(())
                .map_err(|_| "handshake observer closed")?;
            let mut remaining = Vec::new();
            stream.read_to_end(&mut remaining).await?;
            Ok::<_, BoxError>(())
        }));
        let (mut client, proxy) = fixture
            .start_with_roots(
                &uri,
                &[cert.cert.pem()],
                Limits {
                    connect: if lock_during_handshake {
                        Duration::from_secs(10)
                    } else {
                        Duration::from_millis(100)
                    },
                    ..Limits::default()
                },
            )
            .await?;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: app\r\n\r\n")
            .await?;
        tokio::time::timeout(Duration::from_secs(5), started_rx).await??;
        if lock_during_handshake {
            let other_replica = BackendLockStore::new(fixture.backend.clone()).await?;
            tokio::time::timeout(
                Duration::from_secs(5),
                other_replica.create_audited(
                    pw_locks::Lock::new("alice", "handshake revocation"),
                    Arc::new(pw_audit::BackendLog::new(fixture.backend.clone())),
                    pw_audit::AuditIntent::new(
                        pw_audit::AuditEvent::new("lock.created")
                            .for_operation("https-handshake-lock", "commit"),
                        Vec::new(),
                        None,
                    ),
                ),
            )
            .await??;
            assert!(fixture.locks.check_guarded("alice").await.is_err());
        }
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response)).await??;
        assert!(
            response.is_empty(),
            "unfinished TLS cannot produce an HTTP response"
        );
        let _closed = tokio::time::timeout(Duration::from_secs(5), proxy).await??;
        tokio::time::timeout(Duration::from_secs(5), upstream).await???;
        fixture.runtime.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn ambiguous_framing_never_connects_to_upstream() -> TestResult {
    let fixture = Fixture::new().await?;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}", upstream.local_addr()?);
    for request in [
        "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
        "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
        "Content-Length: 5\r\nContent-Length: 6\r\n",
        "Content-Length: 5\r\nContent-Length: 5\r\n",
        "Content-Length: 67108865\r\n",
        "Content-Length: 18446744073709551616\r\n",
        "Transfer-Encoding: gzip, chunked\r\n",
        "Content-Length: 1\r\nConnection: Content-Length\r\n",
        "Upgrade: websocket\r\nConnection: upgrade\r\n",
        "Transfer-Encoding: chunked\r\nTrailer: Pathward-Jwt-Assertion\r\n",
    ]
    .into_iter()
    .map(|head| format!("POST / HTTP/1.1\r\nHost: app\r\n{head}\r\n0\r\n\r\n"))
    .chain([
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_owned(),
        "CONNECT example.com:443 HTTP/1.1\r\nHost: app\r\n\r\n".to_owned(),
        format!(
            "GET / HTTP/1.1\r\nHost: app\r\nX-Large: {}\r\n\r\n",
            "x".repeat(MAX_HEADERS)
        ),
    ]) {
        let (mut client, mut proxy) = fixture.start(&uri, Limits::default()).await?;
        let _sent =
            tokio::time::timeout(Duration::from_secs(5), client.write_all(request.as_bytes()))
                .await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                accepted = upstream.accept() => { let _connection = accepted?; Err::<(), BoxError>("ambiguous framing reached upstream".into()) }
                finished = &mut proxy => { let _outcome = finished?; Ok(()) }
            }
        }).await??;
    }
    assert_eq!(
        fixture.assertions.sequence.load(Ordering::SeqCst),
        0,
        "rejected framing cannot consume signing authority"
    );
    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn slow_request_head_closes_before_signing_or_dialing() -> TestResult {
    let fixture = Fixture::new().await?;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}", upstream.local_addr()?);
    let (mut client, mut proxy) = fixture
        .start(
            &uri,
            Limits {
                header: Duration::from_millis(100),
                ..Limits::default()
            },
        )
        .await?;
    client.write_all(b"GET / HTTP/1.1\r\nHost:").await?;
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            accepted = upstream.accept() => { let _connection = accepted?; Err::<(), BoxError>("incomplete request reached upstream".into()) }
            finished = &mut proxy => { let _outcome = finished?; Ok(()) }
        }
    }).await??;
    assert_eq!(fixture.assertions.sequence.load(Ordering::SeqCst), 0);
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response)).await??;
    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn fresh_signed_assertions_and_incremental_chunked_keep_alive() -> TestResult {
    let fixture = Fixture::new().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}", listener.local_addr()?);
    let key = required(
        fixture
            .assertions
            .ca
            .ca_certs(pw_ca::CaType::Jwt)
            .await?
            .into_iter()
            .next(),
        "JWT public key",
    )?;
    let (claims_tx, mut claims_rx) = mpsc::channel(2);
    let upstream = AbortOnDropHandle::new(tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await?;
            let key = key.clone();
            let claims_tx = claims_tx.clone();
            let service = service_fn(move |request: Request<Incoming>| {
                let key = key.clone();
                let claims_tx = claims_tx.clone();
                async move {
                    let headers = request.headers();
                    if headers.get_all(JWT_HEADER).iter().count() != 1
                        || headers
                            .get("x-forwarded-user")
                            .and_then(|v| v.to_str().ok())
                            != Some("alice")
                        || headers
                            .get("x-forwarded-host")
                            .and_then(|v| v.to_str().ok())
                            != Some("grafana")
                        || headers.contains_key("x-forwarded-for")
                        || headers.contains_key("forwarded")
                    {
                        return Err(Error::access_denied("forged upstream identity"));
                    }
                    let token = headers
                        .get(JWT_HEADER)
                        .ok_or_else(|| Error::access_denied("missing assertion"))?
                        .to_str()
                        .map_err(Error::bad_parameter)?;
                    let mut validation =
                        jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
                    validation.set_audience(&["grafana"]);
                    validation.set_issuer(&["test"]);
                    validation.leeway = 0;
                    let claims = jsonwebtoken::decode::<pw_ca::AppJwtClaims>(
                        token,
                        &jsonwebtoken::DecodingKey::from_ec_pem(key.as_bytes())
                            .map_err(Error::bad_parameter)?,
                        &validation,
                    )
                    .map_err(Error::access_denied)?
                    .claims;
                    if claims.sub != "alice"
                        || claims.app_name != "grafana"
                        || claims.session_id != "browser-session"
                    {
                        return Err(Error::access_denied("wrong assertion scope"));
                    }
                    claims_tx.send(claims).await.map_err(Error::unavailable)?;
                    Ok::<_, Error>(Response::new(request.into_body()))
                }
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await?;
        }
        Ok::<(), BoxError>(())
    }));
    let (client, proxy) = fixture.start(&uri, Limits::default()).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake::<_, TestBody>(TokioIo::new(client)).await?;
    let client_driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let mut request = Request::post("/first").body(
        Full::new(Bytes::from_static(b"length body"))
            .map_err(|error| match error {})
            .boxed_unsync(),
    )?;
    request
        .headers_mut()
        .append(JWT_HEADER, HeaderValue::from_static("forged-one"));
    request
        .headers_mut()
        .append(JWT_HEADER, HeaderValue::from_static("forged-two"));
    request
        .headers_mut()
        .append("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
    request
        .headers_mut()
        .append("x-forwarded-for", HeaderValue::from_static("198.51.100.10"));
    request
        .headers_mut()
        .insert("forwarded", HeaderValue::from_static("for=attacker"));
    let first =
        tokio::time::timeout(Duration::from_secs(5), sender.send_request(request)).await??;
    assert_eq!(first.into_body().collect().await?.to_bytes(), "length body");
    let first_claims = required(claims_rx.recv().await, "first verified assertion")?;

    let (body_tx, body_rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, BoxError>>(1);
    let body = StreamBody::new(futures::stream::unfold(body_rx, |mut receiver| async {
        receiver.recv().await.map(|frame| (frame, receiver))
    }))
    .boxed_unsync();
    body_tx
        .send(Ok(Frame::data(Bytes::from_static(b"first chunk"))))
        .await?;
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        sender.send_request(Request::post("/stream").body(body)?),
    )
    .await??;
    let mut body = response.into_body();
    let frame = required(
        tokio::time::timeout(Duration::from_secs(5), body.frame()).await?,
        "streaming response frame",
    )??;
    assert_eq!(
        frame.into_data().map_err(|_| "expected data")?,
        "first chunk"
    );
    // This is sent only after an upstream round trip: whole-body buffering would deadlock above.
    body_tx
        .send(Ok(Frame::data(Bytes::from_static(b"last chunk"))))
        .await?;
    drop(body_tx);
    assert_eq!(body.collect().await?.to_bytes(), "last chunk");
    let second_claims = required(claims_rx.recv().await, "second verified assertion")?;
    assert_ne!(first_claims.jti, second_claims.jti);
    assert!(
        second_claims.exp
            <= fixture
                .assertions
                .context
                .expires_at()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs()
    );
    drop(sender);
    tokio::time::timeout(Duration::from_secs(5), client_driver).await???;
    tokio::time::timeout(Duration::from_secs(5), proxy).await???;
    tokio::time::timeout(Duration::from_secs(5), upstream).await???;
    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn invalid_response_framing_never_reaches_downstream() -> TestResult {
    let fixture = Fixture::new().await?;
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nclose delimited",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let uri = format!("http://{}", listener.local_addr()?);
        let upstream = AbortOnDropHandle::new(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = [0; 4096];
            let _read = stream.read(&mut request).await?;
            stream.write_all(response.as_bytes()).await?;
            let mut byte = [0];
            let closed = stream.read(&mut byte).await;
            assert!(
                matches!(closed, Ok(0) | Err(_)),
                "invalid response connection was reused"
            );
            Ok::<(), BoxError>(())
        }));
        let (mut client, proxy) = fixture
            .start(
                &uri,
                Limits {
                    body: 8,
                    ..Limits::default()
                },
            )
            .await?;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: app\r\n\r\n")
            .await?;
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut received)).await??;
        assert!(received.is_empty(), "invalid upstream head was forwarded");
        let _rejected = tokio::time::timeout(Duration::from_secs(5), proxy).await??;
        tokio::time::timeout(Duration::from_secs(5), upstream).await???;
    }
    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn late_malformed_chunk_and_body_limit_close_both_sides_without_reuse() -> TestResult {
    let fixture = Fixture::new().await?;
    for ending in [
        b"Z\r\nbad\r\n".as_slice(),
        b"5\r\nextra\r\n0\r\n\r\n".as_slice(),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let uri = format!("http://{}", listener.local_addr()?);
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let upstream = AbortOnDropHandle::new(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut data = [0; 4096];
            let _read = stream.read(&mut data).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nseen\r\n")
                .await?;
            let _sent = observed_tx.send(());
            loop {
                match stream.read(&mut data).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            Ok::<(), BoxError>(())
        }));
        let (mut client, proxy) = fixture
            .start(
                &uri,
                Limits {
                    body: 8,
                    ..Limits::default()
                },
            )
            .await?;
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: app\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n",
            )
            .await?;
        tokio::time::timeout(Duration::from_secs(5), observed_rx).await??;
        client.write_all(ending).await?;
        let _pipelined = client
            .write_all(b"GET /must-not-forward HTTP/1.1\r\nHost: app\r\n\r\n")
            .await;
        let mut reply = Vec::new();
        let _closed =
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut reply)).await?;
        let _rejected = tokio::time::timeout(Duration::from_secs(5), proxy).await??;
        tokio::time::timeout(Duration::from_secs(5), upstream).await???;
    }
    assert_eq!(
        fixture.assertions.sequence.load(Ordering::SeqCst),
        2,
        "late framing failure cannot start a second request"
    );
    fixture.runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn slow_response_head_closes_upstream_and_downstream() -> TestResult {
    let fixture = Fixture::new().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}", listener.local_addr()?);
    let upstream = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0; 4096];
        let _read = stream.read(&mut request).await?;
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).await?, 0);
        Ok::<(), BoxError>(())
    }));
    let (mut client, proxy) = fixture
        .start(
            &uri,
            Limits {
                response_head: Duration::from_millis(100),
                ..Limits::default()
            },
        )
        .await?;
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: app\r\n\r\n")
        .await?;
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut received)).await??;
    assert!(received.is_empty());
    let _rejected = tokio::time::timeout(Duration::from_secs(5), proxy).await??;
    tokio::time::timeout(Duration::from_secs(5), upstream).await???;
    fixture.runtime.shutdown().await?;
    Ok(())
}

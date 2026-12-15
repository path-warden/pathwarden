//! Real public TLS ingress, federation tunnel, destination Auth, and HTTP relay coverage.
use super::*;
use pw_audit::BackendLog;
use pw_backend::MemoryBackend;
use pw_ca::{CaType, CertAuthority, Encryptor};
use pw_identity::RouteToApp;
use pw_locks::BackendLockStore;
use pw_rbac::{Action, ResourceKind, Role, Rule};
use pw_websession::SessionManager;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::task::AbortOnDropHandle;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct FaultAudit {
    inner: Arc<dyn Log>,
    reject_writes: Arc<AtomicBool>,
}

impl FaultAudit {
    fn writable(&self) -> Result<()> {
        if self.reject_writes.load(Ordering::Acquire) {
            Err(Error::unavailable("injected durable audit outage"))
        } else {
            Ok(())
        }
    }
}

#[async_trait::async_trait]
impl Log for FaultAudit {
    async fn emit(&self, event: AuditEvent) -> Result<pw_audit::AuditReceipt> {
        self.writable()?;
        self.inner.emit(event).await
    }
    async fn stage(
        &self,
        intent: AuditIntent,
        batch: pw_backend::Batch,
    ) -> Result<pw_backend::BatchReceipt> {
        self.writable()?;
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &pw_audit::ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        self.writable()?;
        self.inner.accept(release).await
    }
    async fn commit(
        &self,
        intent: AuditIntent,
        batch: pw_backend::Batch,
    ) -> Result<pw_audit::AuditReceipt> {
        self.writable()?;
        self.inner.commit(intent, batch).await
    }
    async fn check_release(
        &self,
        release: &pw_audit::ReleaseRef,
    ) -> Result<pw_audit::AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

fn certificate_request(cluster: &str, username: &str, roles: &[&str]) -> TlsCertReq {
    TlsCertReq {
        operation_id: uuid::Uuid::new_v4().to_string(),
        actor: "fixture".into(),
        username: username.into(),
        roles: roles.iter().map(|role| (*role).into()).collect(),
        traits: Default::default(),
        cluster: cluster.into(),
        ttl: Duration::from_secs(120),
        renewable: false,
        bot_name: None,
        pinned_ip: None,
        route_to_app: None,
        route_to_cluster: None,
        bot_instance: None,
        host_binding: None,
        generation: None,
        mfa_verified: false,
        route_to_database: None,
        expires: None,
        checks: Vec::new(),
    }
}

fn role(name: &str, resource: ResourceKind, mfa: bool) -> Role {
    Role {
        name: name.into(),
        allow: vec![Rule {
            resources: vec![resource],
            actions: vec![Action::Read],
            labels: Default::default(),
        }],
        deny: Vec::new(),
        session_ttl: Some(30),
        delegated_step_up: Vec::new(),
        require_mfa: mfa,
    }
}

struct Cluster {
    name: String,
    address: SocketAddr,
    ca: Arc<CertAuthority>,
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    reject_audit: Arc<AtomicBool>,
    roles: Arc<BackendRoleStore>,
    trust: Arc<TrustStore>,
    pool: Arc<RelayPool>,
    ingress: Arc<pw_proxy::Ingress>,
    enforcement: pw_proxy::Enforcement,
    auth: Arc<pw_auth::AuthState>,
}

impl Cluster {
    async fn new(name: &str, role: Role) -> TestResult<Self> {
        Self::with_workload_domain(name, role, None).await
    }

    async fn with_workload_domain(
        name: &str,
        role: Role,
        domain: Option<&str>,
    ) -> TestResult<Self> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let reject_audit = Arc::new(AtomicBool::new(false));
        let audit: Arc<dyn Log> = Arc::new(FaultAudit {
            inner: Arc::new(BackendLog::new(backend.clone())),
            reject_writes: reject_audit.clone(),
        });
        let ca = Arc::new(
            CertAuthority::load_or_init(
                name,
                Encryptor::from_master(name.as_bytes())?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let roles = BackendRoleStore::new(backend.clone(), audit.clone(), Vec::new()).await?;
        let editable_roles: Arc<dyn pw_rbac::RoleStore> = roles.clone();
        pw_adminops::roles::put(
            &editable_roles,
            &audit,
            "fixture",
            role,
            "initial-role",
            Vec::new(),
        )
        .await?;
        let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
        let trust = Arc::new(TrustStore::new(backend.clone()));
        let policy = Arc::new(pw_auth::ControlPlaneSessionPolicy {
            cluster: name.into(),
            roles: roles.clone(),
            locks: locks.clone(),
            web_users: Arc::new(pw_webuser::WebUserStore::new(
                backend.clone(),
                4,
                audit.clone(),
            )?),
            providers: Arc::new(pw_sso::registry::ProviderRegistry::new()),
            connectors: pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?,
            scim: pw_scim::ScimStore::new(backend.clone(), audit.clone())?,
            static_connectors: Arc::new(Vec::new()),
            group_role_bindings: Default::default(),
            max_ttl: Duration::from_secs(120),
        });
        let web_sessions = Arc::new(pw_websession::Manager::new(
            backend.clone(),
            ca.clone(),
            name,
            audit.clone(),
            policy,
        )?);
        web_sessions.activate_remediation(None).await?;
        let credentials = Arc::new(pw_credentials::CredentialAuthority::new(
            pw_credentials::CredentialAuthorityDeps {
                web_sessions: Some(web_sessions.clone()),
                ca: ca.clone(),
                backend: backend.clone(),
                audit: audit.clone(),
                locks: locks.clone(),
                roles: roles.clone(),
                checker: roles.checker(),
                trust: trust.clone(),
                cluster: name.into(),
                caps: pw_credentials::TtlCaps::default(),
            },
        )?);
        let server = ca
            .issue_tls(certificate_request(name, "localhost", &["proxy"]))
            .await?;
        let view = ca.trust_view(CaType::Tls).await?;
        let ingress = Arc::new(pw_proxy::Ingress::from_pem(
            &server.cert_pem,
            &server.key_pem,
            view.public_keys(),
        )?);
        ingress.reload_ca_trust(&view, Vec::new())?;
        let peers = Arc::new(pw_auth::ProxyAssertionPeers::default());
        peers.register(&pw_ca::pem_to_der(&server.cert_pem)?)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let logical_address = format!("localhost:{}", address.port());
        let assertions = Arc::new(pw_proxy::auth_proxy::AppAssertionClient::new(Arc::new(
            pw_authclient::Client::with_trust_identity(
                &logical_address,
                &server.cert_pem,
                &server.key_pem,
                view,
            )?
            .with_dial_address(address),
        )));
        let auth = Arc::new(pw_auth::AuthState {
            workload_trust_domain: domain.map(str::to_owned),
            workload_issuer_requested: domain.is_some(),
            workload_bot_profiles: std::collections::BTreeMap::new(),
            ca: ca.clone(),
            validator: Arc::new(pw_join::TokenValidator::new(Vec::new(), backend.clone())),
            rate: Arc::new(pw_join::RateLimiter::new(0, Duration::from_secs(60))),
            locks: locks.clone(),
            providers: Arc::new(pw_sso::registry::ProviderRegistry::new()),
            registry: Arc::new(pw_inventory::BackendRegistry::new(backend.clone())),
            backend: backend.clone(),
            audit: audit.clone(),
            web_sessions,
            webauthn: Arc::new(pw_webauthn::BackendManager::new(
                backend.clone(),
                "localhost",
                audit.clone(),
                pw_webauthn::UserVerification::Required,
            )),
            scim_token: None,
            workforce_readers: Default::default(),
            generic_workforce: Default::default(),
            entra_workforce: Default::default(),
            aws_assignments: Default::default(),
            assignment_writers: std::sync::Arc::new(Default::default()),
            scim_credentials: Default::default(),
            group_role_bindings: Default::default(),
            cluster: name.into(),
            sso_routing: Arc::new(pw_config::SsoRoutingConfig::default()),
            app_proxy_peers: Some(peers),
            recovery_peers: None,
            credentials,
            join_cert_ttl: Duration::from_secs(120),
            pathways: None,
            checker: roles.checker(),
            roles: roles.clone(),
            trust: trust.clone(),
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca: true,
            proxy_public_addr: logical_address,
            proxy_sni: "localhost".into(),
            kube_endpoint: None,
            k8s_join: None,
        });
        let enforcement = pw_proxy::Enforcement {
            backend: Some(backend.clone()),
            session_runtime: Some(Arc::new(SessionRuntime::new(backend.clone()))),
            checker: Some(roles.checker()),
            resolver: Some(Arc::new(crate::RelayDefResolver {
                backend: backend.clone(),
                roles: roles.clone(),
                ssh_policy: Arc::new(crate::ssh_policy::ChannelPolicy::new(&auth)),
                pathways: None,
            })),
            locks: Some(locks),
            audit: Some(audit.clone()),
            app_assertions: Some(assertions),
            trust: Some(trust.clone()),
            ..Default::default()
        };
        drop(listener);
        Ok(Self {
            name: name.into(),
            address,
            ca,
            backend,
            audit,
            reject_audit,
            roles,
            trust,
            pool: Arc::new(RelayPool::new()),
            ingress,
            enforcement,
            auth,
        })
    }

    async fn start(
        &self,
        shutdown: CancellationToken,
    ) -> TestResult<AbortOnDropHandle<Result<()>>> {
        let mut recovery_roots: Vec<String> = self
            .trust
            .list_remote()
            .await?
            .into_iter()
            .map(|remote| remote.leaf_recovery_ca_pem)
            .collect();
        recovery_roots.extend(
            self.trust
                .list_trusted()
                .await?
                .into_iter()
                .map(|trusted| trusted.root_recovery_ca_pem),
        );
        let recovery_router = if recovery_roots.is_empty() {
            None
        } else {
            let recovery = self
                .ca
                .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    actor: "fixture".into(),
                    name: "localhost".into(),
                    dns_names: vec!["localhost".into()],
                    ttl: Duration::from_secs(120),
                    checks: Vec::new(),
                })
                .await?;
            self.ingress.reload_recovery(
                &recovery.cert_pem,
                &recovery.key_pem,
                &recovery_roots,
                Vec::new(),
                SystemTime::now() + Duration::from_secs(120),
            )?;
            Some(pw_auth::ca_recovery::router(
                pw_auth::ca_recovery::RecoveryState {
                    ca: self.ca.clone(),
                    trust: self.trust.clone(),
                    locks: self.auth.locks.clone(),
                    backend: self.backend.clone(),
                    cluster: self.name.clone(),
                },
            ))
        };
        let (ingress, pool, enforcement, router, address) = (
            self.ingress.clone(),
            self.pool.clone(),
            self.enforcement.clone(),
            pw_auth::router(self.auth.clone()),
            self.address,
        );
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            pw_proxy::serve(
                ingress,
                &address.to_string(),
                router,
                recovery_router,
                pool,
                None,
                None,
                enforcement,
                shutdown,
            )
            .await
        }));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(task)
    }

    async fn connect(
        &self,
        pair: &pw_ca::CertPair,
        alpn: &'static [u8],
    ) -> TestResult<tokio_rustls::client::TlsStream<TcpStream>> {
        let view = self.ca.trust_view(CaType::Tls).await?;
        let config = pw_tls::client_config(
            view.public_keys(),
            Some((&pair.cert_pem, &pair.key_pem)),
            &[alpn],
        )?;
        let tcp = TcpStream::connect(self.address).await?;
        Ok(TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?)
    }
}

#[tokio::test]
async fn workload_registry_over_authenticated_ingress() -> TestResult {
    use pw_authclient::workload::{DeleteDefinition, ReplaceDefinition};

    let mut admin = role("workload-security", ResourceKind::WorkloadIdentity, false);
    admin.allow[0].actions = vec![
        Action::Create,
        Action::Read,
        Action::Write,
        Action::List,
        Action::Delete,
    ];
    let cluster = Cluster::with_workload_domain("root", admin, Some("prod.example.org")).await?;
    let pair = cluster
        .ca
        .issue_tls(certificate_request(
            "root",
            "operator",
            &["admin", "workload-security"],
        ))
        .await?;
    let client = pw_authclient::Client::with_trust_identity(
        format!("localhost:{}", cluster.address.port()),
        &pair.cert_pem,
        &pair.key_pem,
        cluster.ca.trust_view(CaType::Tls).await?,
    )?
    .with_dial_address(cluster.address);
    let stop = CancellationToken::new();
    let _stop = stop.clone().drop_guard();
    let _server = cluster.start(stop).await?;
    let definition = serde_json::from_value(serde_json::json!({
        "kind": "workload_identity", "version": "v1",
        "metadata": {"name": "payments-api", "labels": {"team": "payments"}},
        "spec": {"spiffe_id": "spiffe://prod.example.org/payments/api",
            "recipient": {"kubernetes": {"issuer_profile":"prod-k8s", "namespace":"payments",
                                         "service_account":"api"}, "unix_uid":10001},
            "jwt": {"max_ttl":"5m", "audiences":["ledger"]}}
    }))?;
    cluster.reject_audit.store(true, Ordering::Release);
    assert!(client
        .create_workload_definition(&definition)
        .await
        .is_err());
    cluster.reject_audit.store(false, Ordering::Release);
    assert!(client.list_workload_definitions().await?.is_empty());
    let created = client.create_workload_definition(&definition).await?;
    let mut fetched = client.get_workload_definition("payments-api").await?;
    assert_eq!(created.revision, fetched.revision);
    fetched
        .definition
        .metadata
        .labels
        .insert("tier".into(), "backend".into());
    let replacement = ReplaceDefinition {
        expected_revision: fetched.revision,
        definition: fetched.definition,
    };
    let changed = client
        .replace_workload_definition("payments-api", &replacement)
        .await?;
    assert_ne!(changed.revision, created.revision);
    let list = client.list_workload_definitions().await?;
    assert!(
        matches!(list.as_slice(), [item] if item.revision == changed.revision && item.definition.metadata.labels.get("tier").map(String::as_str) == Some("backend"))
    );
    assert!(client
        .delete_workload_definition(
            "payments-api",
            &DeleteDefinition {
                expected_revision: created.revision
            }
        )
        .await
        .is_err());
    client
        .delete_workload_definition(
            "payments-api",
            &DeleteDefinition {
                expected_revision: changed.revision,
            },
        )
        .await?;
    assert!(client.list_workload_definitions().await?.is_empty());
    Ok(())
}

async fn routed_user(
    root: &Cluster,
    username: &str,
    target: &str,
    mfa: bool,
) -> TestResult<pw_ca::CertPair> {
    let mut request = certificate_request(&root.name, username, &["root-user"]);
    request.route_to_cluster = Some("leaf".into());
    request.route_to_app = Some(RouteToApp {
        name: target.into(),
        session_id: uuid::Uuid::new_v4().to_string(),
        target_port: 0,
        cluster: "leaf".into(),
    });
    request.mfa_verified = mfa;
    Ok(root.ca.issue_tls(request).await?)
}

async fn wait_for_target(pool: &RelayPool, target: &str) -> TestResult {
    tokio::time::timeout(Duration::from_secs(5), async {
        while pool.relay_for_target(target).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

async fn request<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
) -> TestResult<String> {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: billing\r\nContent-Length: 0\r\n\r\n")
        .await?;
    stream.flush().await?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            if header.len() >= 16384 {
                return Err("oversized HTTP response".into());
            }
            header.push(stream.read_u8().await?);
        }
        let header = String::from_utf8(header)?;
        if !header.starts_with("HTTP/1.1 200 ") {
            return Err(format!("application rejected: {header}").into());
        }
        let length = header
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length")
                    .then_some(value.trim())
            })
            .ok_or("missing response length")?
            .parse::<usize>()?;
        if length > 4096 {
            return Err("oversized HTTP body".into());
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(String::from_utf8(body)?)
    })
    .await?
}

async fn assert_denied(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> TestResult {
    let sent = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: billing\r\nContent-Length: 0\r\n\r\n")
        .await;
    let response = match sent {
        Ok(()) => {
            let mut byte = [0];
            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await?
        }
        Err(error) => Err(error),
    };
    match response {
        Ok(0) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        other => Err(format!("denial did not close transport: {other:?}").into()),
    }
}

// Drive the supported source guard protocol, not a copy of its private framing.
// The independently supplied header models an authenticated root forwarding a
// forged/foreign/expired user certificate to the leaf.
async fn forwarded_request(
    root: &Cluster,
    source: &pw_ca::CertPair,
    header: &[u8],
) -> TestResult<Option<String>> {
    let transport = pw_test_support::certificate_transport(root.ca.as_ref(), source).await?;
    let context = transport.auth_context().cloned().ok_or("missing source possession proof")?;
    let runtime = root.enforcement.session_runtime.as_ref().ok_or("missing source runtime")?;
    let locks = root.enforcement.locks.as_ref().ok_or("missing source locks")?;
    let admission = locks.check_guarded(&context.identity().username).await?;
    let expires = context.expires_at();
    let guard = SessionGuard::admit(runtime, context, admission, expires).await?;
    let (mut client, downstream) = tokio::io::duplex(16 * 1024);
    let pool = root.pool.clone();
    let header = header.to_vec();
    let session = AbortOnDropHandle::new(tokio::spawn(pw_session::forwarded::relay(
        guard,
        downstream,
        pw_session::forwarded::Request {
            protocol: pw_session::forwarded::Protocol::App,
            app_assertion: None,
        },
        async move { Ok(pool.open("leaf/leaf", &header).await?.into_stream()) },
    )));
    let response = request(&mut client).await;
    drop(client);
    let joined = tokio::time::timeout(Duration::from_secs(5), session).await??;
    match response {
        Ok(body) => {
            joined?;
            Ok(Some(body))
        }
        Err(error) if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(error.kind(), std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset)
        }) => Ok(None),
        Err(error) => Err(error),
    }
}

#[tokio::test]
async fn public_root_to_leaf_http_reissues_locally_and_denies_before_target() -> TestResult {
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter("pathward_server=debug,pw_proxy=debug,pw_identity=debug,pw_session=debug")
        .with_test_writer()
        .finish();
    let _tracing = tracing::subscriber::set_default(subscriber);
    let shutdown = CancellationToken::new();
    let _stop = shutdown.clone().drop_guard();
    let root = Cluster::new("root", role("root-user", ResourceKind::Cluster, false)).await?;
    let leaf = Cluster::new("leaf", role("leaf-viewer", ResourceKind::App, true)).await?;
    let root_view = root.ca.trust_view(CaType::Tls).await?;
    let leaf_view = leaf.ca.trust_view(CaType::Tls).await?;
    root.trust
        .create_remote(pw_federation::RemoteCluster {
            name: "leaf".into(),
            leaf_trust: leaf_view.clone().into_signed(),
            leaf_recovery_ca_pem: leaf.ca.recovery_anchor().await?,
            enabled: true,
            created_at: SystemTime::now(),
        })
        .await?;
    root.ingress.reload_tunnel_trust(&[leaf_view], Vec::new())?;
    leaf.trust
        .create_trusted(
            TrustedCluster {
                name: "root".into(),
                root_proxy_addr: format!("localhost:{}", root.address.port()),
                tunnel_addr: format!("localhost:{}", root.address.port()),
                enabled: true,
                role_map: pw_federation::parse_role_map("root-user=leaf-viewer")?,
                root_trust: root_view.into_signed(),
                root_recovery_ca_pem: root.ca.recovery_anchor().await?,
                created_at: SystemTime::now(),
            },
            leaf.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("trusted_cluster.created").for_operation("fixture-trust", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;

    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}", upstream.local_addr()?);
    let (observed, mut observations) = tokio::sync::mpsc::unbounded_channel::<String>();
    let target_connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted = target_connections.clone();
    let upstream_stop = shutdown.clone();
    let upstream_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = upstream_stop.cancelled() => break,
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(result) = result { result??; }
                }
                incoming = upstream.accept() => {
                    let (mut stream, _) = incoming?;
                    accepted.fetch_add(1, Ordering::AcqRel);
                    let observed = observed.clone();
                    connections.spawn(async move {
                        let mut header = Vec::new();
                        while !header.ends_with(b"\r\n\r\n") {
                            if header.len() >= 16384 { return Err("oversized upstream request".into()); }
                            header.push(stream.read_u8().await?);
                        }
                        let header = String::from_utf8(header)?;
                        let jwt = header.lines().find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case(pw_app::http_proxy::JWT_HEADER).then_some(value.trim())
                        }).ok_or("upstream request lacked signed assertion")?;
                        observed.send(jwt.to_owned())?;
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nleaf-authorized").await?;
                        stream.shutdown().await?;
                        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                    });
                }
            }
        }
        connections.shutdown().await;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    }));
    pw_adminops::relays::provision_relay(
        &leaf.backend,
        &leaf.audit,
        "fixture",
        pw_adminops::relays::ProvisionRelayReq {
            node_name: "billing-relay".into(),
            roles: vec!["relay".into()],
            ttl_secs: 300,
            apps: vec![pw_adminops::relays::AppEntryDto {
                name: "billing".into(),
                uri: uri.clone(),
                tcp_ports: Vec::new(),
                tls_ca_pems: Vec::new(),
                cluster_hostname: None,
                required_roles: vec!["leaf-viewer".into()],
            }],
        },
        &pw_adminops::relays::ProxyParams {
            proxy_addr: leaf.address.to_string(),
            proxy_sni: "localhost".into(),
        },
        "fixture-relay",
        Vec::new(),
    )
    .await?;
    let root_task = root.start(shutdown.clone()).await?;
    let leaf_task = leaf.start(shutdown.clone()).await?;
    let relay_cert = leaf
        .ca
        .issue_tls(certificate_request("leaf", "billing-relay", &["relay"]))
        .await?;
    let relay_tls = leaf.connect(&relay_cert, pw_mux::ALPN_TUNNEL_TLS).await?;
    let bridge = Arc::new(pw_app::relay::AppBridge::new(BTreeMap::from([(
        "billing".into(),
        pw_app::AppSpec {
            uri,
            tcp_ports: Vec::new(),
            tls_ca_pems: Vec::new(),
        },
    )]))?);
    let relay_roots = leaf.ca.trust_view(CaType::Tls).await?;
    let relay_stop = shutdown.clone();
    let relay_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut session = pw_identity::forwarded::establish(
            relay_tls,
            generate_host_key()?,
            relay_roots.public_keys(),
            bridge,
        )
        .await?;
        tokio::select! { result = session.wait_closed() => result, _ = relay_stop.cancelled() => session.close().await }
    }));
    wait_for_target(&leaf.pool, "billing").await?;
    let limits = Arc::new(pw_app::ConnLimiter::new(1));
    let tunnels = Arc::new(LeafTunnels {
        ca: leaf.ca.clone(),
        roles: leaf.roles.clone(),
        enforcement: leaf.enforcement.clone(),
        app_ttl: Duration::from_secs(60),
        user_connections: limits.clone(),
        trust: leaf.trust.clone(),
        pool: leaf.pool.clone(),
        backend: leaf.backend.clone(),
        cluster: "leaf".into(),
        health: LeafHealth::default(),
    });
    let manager_stop = shutdown.clone();
    let manager =
        AbortOnDropHandle::new(tokio::spawn(async move { tunnels.run(manager_stop).await }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !root.pool.contains("leaf/leaf") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| Error::unavailable("root never registered the leaf tunnel"))?;

    let user = routed_user(&root, "alice", "billing", true).await?;
    let user_der = pw_ca::pem_to_der(&user.cert_pem)?;
    assert_eq!(
        forwarded_request(&root, &user, &user_der).await?.as_deref(),
        Some("leaf-authorized"),
    );
    tokio::time::timeout(Duration::from_secs(1), observations.recv())
        .await?.ok_or("forwarded positive control did not reach upstream")?;
    let before_invalid_headers = target_connections.load(Ordering::Acquire);
    // Bad headers can close before a remote guard exists to send STOPPED. Keep
    // that deliberately uncertain source separate from Alice's later lock proof.
    let invalid_source = routed_user(&root, "malformed-header-source", "billing", true).await?;
    let mut forged = user_der.clone();
    *forged.last_mut().ok_or("empty certificate")? ^= 1;
    assert!(
        forwarded_request(&root, &invalid_source, &forged).await?.is_none(),
        "forged signature entered leaf protocol"
    );
    let wrong_root = leaf
        .ca
        .issue_tls(certificate_request("leaf", "outsider", &["root-user"]))
        .await?;
    assert!(
        forwarded_request(&root, &invalid_source, &pw_ca::pem_to_der(&wrong_root.cert_pem)?).await?.is_none(),
        "wrong CA entered leaf protocol"
    );
    let mut short = certificate_request("root", "expired", &["root-user"]);
    short.ttl = Duration::from_secs(1);
    let expired = root.ca.issue_tls(short).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(
        forwarded_request(&root, &invalid_source, &pw_ca::pem_to_der(&expired.cert_pem)?).await?.is_none(),
        "expired source entered leaf protocol"
    );
    assert_eq!(target_connections.load(Ordering::Acquire), before_invalid_headers);
    let mut connection = root.connect(&user, pw_mux::ALPN_PROXY_APP).await?;
    assert_eq!(request(&mut connection).await?, "leaf-authorized");
    let jwt = tokio::time::timeout(Duration::from_secs(1), observations.recv())
        .await?
        .ok_or("upstream observation closed")?;
    let jwt_keys = leaf.ca.ca_certs(CaType::Jwt).await?;
    let key = jsonwebtoken::DecodingKey::from_ec_pem(
        jwt_keys.first().ok_or("missing JWT public key")?.as_bytes(),
    )?;
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_audience(&["billing"]);
    validation.set_issuer(&["leaf"]);
    let claims = jsonwebtoken::decode::<pw_ca::AppJwtClaims>(&jwt, &key, &validation)?.claims;
    assert_eq!(claims.roles, vec!["leaf-viewer"]);
    assert_eq!(claims.sub, "alice");
    assert!(
        claims.exp
            <= SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs()
                + 30
    );

    let successful_connections = target_connections.load(Ordering::Acquire);
    let mut wrong_port = certificate_request("root", "port-probe", &["root-user"]);
    wrong_port.mfa_verified = true;
    wrong_port.route_to_cluster = Some("leaf".into());
    wrong_port.route_to_app = Some(RouteToApp {
        name: "billing".into(),
        session_id: uuid::Uuid::new_v4().to_string(),
        target_port: 1,
        cluster: "leaf".into(),
    });
    let wrong_port = root.ca.issue_tls(wrong_port).await?;
    let mut denied_port = root.connect(&wrong_port, pw_mux::ALPN_PROXY_APP).await?;
    assert_denied(&mut denied_port).await?;
    assert_eq!(
        target_connections.load(Ordering::Acquire),
        successful_connections,
        "unenrolled port opened target TCP"
    );
    for (target, mfa, alpn) in [
        ("billing", true, pw_mux::ALPN_PROXY_APP),
        ("billing", false, pw_mux::ALPN_PROXY_APP),
        ("unknown", true, pw_mux::ALPN_PROXY_APP),
        ("billing", true, pw_mux::ALPN_PROXY_SSH),
    ] {
        let denied = routed_user(&root, "alice", target, mfa).await?;
        let mut stream = root.connect(&denied, alpn).await?;
        assert_denied(&mut stream).await?;
        assert_eq!(
            target_connections.load(Ordering::Acquire),
            successful_connections,
            "denied request opened target TCP: target={target}, MFA={mfa}, ALPN={alpn:?}"
        );
    }
    assert_eq!(request(&mut connection).await?, "leaf-authorized");
    observations
        .recv()
        .await
        .ok_or("second accepted request missing")?;
    let admissions = leaf
        .audit
        .search(Some("federation.local.admitted".into()), 100)
        .await?;
    let admitted = admissions
        .iter()
        .find(|event| event.fields.get("user").map(String::as_str) == Some("alice"))
        .ok_or("missing durable leaf admission")?;
    let events = leaf.audit.search(None, 100).await?;
    let linked: Vec<_> = events
        .iter()
        .filter(|event| event.operation_id == admitted.operation_id)
        .collect();
    assert!(linked.iter().any(|event| event.kind == "cert.issued"));
    assert!(linked
        .iter()
        .any(|event| event.kind == "federation.target.admitted"));
    let root_fingerprint =
        pw_identity::certificate_fingerprint(&pw_ca::pem_to_der(&user.cert_pem)?);
    assert_eq!(
        admitted.fields.get("root_certificate"),
        Some(&root_fingerprint)
    );

    // A source-side lock must join even the guards dropped during denied admissions.
    root.auth
        .locks
        .create_audited(
            pw_locks::Lock::new("alice", "root lock"),
            root.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("lock.created").for_operation("root-lock", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;
    assert_denied(&mut connection).await?;
    drop(connection);

    let bob = routed_user(&root, "bob", "billing", true).await?;
    let mut bob_connection = root.connect(&bob, pw_mux::ALPN_PROXY_APP).await?;
    assert_eq!(request(&mut bob_connection).await?, "leaf-authorized");
    observations
        .recv()
        .await
        .ok_or("Bob's accepted request missing")?;
    leaf.auth
        .locks
        .create_audited(
            pw_locks::Lock::new("bob", "leaf lock"),
            leaf.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("lock.created").for_operation("leaf-lock", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;
    assert_denied(&mut bob_connection).await?;
    drop(bob_connection);
    let before_denials = target_connections.load(Ordering::Acquire);
    let mut locked = root.connect(&bob, pw_mux::ALPN_PROXY_APP).await?;
    assert_denied(&mut locked).await?;
    assert_eq!(target_connections.load(Ordering::Acquire), before_denials);

    let charlie = routed_user(&root, "charlie", "billing", true).await?;
    let editable_roles: Arc<dyn pw_rbac::RoleStore> = leaf.roles.clone();
    let mut forbidden = role("leaf-viewer", ResourceKind::App, true);
    forbidden.allow.clear();
    pw_adminops::roles::put(
        &editable_roles,
        &leaf.audit,
        "fixture",
        forbidden,
        "deny-app",
        Vec::new(),
    )
    .await?;
    let mut forbidden = root.connect(&charlie, pw_mux::ALPN_PROXY_APP).await?;
    assert_denied(&mut forbidden).await?;
    assert_eq!(target_connections.load(Ordering::Acquire), before_denials);
    pw_adminops::roles::put(
        &editable_roles,
        &leaf.audit,
        "fixture",
        role("leaf-viewer", ResourceKind::App, true),
        "restore-app",
        Vec::new(),
    )
    .await?;
    leaf.reject_audit.store(true, Ordering::Release);
    let mut unauditable = root.connect(&charlie, pw_mux::ALPN_PROXY_APP).await?;
    assert_denied(&mut unauditable).await?;
    assert_eq!(target_connections.load(Ordering::Acquire), before_denials);
    leaf.reject_audit.store(false, Ordering::Release);
    let mut recovered = root.connect(&charlie, pw_mux::ALPN_PROXY_APP).await?;
    assert_eq!(request(&mut recovered).await?, "leaf-authorized");
    observations
        .recv()
        .await
        .ok_or("recovered request missing")?;
    leaf.trust.set_trusted_enabled("root", false).await?;
    assert_denied(&mut recovered).await?;
    assert!(observations.try_recv().is_err());
    drop(recovered);
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), async {
        manager.await??;
        relay_task.await??;
        root_task.await??;
        leaf_task.await??;
        upstream_task.await??;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    Ok(())
}

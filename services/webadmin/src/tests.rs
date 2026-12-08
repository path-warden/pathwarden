//! Admin API integration tests over a mock `AdminState`: middleware gating (session/admin/CSRF),
//! read projections (with secret redaction), and audited mutations (Requirements 1, 3–14, 16).
//!
//! This entire file is test-only: it is declared `#[cfg(test)]` in `lib.rs` and gated below.
#![cfg(test)]

use crate::router;
use crate::state::AdminState;
use async_trait::async_trait;
use axum::body::Body;
use http::{Request, StatusCode};
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt, Item, MemoryBackend};
use pw_ca::Issuer;
use pw_config::{ConfigHandle, PathwayLimitsConfig, PathwaysConfig, Root};
use pw_credentials::{CredentialAuthority, CredentialAuthorityDeps, TtlCaps};
use pw_errs::Result as PwResult;
use pw_identity::Traits;
use pw_locks::BackendLockStore;
use pw_metrics::Metrics;
use pw_pathways::{BackendRegistry, MockBackend};
use pw_pathways_remote::HostRegistry;
use pw_pathways_svc::{
    ImmediateReadiness, Orchestrator, OrchestratorDeps, PathwayPolicy, PathwayStore,
};
use pw_rbac::{
    Action, BackendRoleStore, Checker, LabelSelector, ResourceKind, Role, RoleStore, Rule,
};
use pw_test_support::{anonymous_transport_context, required, TestResult};
use pw_tunnel::RelayPool;
use pw_websession::{CompletedLogin, SessionManager};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

mod downstream;
pub(crate) mod saml;
mod saml_candidate;
pub(crate) mod workforce;
mod telemetry;

const FIXTURE_BROWSER_NONCE: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Forwards audit operations while allowing deletion-failure tests to inject stage/accept errors.
struct DeleteFaultLog {
    inner: BackendLog,
    fail_stage: bool,
    fail_accept: bool,
}
#[async_trait]
impl Log for DeleteFaultLog {
    async fn emit(&self, event: AuditEvent) -> PwResult<AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> PwResult<BatchReceipt> {
        if self.fail_stage && intent.event.kind == "webuser.deleted" {
            return Err(pw_errs::Error::unavailable("injected delete stage failure"));
        }
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> PwResult<AuditReceipt> {
        if self.fail_accept && release.phase == "commit" {
            return Err(pw_errs::Error::unavailable(
                "injected delete acceptance failure",
            ));
        }
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> PwResult<AuditReceipt> {
        self.inner.commit(intent, batch).await
    }
    async fn check_release(&self, release: &ReleaseRef) -> PwResult<AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> PwResult<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

const ROOT_YAML: &str = r#"
version: v1
cluster_name: test-cluster
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  join_token: "super-secret"
pathways:
  enabled: true
  max_total: 50
"#;

async fn state() -> TestResult<(Arc<AdminState>, Arc<pw_websession::Manager>)> {
    state_inner(None, true, None).await
}

async fn state_ephemeral_ca() -> TestResult<(Arc<AdminState>, Arc<pw_websession::Manager>)> {
    state_inner(None, false, None).await
}

fn pathways_cfg() -> PathwaysConfig {
    let mut role_limits = std::collections::BTreeMap::new();
    role_limits.insert(
        "admin".to_string(),
        PathwayLimitsConfig {
            backends: vec!["mock".into()],
            max_vcpus: 8,
            max_mem_mib: 8192,
            max_disk_mib: 0,
            max_per_owner: 10,
            egress_modes: vec!["unrestricted".into(), "restricted".into()],
            delegatable_roles: vec!["viewer".into()],
        },
    );
    PathwaysConfig {
        enabled: true,
        default_backend: Some("mock".into()),
        max_total: Some(10),
        role_limits,
        ..Default::default()
    }
}
async fn state_with_pathways() -> TestResult<(Arc<AdminState>, Arc<pw_websession::Manager>)> {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    state_inner_with(
        backend,
        audit,
        None,
        true,
        None,
        true,
        ConnectorSource::Backend,
    )
    .await
}

async fn state_inner(
    health: Option<Arc<dyn crate::HealthSource>>,
    persistent_ca: bool,
    pathways: Option<Arc<Orchestrator>>,
) -> TestResult<(Arc<AdminState>, Arc<pw_websession::Manager>)> {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    state_inner_with(
        backend,
        audit,
        health,
        persistent_ca,
        pathways,
        false,
        ConnectorSource::Backend,
    )
    .await
}

enum ConnectorSource {
    Backend,
    Static,
    Trusted(reqwest::Url),
    Saml { metadata_url: String, pin: String, stable_subject: bool },
}

async fn state_inner_with(
    backend: Arc<MemoryBackend>,
    audit: Arc<dyn Log>,
    health: Option<Arc<dyn crate::HealthSource>>,
    persistent_ca: bool,
    pathways: Option<Arc<Orchestrator>>,
    build_pathways: bool,
    connector_source: ConnectorSource,
) -> TestResult<(Arc<AdminState>, Arc<pw_websession::Manager>)> {
    let roles = BackendRoleStore::new(
        backend.clone(),
        audit.clone(),
        vec![Role {
            name: "viewer".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::User, ResourceKind::Cluster],
                actions: vec![Action::Read, Action::List],
                labels: LabelSelector::default(),
            }, Rule {
                resources: vec![ResourceKind::IdentitySecurity],
                actions: vec![Action::Read, Action::TelemetryDisable],
                labels: LabelSelector([
                    ("tenant".into(), "north".into()),
                    ("integration".into(), "secops".into()),
                ].into_iter().collect()),
            }],
            deny: vec![],
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }],
    )
    .await?;
    let checker: Arc<dyn Checker> = roles.checker();
    let health = health.unwrap_or_else(|| {
        Arc::new(crate::BackendHealth {
            backend: backend.clone(),
        })
    });
    let root = Root::from_yaml_str(ROOT_YAML)?;
    let web_users = Arc::new(pw_webuser::WebUserStore::new(
        backend.clone(),
        4,
        audit.clone(),
    )?);
    let root_roles = if build_pathways {
        vec!["admin".into(), "viewer".into()]
    } else {
        vec!["admin".into()]
    };
    web_users
        .put(
            "root",
            root_roles.clone(),
            "pw",
            "test-seed",
            "test-seed-root",
            Vec::new(),
        )
        .await?;
    web_users
        .put(
            "alice",
            vec!["viewer".into()],
            "pw",
            "test-seed",
            "test-seed-alice",
            Vec::new(),
        )
        .await?;
    let providers = Arc::new(pw_sso::registry::ProviderRegistry::new());
    let mut connector_resource: pw_sso::resource::SsoConnectorResource = serde_json::from_value(
        if let ConnectorSource::Saml { metadata_url, stable_subject, .. } = &connector_source {
            serde_json::json!({
                "schema_version": 1, "name": "saml", "revision": 0, "enabled": true, "kind": "saml",
                "metadata_url": metadata_url, "issuer": saml::ISSUER, "audience": saml::AUDIENCE,
                "assertion_consumer_url": saml::ACS, "binding": "http_post", "test_mode": true,
                "signing_certificates": ["test-pin"], "require_signed_assertions": true,
                "use_email_name_id": true,
                "stable_subject_attribute": stable_subject.then_some("subjectId"),
                "mappings": [{"claim": "groups", "value": "operators", "roles": ["admin"]}]
            })
        } else { serde_json::json!({
            "schema_version": 1, "name": "default", "revision": 0, "enabled": true, "kind": "oidc",
            "issuer": "https://idp.example.com", "client_id": "client", "client_secret": "test-secret",
            "redirect_uri": "https://proxy/web/sso/default/callback", "scopes": ["openid", "email"],
            "username_claim": "sub", "groups_claim": "groups",
            "mappings": [{"claim": "groups", "value": "admins", "roles": ["admin"]}],
            "endpoints": {"authorization": "https://idp.example.com/authorize", "token": "https://idp.example.com/token", "jwks": "https://idp.example.com/jwks"}
        }) },
    )?;
    let backend_dyn: Arc<dyn pw_backend::Backend> = backend.clone();
    let factory: Arc<dyn pw_sso::registry::ProviderFactory> = match &connector_source {
        ConnectorSource::Trusted(logout_url) => {
            connector_resource.logout_policy = pw_sso::resource::LogoutPolicy::OidcRpInitiated;
            Arc::new(TrustedSsoFactory { logout_url: logout_url.clone() })
        }
        _ => Arc::new(crate::OidcProviderFactory),
    };
    let secret = match &connector_source {
        ConnectorSource::Saml { pin, .. } => ("test-pin".into(), pin.clone()),
        _ => ("test-secret".into(), "secret".into()),
    };
    let static_connectors = match connector_source {
        ConnectorSource::Backend => {
            pw_adminops::sso::put_connector(
                &backend_dyn,
                &connector_resource,
                &["admin".to_string(), "viewer".to_string()]
                    .into_iter()
                    .collect(),
                &audit,
                "fixture",
                pw_adminops::OperationContext {
                    operation_id: "fixture-connector".to_owned(),
                    checks: Vec::new(),
                },
            )
            .await?;
            Vec::new()
        }
        ConnectorSource::Static | ConnectorSource::Trusted(_) | ConnectorSource::Saml { .. } => vec![connector_resource],
    };
    let resolver = pw_sso::registry::SecretMapResolver::new([secret])?;
    providers
        .start_backend(
            backend_dyn.clone(),
            audit.clone(),
            static_connectors.clone(),
            ["admin".to_string(), "viewer".to_string()]
                .into_iter()
                .collect(),
            Arc::new(resolver),
            factory,
        )
        .await?;
    let connectors = pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?;
    let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let policy = Arc::new(pw_auth::ControlPlaneSessionPolicy {
        cluster: "test-cluster".into(),
        roles: roles.clone(),
        locks: locks.clone(),
        web_users: web_users.clone(),
        providers: providers.clone(),
        connectors,
        scim: pw_scim::ScimStore::new(backend.clone(), audit.clone())?,
        static_connectors: Arc::new(static_connectors),
        group_role_bindings: Default::default(),
        max_ttl: Duration::from_secs(12 * 3600),
    });
    let ca = Arc::new(
        pw_ca::CertAuthority::load_or_init(
            "test-cluster",
            pw_ca::Encryptor::from_master(b"unit-key")?,
            backend.clone(),
            audit.clone(),
        )
        .await?,
    );
    let sessions = Arc::new(pw_websession::Manager::new(
        backend.clone(),
        ca.clone(),
        "test-cluster",
        audit.clone(),
        policy,
    )?);
    sessions.activate_remediation(None).await?;
    for (user, selector, roles_for_identity) in [
        ("root", "admin-tok", root_roles),
        ("alice", "user-tok", vec!["viewer".into()]),
    ] {
        let authority = web_users
            .verify_authority(user, "pw")
            .await?
            .ok_or("seed login failed")?;
        let op = format!("fixture-login-{user}");
        let transport = anonymous_transport_context(Some("192.0.2.7".parse()?)).await?;
        let source_binding = transport.browser_binding(FIXTURE_BROWSER_NONCE)?;
        let context = sessions
            .complete_login(
                &op,
                CompletedLogin {
                    identity: pw_identity::Identity {
                        username: user.into(),
                        roles: roles_for_identity,
                        traits: Traits::new(),
                        mfa_verified: false,
                    },
                    connector_id: "local".into(),
                    authentication_methods: vec!["password".into()],
                    oidc_subject_binding: None,
                    connector_revision: None,
                    saml_subject_binding: None,
                    saml_logout: None,
                    source_binding,
                    source_ip: Some("192.0.2.7".parse()?),
                    credential_expires_at: SystemTime::now() + Duration::from_secs(3600),
                    flow_id: op.clone(),
                    checks: vec![authority.check],
                    login_token_id: None,
                },
            )
            .await?;
        let (token, _) = sessions.issue(&op, &context).await?;
        backend
            .put(Item::new(
                format!("/webadmin_test/tokens/{selector}"),
                token.into_bytes(),
            ))
            .await?;
    }
    let pathways = if build_pathways {
        let mut registry = BackendRegistry::new();
        registry.register(Arc::new(MockBackend::new("mock")));
        let credentials = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
            ca: ca.clone(),
            backend: backend.clone(),
            audit: audit.clone(),
            locks: locks.clone(),
            roles: roles.clone(),
            checker: checker.clone(),
            trust: Arc::new(pw_federation::TrustStore::new(backend.clone())),
            web_sessions: Some(sessions.clone()),
            cluster: "test-cluster".into(),
            caps: TtlCaps::default(),
        })?);
        Some(Arc::new(Orchestrator::new(OrchestratorDeps {
            admission: pw_pathways_svc::AdmissionPolicy::Development,
            profile_config_checks: Vec::new(),
            backends: registry,
            store: PathwayStore::new(backend.clone(), audit.clone()),
            rbac: checker.clone(),
            locks: locks.clone(),
            audit: audit.clone(),
            delegator: credentials,
            readiness: Arc::new(ImmediateReadiness),
            policy: PathwayPolicy::from_config(&pathways_cfg())?,
            proxy_addr: "pathwarden-server:8443".into(),
            proxy_sni: "pathwarden-server".into(),
            readiness_timeout: Duration::from_millis(200),
            default_backend: Some("mock".into()),
            config: None,
        })))
    } else {
        pathways
    };
    let st = Arc::new(AdminState {
        sessions: sessions.clone(),
        checker,
        roles: roles.clone() as Arc<dyn RoleStore>,
        relays: Arc::new(RelayPool::new()),
        hosts: Arc::new(HostRegistry::new(backend.clone())),
        pathways,
        providers,
        config: Arc::new(ConfigHandle::new(root, backend.clone(), audit.clone()).await?),
        metrics: Arc::new(Metrics::new()),
        audit: audit.clone(),
        backend: backend.clone(),
        recordings: Arc::new(pw_recording::RecordingStore::new(backend.clone())),
        locks,
        web_users,
        assignment_writers: Arc::new(Default::default()),
        health,
        cluster: "test-cluster".into(),
        persistent_ca,
        proxy_public_addr: "pathwarden-server:8443".into(),
        proxy_sni: "pathwarden-server".into(),
    });
    Ok((st, sessions))
}

async fn state_with_delete_fault(
    fail_stage: bool,
    fail_accept: bool,
) -> TestResult<(Arc<AdminState>, Arc<pw_websession::Manager>)> {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(DeleteFaultLog {
        inner: BackendLog::new(backend.clone()),
        fail_stage,
        fail_accept,
    });
    state_inner_with(
        backend,
        audit,
        None,
        true,
        None,
        false,
        ConnectorSource::Backend,
    )
    .await
}

async fn resolve_auth(st: &Arc<AdminState>, auth: &str) -> TestResult<String> {
    let selector = auth.strip_prefix("pathward_session=").unwrap_or(auth);
    if selector == "admin-tok" || selector == "user-tok" {
        let item = st
            .backend
            .get(&format!("/webadmin_test/tokens/{selector}"))
            .await?;
        return Ok(String::from_utf8(item.value)?);
    }
    Ok(selector.to_string())
}

async fn request_with_transport(
    builder: http::request::Builder,
    body: Body,
    nonce: &str,
) -> TestResult<http::Request<Body>> {
    let context = anonymous_transport_context(Some("192.0.2.7".parse()?)).await?;
    let source_binding = context.browser_binding(nonce)?;
    let mut request = builder.body(body)?;
    request.extensions_mut().insert(context);
    request.extensions_mut().insert(source_binding);
    Ok(request)
}

async fn call(
    st: Arc<AdminState>,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    csrf: bool,
    body: Option<serde_json::Value>,
) -> TestResult<(StatusCode, serde_json::Value)> {
    let mut cookies = Vec::new();
    if let Some(tok) = auth {
        cookies.push(format!(
            "pathward_session={}",
            resolve_auth(&st, tok).await?
        ));
        cookies.push(format!("__Host-pathward_browser={FIXTURE_BROWSER_NONCE}"));
    }
    if csrf {
        cookies.push("csrf=tok123".to_string());
    }
    let mut builder = Request::builder().method(method).uri(uri);
    if !cookies.is_empty() {
        builder = builder.header("cookie", cookies.join("; "));
    }
    if csrf {
        builder = builder
            .header("x-csrf-token", "tok123")
            .header("idempotency-key", uuid::Uuid::new_v4().to_string());
    }
    let req = match body {
        Some(b) => {
            request_with_transport(
                builder.header("content-type", "application/json"),
                Body::from(serde_json::to_vec(&b)?),
                FIXTURE_BROWSER_NONCE,
            )
            .await?
        }
        None => request_with_transport(builder, Body::empty(), FIXTURE_BROWSER_NONCE).await?,
    };
    let resp = router(st).oneshot(req).await?;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    Ok((status, json))
}

async fn call_raw(
    st: Arc<AdminState>,
    method: &str,
    uri: &str,
    auth: Option<&str>,
) -> TestResult<(StatusCode, http::HeaderMap, Vec<u8>)> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = auth {
        builder = builder.header(
            "cookie",
            format!(
                "pathward_session={}; __Host-pathward_browser={FIXTURE_BROWSER_NONCE}",
                resolve_auth(&st, tok).await?
            ),
        );
    }
    let req = request_with_transport(builder, Body::empty(), FIXTURE_BROWSER_NONCE).await?;
    let resp = router(st).oneshot(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    Ok((status, headers, bytes.to_vec()))
}

// --- session recordings (specs/session-recording) --------------------------------------------

/// Seed a recording into the state's backend so the read store observes it.
async fn seed_recording(st: &Arc<AdminState>, id: &str, output: &[u8]) -> TestResult {
    use pw_session::Recorder as _;
    let rec = pw_recording::BackendRecorder::new(st.backend.clone(), st.audit.clone(), 1 << 20);
    let meta = pw_session::SessionMeta::new(id, pw_session::SessionKind::SshPty, "alice", "node-1")
        .with_geometry(80, 24);
    rec.start(&meta).await?;

    rec.write(id, output).await?;
    rec.close(id).await?;
    Ok(())
}
async fn issue_test_session(st: &Arc<AdminState>, user: &str) -> TestResult<String> {
    let authority = st
        .web_users
        .authority(user)
        .await?
        .ok_or("missing test user")?;
    let op = format!("test-session-{user}");
    let transport = anonymous_transport_context(Some("192.0.2.7".parse()?)).await?;
    let context = st
        .sessions
        .complete_login(
            &op,
            CompletedLogin {
                identity: pw_identity::Identity {
                    username: user.into(),
                    roles: authority.user.roles.clone(),
                    traits: Traits::new(),
                    mfa_verified: false,
                },
                connector_id: "local".into(),
                authentication_methods: vec!["password".into()],
                oidc_subject_binding: None,
                connector_revision: None,
                saml_subject_binding: None,
                saml_logout: None,
                source_binding: transport.browser_binding(FIXTURE_BROWSER_NONCE)?,
                source_ip: Some("192.0.2.7".parse()?),
                credential_expires_at: SystemTime::now() + Duration::from_secs(3600),
                flow_id: op.clone(),
                checks: vec![authority.check],
                login_token_id: None,
            },
        )
        .await?;
    Ok(st.sessions.issue(&op, &context).await?.0)
}

async fn caller_with_roles(
    st: &Arc<AdminState>,
    user: &str,
    roles: &[&str],
) -> TestResult<crate::Caller> {
    let token = if user == "root" {
        resolve_auth(st, "admin-tok").await?
    } else {
        issue_test_session(st, user).await?
    };
    let validated = st.sessions.validate(&token).await?;
    let context = validated.context;
    let admission = st.sessions.authorize(&context, user).await?;
    Ok(crate::Caller {
        identity: pw_identity::Identity {
            username: user.into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Traits::new(),
            mfa_verified: false,
        },
        context,
        session_id: validated.session.id,
        admission,
    })
}

#[tokio::test]
async fn admin_lists_and_gets_recordings() -> TestResult {
    let (st, _) = state().await?;
    seed_recording(&st, "rec-a", b"aaa").await?;
    seed_recording(&st, "rec-b", b"bbb").await?;

    let (status, body) = call(
        st.clone(),
        "GET",
        "/admin/v1/recordings",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(required(body.as_array(), "recording list")?.len(), 2);

    let (status, body) = call(
        st.clone(),
        "GET",
        "/admin/v1/recordings/rec-a",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["session_id"], "rec-a");
    assert_eq!(body["user"], "alice");

    // A kind filter narrows the list.
    let (status, body) = call(
        st.clone(),
        "GET",
        "/admin/v1/recordings?kind=pathway",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        required(body.as_array(), "filtered recording list")?.len(),
        0,
        "no pathway recordings seeded"
    );
    Ok(())
}

#[tokio::test]
async fn get_missing_recording_is_404() -> TestResult {
    let (st, _) = state().await?;
    let (status, _) = call(
        st,
        "GET",
        "/admin/v1/recordings/ghost",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn non_admin_denied_recordings_by_middleware() -> TestResult {
    let (st, _) = state().await?;
    seed_recording(&st, "rec-a", b"x").await?;
    let (status, _) = call(
        st,
        "GET",
        "/admin/v1/recordings",
        Some("user-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn stream_returns_asciicast_and_audits_view() -> TestResult {
    let (st, _) = state().await?;
    seed_recording(&st, "rec-s", b"hello\r\n").await?;
    let (status, headers, bytes) = call_raw(
        st.clone(),
        "GET",
        "/admin/v1/recordings/rec-s/stream",
        Some("admin-tok"),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        required(headers.get("content-type"), "content-type header")?,
        "application/x-asciicast"
    );
    let text = String::from_utf8(bytes)?;
    let mut lines = text.lines();
    assert!(
        required(lines.next(), "asciicast header line")?.contains("\"version\":2"),
        "header first"
    );
    assert!(text.contains(r#""o","hello\r\n"#), "output event present");
    // Content access is audited (REQ-030).
    let viewed = st
        .audit
        .search(Some(pw_audit::events::RECORDING_VIEWED.into()), 0)
        .await?;
    assert_eq!(viewed.len(), 1);
    assert_eq!(
        viewed[0].fields.get("session_id").map(String::as_str),
        Some("rec-s")
    );
    Ok(())
}

#[tokio::test]
async fn export_sets_content_disposition() -> TestResult {
    let (st, _) = state().await?;
    seed_recording(&st, "rec-x", b"data").await?;
    let (status, headers, bytes) = call_raw(
        st.clone(),
        "GET",
        "/admin/v1/recordings/rec-x/export",
        Some("admin-tok"),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        required(
            headers.get("content-disposition"),
            "content-disposition header"
        )?,
        "attachment; filename=\"rec-x.cast\""
    );
    assert!(String::from_utf8(bytes)?.contains("\"version\":2"));
    Ok(())
}

#[tokio::test]
async fn authorize_recording_grant_and_deny() -> TestResult {
    // REQ-029/031/032 at the API layer: admin is allowed; a role with an explicit Recording rule is
    // allowed; anything else is denied fail-closed and the denial is audited.
    let (st, _) = state().await?;
    // Grant Recording read/list to an editable "auditor" role, refreshing the checker live.
    st.roles
        .put_audited(
            Role {
                name: "auditor".into(),
                allow: vec![Rule {
                    resources: vec![ResourceKind::Recording],
                    actions: vec![Action::Read, Action::List],
                    labels: LabelSelector::default(),
                }],
                deny: Vec::new(),
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
            st.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("role.upserted")
                    .with("role", "auditor")
                    .with("actor", "fixture")
                    .for_operation("fixture-role-auditor", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;

    st.web_users
        .put(
            "carol",
            vec!["auditor".into()],
            "pw",
            "fixture",
            "fixture-carol",
            Vec::new(),
        )
        .await?;
    st.web_users
        .put(
            "mallory",
            vec!["viewer".into()],
            "pw",
            "fixture",
            "fixture-mallory",
            Vec::new(),
        )
        .await?;
    let admin = caller_with_roles(&st, "root", &["admin"]).await?;
    let auditor = caller_with_roles(&st, "carol", &["auditor"]).await?;
    let nobody = caller_with_roles(&st, "mallory", &["viewer"]).await?;

    assert!(
        crate::handlers::authorize_recording(&st, &admin, Action::List, "*")
            .await
            .is_ok()
    );
    assert!(
        crate::handlers::authorize_recording(&st, &auditor, Action::Read, "rec-1")
            .await
            .is_ok()
    );
    assert!(
        crate::handlers::authorize_recording(&st, &nobody, Action::Read, "rec-1")
            .await
            .is_err()
    );

    // The denial (and only the denial) is audited.
    let denied = st
        .audit
        .search(Some(pw_audit::events::RECORDING_ACCESS_DENIED.into()), 0)
        .await?;
    assert_eq!(denied.len(), 1);
    Ok(())
}

// --- middleware (Requirement 1, 16) ----------------------------------------------------------

#[tokio::test]
async fn rejects_missing_session() -> TestResult {
    let (st, _) = state().await?;
    let (status, _) = call(st, "GET", "/admin/v1/session", None, false, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_session() -> TestResult {
    let (st, _) = state().await?;
    let (status, _) = call(st, "GET", "/admin/v1/session", Some("garbage"), false, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn rejects_non_admin() -> TestResult {
    let (st, _) = state().await?;
    let (status, _) = call(
        st,
        "GET",
        "/admin/v1/session",
        Some("user-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn admin_get_succeeds() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/session",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["username"], "root");
    assert_eq!(body["is_admin"], true);
    Ok(())
}

#[tokio::test]
async fn session_bootstrap_sets_csrf_cookie() -> TestResult {
    let (st, _) = state().await?;
    let resp = router(st.clone())
        .oneshot(
            request_with_transport(
                Request::builder().uri("/admin/v1/session").header(
                    "cookie",
                    format!(
                        "pathward_session={}; __Host-pathward_browser={FIXTURE_BROWSER_NONCE}",
                        resolve_auth(&st, "admin-tok").await?
                    ),
                ),
                Body::empty(),
                FIXTURE_BROWSER_NONCE,
            )
            .await?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = required(
        resp.headers().get(http::header::SET_COOKIE),
        "csrf set-cookie header",
    )?
    .to_str()?;
    // The SPA reads this to drive the double-submit; it is session-bound and SameSite=Strict.
    assert!(set_cookie.starts_with("csrf="), "got: {set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"));
    Ok(())
}

#[tokio::test]
async fn mutation_without_csrf_is_forbidden() -> TestResult {
    let (st, _) = state().await?;
    let role = serde_json::json!({ "name": "readers", "allow": [], "deny": [] });
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/roles",
        Some("admin-tok"),
        false,
        Some(role),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

// --- reads (Requirements 2, 3, 4, 5, 6) ------------------------------------------------------

#[tokio::test]
async fn relays_and_hosts_empty() -> TestResult {
    let (st, _) = state().await?;
    let (s1, relays) = call(
        st.clone(),
        "GET",
        "/admin/v1/relays",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(required(relays.as_array(), "relay list")?.len(), 0);
    let (s2, hosts) = call(st, "GET", "/admin/v1/hosts", Some("admin-tok"), false, None).await?;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(required(hosts.as_array(), "host list")?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn overview_reports_zero_counts() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/overview",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["relays"], 0);
    assert_eq!(body["connectors"], 1);
    // The default BackendHealth probes a reachable backend → healthy.
    assert_eq!(body["auth_healthy"], true);
    assert_eq!(body["proxy_healthy"], true);
    Ok(())
}

struct StubHealth(crate::HealthReport);
#[async_trait]
impl crate::HealthSource for StubHealth {
    async fn report(&self) -> crate::HealthReport {
        self.0.clone()
    }
}

#[tokio::test]
async fn overview_reflects_degraded_and_unknown_health() -> TestResult {
    // A failing auth check flips the flag; an unknown proxy probe is surfaced as null, not healthy.
    let report = crate::HealthReport {
        auth_healthy: Some(false),
        proxy_healthy: None,
        details: vec!["auth backend: unavailable".into()],
    };
    let (st, _) = state_inner(Some(Arc::new(StubHealth(report))), true, None).await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/overview",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["auth_healthy"], false);
    assert!(
        body["proxy_healthy"].is_null(),
        "unknown is null, not healthy"
    );
    assert_eq!(body["health_details"][0], "auth backend: unavailable");
    Ok(())
}

#[tokio::test]
async fn connectors_never_expose_secret() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/connectors",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let text = body.to_string();
    assert!(!text.contains("client_secret"));
    assert!(!text.contains("secret"));
    assert_eq!(body[0]["name"], "default");
    Ok(())
}

#[tokio::test]
async fn pathways_empty_when_disabled() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/pathways",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(required(body.as_array(), "pathway list")?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn users_are_projected_to_typed_records() -> TestResult {
    let (st, _) = state().await?;
    let scim = pw_scim::ScimStore::new(st.backend.clone(), st.audit.clone())?;
    scim.create_user(
        pw_scim::ScimUser {
            name: "alice".into(),
            display_name: "Alice".into(),
            external_id: String::new(),
            active: true,
        },
        "test",
        "projected-user-alice",
        Vec::new(),
    )
    .await?;
    let (status, body) = call(st, "GET", "/admin/v1/users", Some("admin-tok"), false, None).await?;
    assert_eq!(status, StatusCode::OK);
    let users = required(body.as_array(), "user list")?;
    assert_eq!(users.len(), 1);
    // Typed `ScimUser` re-serializes `name` as `userName`.
    assert_eq!(users[0]["userName"], "alice");
    Ok(())
}

#[tokio::test]
async fn scim_user_and_group_create_delete_and_binding() -> TestResult {
    let (st, _) = state().await?;

    // Create a SCIM user.
    let u = serde_json::json!({ "username": "dana", "display_name": "Dana" });
    let (s1, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/users",
        Some("admin-tok"),
        true,
        Some(u),
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    let (_, users) = call(
        st.clone(),
        "GET",
        "/admin/v1/users",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert!(required(users.as_array(), "created user list")?
        .iter()
        .any(|u| u["userName"] == "dana"));

    // Create a group with a member, set its role binding, and confirm both persisted.
    let g = serde_json::json!({ "name": "eng", "members": ["dana"] });
    let (s2, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/groups",
        Some("admin-tok"),
        true,
        Some(g),
    )
    .await?;
    assert_eq!(s2, StatusCode::OK);
    let bind = serde_json::json!({ "roles": ["developer", "viewer"] });
    let (s3, _) = call(
        st.clone(),
        "PUT",
        "/admin/v1/groups/eng/binding",
        Some("admin-tok"),
        true,
        Some(bind),
    )
    .await?;
    assert_eq!(s3, StatusCode::OK);
    let scim = pw_scim::ScimStore::new(st.backend.clone(), st.audit.clone())?;
    let binding = required(scim.binding("eng").await?, "accepted group binding")?;
    assert_eq!(
        binding.roles,
        vec!["developer".to_string(), "viewer".to_string()]
    );

    // Delete user + group.
    let (s4, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/users/dana",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(s4, StatusCode::OK);
    let (s5, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/groups/eng",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(s5, StatusCode::OK);
    let (_, users) = call(
        st.clone(),
        "GET",
        "/admin/v1/users",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert!(required(users.as_array(), "user list after deletion")?.is_empty());

    // Validation: bad name → 400.
    let bad = serde_json::json!({ "username": "../x", "display_name": "" });
    let (s6, _) = call(
        st,
        "POST",
        "/admin/v1/users",
        Some("admin-tok"),
        true,
        Some(bad),
    )
    .await?;
    assert_eq!(s6, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn config_view_redacts_secrets_and_lists_mutable_paths() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/config",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["effective"]["proxy"]["join_token"], "***");
    assert_eq!(body["effective"]["cluster_name"], "test-cluster");
    assert!(required(
        body["runtime_mutable_paths"].as_array(),
        "runtime mutable path list",
    )?
    .iter()
    .any(|p| p == "pathways.max_total"));
    // Per-field mutability annotation: a runtime-mutable field is true, a restart-only field false.
    assert_eq!(body["mutability"]["pathways.max_total"], true);
    assert_eq!(body["mutability"]["proxy.public_addr"], false);
    Ok(())
}

#[tokio::test]
async fn roles_list_includes_builtins() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(st, "GET", "/admin/v1/roles", Some("admin-tok"), false, None).await?;
    assert_eq!(status, StatusCode::OK);
    let roles = required(body.as_array(), "role list")?;
    let names = required(
        roles
            .iter()
            .map(|role| role["name"].as_str())
            .collect::<Option<Vec<_>>>(),
        "role name",
    )?;
    assert!(names.contains(&"bot"));
    // Built-ins are not editable.
    let bot = required(
        roles.iter().find(|role| role["name"] == "bot"),
        "built-in bot role",
    )?;
    assert_eq!(bot["editable"], false);
    assert_eq!(bot["origin"], "builtin");
    Ok(())
}

// --- mutations (Requirements 8, 11, 13, 14) --------------------------------------------------

#[tokio::test]
async fn browser_role_approval_releases_only_the_reviewed_update() -> TestResult {
    let (st, sessions) = state().await?;
    let rule = Rule {
        resources: vec![ResourceKind::Cluster],
        actions: vec![Action::Write],
        labels: LabelSelector::default(),
    };
    let protected = Role {
        name: "sensitive".into(), allow: vec![rule.clone()], delegated_step_up: vec![rule],
        deny: vec![], require_mfa: false, session_ttl: None,
    };
    pw_adminops::roles::create(&st.roles, &st.audit, "fixture", protected, "seed-sensitive", vec![]).await?;
    let mut readers: Role = serde_json::from_value(serde_json::json!({
        "name":"readers", "allow":[{"resources":["app"],"actions":["read"],"labels":{}}],"deny":[]
    }))?;
    pw_adminops::roles::create(&st.roles, &st.audit, "fixture", readers.clone(), "seed-readers", vec![]).await?;
    let revision = required(st.providers.snapshot().revision("default"), "connector not active")?;
    let provider = st.providers.provider_authority("default", revision).await?;
    let transport = anonymous_transport_context(Some("192.0.2.7".parse()?)).await?;
    let subject = "default|root";
    let flow = "protected-admin-login";
    let login = CompletedLogin {
        identity: pw_identity::Identity {
            username: "root".into(), roles: vec!["admin".into(), "sensitive".into()],
            traits: Traits::new(), mfa_verified: false,
        },
        connector_id: "default".into(), connector_revision: Some(revision),
        authentication_methods: vec!["oidc".into()], oidc_subject_binding: Some(subject.into()),
        saml_subject_binding: None, saml_logout: None,
        source_binding: transport.browser_binding(FIXTURE_BROWSER_NONCE)?,
        source_ip: Some("192.0.2.7".parse()?), credential_expires_at: SystemTime::now() + Duration::from_secs(600),
        flow_id: flow.into(), checks: provider.checks.conditions().to_vec(), login_token_id: None,
    };
    let grant = sessions.complete_login(flow, login).await?;
    let (token, _) = sessions.issue(flow, &grant).await?;
    let app = web_router(st.clone(), &sessions)?;
    let request = |method: &str, path: &str, approval: Option<&str>| {
        let builder = Request::builder().method(method).uri(path)
            .header("cookie", format!("pathward_session={token}; __Host-pathward_browser={FIXTURE_BROWSER_NONCE}; csrf=x"))
            .header("x-csrf-token", "x").header("idempotency-key", "edit-readers")
            .header("content-type", "application/json");
        if let Some(id) = approval { builder.header("x-admin-approval-id", id) } else { builder }
    };
    readers.session_ttl = Some(90);
    let bytes = serde_json::to_vec(&readers)?;
    let digest = |b: &[u8]| hex::encode(ring::digest::digest(&ring::digest::SHA256, b).as_ref());
    let intent = serde_json::json!({
        "kind":"admin", "context":"role.update", "algorithm":"provider", "requester_key":"",
        "target_digest":digest(b"readers"), "action_digest":digest(&bytes), "ttl_secs":60,
    });
    let start = request_with_transport(request("POST", "/web/api/actions", None),
        Body::from(serde_json::to_vec(&intent)?), FIXTURE_BROWSER_NONCE).await?;
    let response = app.clone().oneshot(start).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let challenge: pw_adminops::actions::Challenge = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 8192).await?)?;
    pw_adminops::actions::approve_provider(&st.backend, &challenge.id,
        &pw_sso::registry::FreshAuthentication {username:"root".into(), subject_binding:subject.into()},
        provider.checks.conditions().to_vec()).await?;
    let mut changed = readers.clone();
    changed.session_ttl = Some(900);
    for (body, approval, allowed) in [
        (bytes.clone(), None, false),
        (serde_json::to_vec(&changed)?, Some(challenge.id.as_str()), false),
        (bytes.clone(), Some(challenge.id.as_str()), true),
        (bytes, Some(challenge.id.as_str()), false),
    ] {
        let update = request_with_transport(request("PUT", "/admin/v1/roles/readers", approval),
            Body::from(body), FIXTURE_BROWSER_NONCE).await?;
        let res = app.clone().oneshot(update).await?;
        let status = res.status();
        let message = axum::body::to_bytes(res.into_body(), 8192).await?;
        assert_eq!(status.is_success(), allowed, "{status}: {}", String::from_utf8_lossy(&message));
    }
    assert_eq!(required(st.roles.get("readers").await?, "role missing")?.role, readers);
    Ok(())
}

#[tokio::test]
async fn role_create_update_delete_lifecycle_with_audit() -> TestResult {
    let (st, _) = state().await?;
    let role = serde_json::json!({
        "name": "readers",
        "allow": [{ "resources": ["app"], "actions": ["read"], "labels": {} }],
        "deny": []
    });
    let (s1, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/roles",
        Some("admin-tok"),
        true,
        Some(role.clone()),
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);

    // Duplicate create is a conflict.
    let (s2, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/roles",
        Some("admin-tok"),
        true,
        Some(role),
    )
    .await?;
    assert_eq!(s2, StatusCode::CONFLICT);

    // It now appears as editable.
    let (s3, got) = call(
        st.clone(),
        "GET",
        "/admin/v1/roles/readers",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(got["editable"], true);

    // Delete it.
    let (s4, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/roles/readers",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(s4, StatusCode::OK);
    let (s5, _) = call(
        st.clone(),
        "GET",
        "/admin/v1/roles/readers",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s5, StatusCode::NOT_FOUND);

    // Each mutation was audited.
    let (s6, events) = call(
        st,
        "GET",
        "/admin/v1/audit?kind=role.created",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s6, StatusCode::OK);
    assert!(!required(events.as_array(), "role audit events")?.is_empty());
    Ok(())
}

#[tokio::test]
async fn cannot_create_role_shadowing_builtin() -> TestResult {
    let (st, _) = state().await?;
    let role = serde_json::json!({ "name": "bot", "allow": [], "deny": [] });
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/roles",
        Some("admin-tok"),
        true,
        Some(role),
    )
    .await?;
    // get() finds the builtin -> already exists 409.
    assert_eq!(status, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn webuser_create_list_update_delete_with_audit() -> TestResult {
    let (st, _) = state().await?;
    let body = serde_json::json!({ "username": "ops", "roles": ["admin"], "password": "pw1" });
    let (s1, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/webusers",
        Some("admin-tok"),
        true,
        Some(body.clone()),
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    // The new user can authenticate against the store.
    assert_eq!(
        st.web_users.verify("ops", "pw1").await?,
        Some(vec!["admin".to_string()])
    );

    // Duplicate create → 409.
    let (s2, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/webusers",
        Some("admin-tok"),
        true,
        Some(body),
    )
    .await?;
    assert_eq!(s2, StatusCode::CONFLICT);

    // List shows the user with no password hash.
    let (s3, list) = call(
        st.clone(),
        "GET",
        "/admin/v1/webusers",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s3, StatusCode::OK);
    let text = list.to_string();
    assert!(text.contains("ops"));

    assert!(!text.contains("$2") && !text.contains("password"));

    // Update password + roles.
    let upd = serde_json::json!({ "roles": ["viewer"], "password": "pw2" });
    let (s4, _) = call(
        st.clone(),
        "PUT",
        "/admin/v1/webusers/ops",
        Some("admin-tok"),
        true,
        Some(upd),
    )
    .await?;
    assert_eq!(s4, StatusCode::OK);
    assert_eq!(st.web_users.verify("ops", "pw1").await?, None);
    assert_eq!(
        st.web_users.verify("ops", "pw2").await?,
        Some(vec!["viewer".to_string()])
    );

    // Validation: empty username/password → 400, no write.
    let bad = serde_json::json!({ "username": "", "roles": [], "password": "x" });
    let (s5, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/webusers",
        Some("admin-tok"),
        true,
        Some(bad),
    )
    .await?;
    assert_eq!(s5, StatusCode::BAD_REQUEST);

    // Delete.
    let (s6, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/webusers/ops",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(s6, StatusCode::OK);
    assert_eq!(st.web_users.verify("ops", "pw2").await?, None);

    // Audited.
    let (s7, events) = call(
        st,
        "GET",
        "/admin/v1/audit?kind=webuser.created",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s7, StatusCode::OK);
    assert!(!required(events.as_array(), "web-user audit events")?.is_empty());
    Ok(())
}

#[tokio::test]
async fn scim_deletion_revokes_local_browser_session_across_reactivation() -> TestResult {
    let (st, sessions) = state().await?;
    st.web_users
        .put(
            "ops",
            vec!["viewer".into()],
            "pw",
            "seed",
            "seed-ops",
            Vec::new(),
        )
        .await?;
    let scim = pw_scim::ScimStore::new(st.backend.clone(), st.audit.clone())?;
    let user = pw_scim::ScimUser {
        name: "ops".into(),
        display_name: String::new(),
        external_id: String::new(),
        active: true,
    };
    scim.put_user(user.clone(), "seed", "scim-ops", Vec::new())
        .await?;
    let token = issue_test_session(&st, "ops").await?;
    sessions.validate(&token).await?;
    let (status, body) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/users/ops",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(sessions.validate(&token).await.is_err());
    scim.put_user(user, "seed", "reactivate-ops", Vec::new())
        .await?;
    assert_eq!(
        st.web_users.verify("ops", "pw").await?,
        Some(vec!["viewer".into()])
    );
    assert!(sessions.validate(&token).await.is_err());
    Ok(())
}

#[tokio::test]
async fn webuser_delete_revokes_sessions_when_audit_acceptance_fails() -> TestResult {
    let (st, sessions) = state_with_delete_fault(false, true).await?;
    st.web_users
        .put(
            "ops",
            vec!["viewer".into()],
            "pw",
            "seed",
            "seed-webuser",
            Vec::new(),
        )
        .await?;
    let token = issue_test_session(&st, "ops").await?;

    let (status, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/webusers/ops",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(st.web_users.verify("ops", "pw").await?, None);
    assert!(sessions.validate(&token).await.is_err());
    Ok(())
}

#[tokio::test]
async fn webuser_delete_does_not_revoke_sessions_when_deletion_fails_before_stage() -> TestResult {
    let (st, sessions) = state_with_delete_fault(true, false).await?;
    st.web_users
        .put(
            "ops",
            vec!["viewer".into()],
            "pw",
            "seed",
            "seed-webuser",
            Vec::new(),
        )
        .await?;
    let token = issue_test_session(&st, "ops").await?;

    let (status, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/webusers/ops",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        st.web_users.verify("ops", "pw").await?,
        Some(vec!["viewer".to_string()])
    );
    assert!(sessions.validate(&token).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn alias_rebind_requires_current_review_and_preserves_the_proven_subject() -> TestResult {
    let (st, _) = state().await?;
    let (old, _) = st.web_users.bind_federated("first", "issuer-a", Some("42"), "original", &[]).await?;
    let (new, _) = st.web_users.bind_federated("second", "issuer-b", Some("23"), "reviewed", &[]).await?;
    let inventory = "/admin/v1/federated-aliases";
    let endpoint = "/admin/v1/federated-aliases/rebind";
    let (status, list) = call(st.clone(), "GET", inventory, Some("admin-tok"), false, None).await?;
    assert_eq!(status, StatusCode::OK);
    let rows = required(list.as_array(), "alias inventory")?;
    let target = required(rows.iter().find(|row| row["alias"] == "original"), "original reservation")?;
    let request = serde_json::json!({
        "alias": "original", "expected_principal": old, "expected_revision": target["revision"],
        "proof_alias": "reviewed", "expected_new_principal": new
    });
    for (actor, csrf) in [("user-tok", true), ("admin-tok", false)] {
        let (status, _) = call(st.clone(), "POST", endpoint, Some(actor), csrf, Some(request.clone())).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, receipt) = call(st.clone(), "POST", endpoint, Some("admin-tok"), true, Some(request.clone())).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["principal"], new);
    let (stale, _) = call(st.clone(), "POST", endpoint, Some("admin-tok"), true, Some(request)).await?;
    assert_eq!(stale, StatusCode::FORBIDDEN);
    let (status, list) = call(st, "GET", inventory, Some("admin-tok"), false, None).await?;
    assert_eq!(status, StatusCode::OK);
    let rows = required(list.as_array(), "rebound inventory")?;
    for alias in ["original", "reviewed"] {
        let reservation = required(rows.iter().find(|row| row["alias"] == alias), "accepted reservation")?;
        assert_eq!(reservation["principal"], new);
        assert_eq!(reservation["issuer"], "issuer-b");
    }
    Ok(())
}

#[tokio::test]
async fn webuser_routes_reject_non_admin_and_unauth() -> TestResult {
    let (st, _) = state().await?;
    let (s401, _) = call(st.clone(), "GET", "/admin/v1/webusers", None, false, None).await?;
    assert_eq!(s401, StatusCode::UNAUTHORIZED);
    let (s403, _) = call(
        st,
        "GET",
        "/admin/v1/webusers",
        Some("user-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s403, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn config_put_applies_live_subset() -> TestResult {
    let (st, _) = state().await?;
    let patch = serde_json::json!({ "path": "pathways.max_total", "value": 9 });
    let (status, body) = call(
        st.clone(),
        "PUT",
        "/admin/v1/config",
        Some("admin-tok"),
        true,
        Some(patch),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["outcome"], "applied_live");
    // The live snapshot reflects it.
    assert_eq!(
        required(
            st.config.snapshot()?.pathways.as_ref(),
            "pathways configuration",
        )?
        .max_total,
        Some(9)
    );
    Ok(())
}

#[tokio::test]
async fn config_put_invalid_is_rejected() -> TestResult {
    let (st, _) = state().await?;
    let patch = serde_json::json!({ "path": "proxy.bogus", "value": 1 });
    let (status, _) = call(
        st,
        "PUT",
        "/admin/v1/config",
        Some("admin-tok"),
        true,
        Some(patch),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn lock_create_list_and_delete() -> TestResult {
    let (st, _) = state().await?;
    let req = serde_json::json!({ "target": "mallory", "reason": "incident" });
    let (s1, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/locks",
        Some("admin-tok"),
        true,
        Some(req),
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    // The lock is active and appears in the listing.
    assert!(st.locks.check_guarded("mallory").await.is_err());
    let (sl, locks) = call(
        st.clone(),
        "GET",
        "/admin/v1/locks",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(sl, StatusCode::OK);
    assert_eq!(required(locks.as_array(), "lock list")?.len(), 1);
    assert_eq!(locks[0]["target"], "mallory");
    assert_eq!(locks[0]["reason"], "incident");

    let (s2, _) = call(
        st.clone(),
        "DELETE",
        "/admin/v1/locks/mallory",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(s2, StatusCode::OK);
    assert!(st.locks.check_guarded("mallory").await.is_ok());
    let (_, locks) = call(st, "GET", "/admin/v1/locks", Some("admin-tok"), false, None).await?;
    assert!(required(locks.as_array(), "lock list after deletion")?.is_empty());
    Ok(())
}

#[tokio::test]
async fn console_app_serves_public_spa_and_gates_api() -> TestResult {
    let (st, _) = state().await?;
    let app = crate::console_app(st);

    // The SPA shell is public (carries no cluster data) and gets hardening headers — but NOT a CSP
    // header (the SvelteKit document carries its own hash-based CSP via <meta>; a header would break
    // the inline bootstrap). X-Frame-Options still guards framing.
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/web/admin").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        required(
            resp.headers().get("x-content-type-options"),
            "x-content-type-options header",
        )?,
        "nosniff"
    );
    assert_eq!(
        required(
            resp.headers().get("x-frame-options"),
            "x-frame-options header"
        )?,
        "DENY"
    );
    assert!(
        resp.headers().get("content-security-policy").is_none(),
        "SPA documents must not carry a CSP header (meta CSP governs)"
    );

    // The API is still gated even within the merged console app, and keeps the strict CSP header.
    let resp = app
        .oneshot(
            request_with_transport(
                Request::builder().uri("/admin/v1/relays"),
                Body::empty(),
                FIXTURE_BROWSER_NONCE,
            )
            .await?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        required(
            resp.headers().get("content-security-policy"),
            "content-security-policy header",
        )?
        .to_str()?
        .contains("default-src 'self'"),
        "the /admin/v1 API must keep its strict CSP header"
    );
    Ok(())
}

#[tokio::test]
async fn logout_revokes_session() -> TestResult {
    let (st, sessions) = state().await?;
    let (status, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/logout",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(sessions
        .validate(&resolve_auth(&st, "admin-tok").await?)
        .await
        .is_err());
    Ok(())
}

// --- cross-cutting security guarantees (Requirement 16.1, 16.2, 16.4) ------------------------

/// Every state-mutating route must reject a non-admin session (403) and an unauthenticated
/// request (401) — the SPA is never the security boundary.
#[tokio::test]
async fn all_routes_reject_non_admin_and_unauthenticated() -> TestResult {
    let routes: &[(&str, &str)] = &[
        ("GET", "/admin/v1/overview"),
        ("GET", "/admin/v1/relays"),
        ("GET", "/admin/v1/hosts"),
        ("GET", "/admin/v1/pathways"),
        ("GET", "/admin/v1/connectors"),
        ("GET", "/admin/v1/roles"),
        ("GET", "/admin/v1/users"),
        ("GET", "/admin/v1/groups"),
        ("GET", "/admin/v1/webusers"),
        ("GET", "/admin/v1/config"),
        ("GET", "/admin/v1/metrics"),
        ("GET", "/admin/v1/audit"),
        ("GET", "/admin/v1/locks"),
    ];
    for (method, uri) in routes {
        let (st, _) = state().await?;
        // Unauthenticated → 401.
        let (s401, _) = call(st.clone(), method, uri, None, false, None).await?;
        assert_eq!(s401, StatusCode::UNAUTHORIZED, "{uri} unauth");
        // Authenticated non-admin → 403.
        let (s403, _) = call(st, method, uri, Some("user-tok"), false, None).await?;
        assert_eq!(s403, StatusCode::FORBIDDEN, "{uri} non-admin");
    }
    Ok(())
}

/// No read endpoint may leak a known secret marker (Requirement 16.2). The config view in
/// particular must redact the proxy join token.
#[tokio::test]
async fn no_endpoint_leaks_secrets() -> TestResult {
    let (st, _) = state().await?;
    // Seed a web user so the webusers listing is exercised against hash leakage.
    st.web_users
        .put(
            "ops",
            vec!["admin".into()],
            "s3cret-pw",
            "test-actor",
            "test-seed-ops",
            Vec::new(),
        )
        .await?;
    for uri in [
        "/admin/v1/config",
        "/admin/v1/connectors",
        "/admin/v1/roles",
        "/admin/v1/webusers",
    ] {
        let (status, body) = call(st.clone(), "GET", uri, Some("admin-tok"), false, None).await?;
        assert_eq!(status, StatusCode::OK, "{uri}");
        let text = body.to_string();
        assert!(!text.contains("super-secret"), "{uri} leaked join token");
        assert!(!text.contains("s3cret-pw"), "{uri} leaked a password");
        assert!(!text.contains("$2"), "{uri} leaked a bcrypt hash");
    }
    Ok(())
}

/// Mutations produce audit events tagged with the acting admin (Requirement 16.4).
#[tokio::test]
async fn mutations_are_audited_with_actor() -> TestResult {
    let (st, _) = state().await?;
    let patch = serde_json::json!({ "path": "pathways.max_total", "value": 3 });
    let (s, _) = call(
        st.clone(),
        "PUT",
        "/admin/v1/config",
        Some("admin-tok"),
        true,
        Some(patch),
    )
    .await?;
    assert_eq!(s, StatusCode::OK);
    let (s2, events) = call(
        st,
        "GET",
        "/admin/v1/audit?kind=config.changed",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(s2, StatusCode::OK);
    let evs = required(events.as_array(), "configuration audit events")?;
    assert!(!evs.is_empty());
    assert_eq!(evs[0]["fields"]["actor"], "root");
    Ok(())
}

// --- unified web layer: local login (Requirements 1, 4, 7) -----------------------------------

/// Build the merged web app (login + console) sharing one session manager and backend, with a
/// seeded `root`/`pw` admin web user. Returns the app and the shared sessions.
async fn web_harness() -> TestResult<(axum::Router, Arc<pw_websession::Manager>)> {
    let (admin_state, sessions) = state().await?;
    Ok((web_router(admin_state, &sessions)?, sessions))
}

fn web_router(admin_state: Arc<AdminState>, sessions: &Arc<pw_websession::Manager>) -> TestResult<axum::Router> {
    let web=portal_state(&admin_state,sessions,Default::default())?;
    Ok(crate::web_app(web, Some(crate::console_app(admin_state))))
}
fn portal_state(admin_state:&AdminState,sessions:&Arc<pw_websession::Manager>,downstream:crate::downstream::Installations)->TestResult<Arc<crate::WebState>>{
    let web = Arc::new(crate::WebState {
        downstream,
        backend: admin_state.backend.clone(),
        sessions: sessions.clone(),
        web_users: admin_state.web_users.clone(),
        device_logins: Arc::new(pw_websession::device_login::DeviceLoginStore::new(
            admin_state.backend.clone(),
            admin_state.audit.clone(),
        )?),
        providers: admin_state.providers.clone(),
        roles: admin_state.roles.clone(),
        audit: admin_state.audit.clone(),
        metrics: admin_state.metrics.clone(),
        login_transactions: Arc::new(pw_sso::transaction::LoginTransactionStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
        routing: Arc::new(pw_config::SsoRoutingConfig::default()),
    });
    Ok(web)
}


async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    json: Option<&str>,
) -> TestResult<http::Response<Body>> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let nonce = cookie
        .and_then(|c| c.split("__Host-pathward_browser=").nth(1))
        .and_then(|v| v.split(';').next())
        .unwrap_or(FIXTURE_BROWSER_NONCE);
    let body = match json {
        Some(f) => {
            b = b.header("content-type", "application/json");
            Body::from(f.to_string())
        }
        None => Body::empty(),
    };
    let req = request_with_transport(b, body, nonce).await?;
    Ok(app.clone().oneshot(req).await?)
}

/// JSON login body helper.
fn creds(user: &str, pass: &str) -> String {
    format!(r#"{{"username":"{user}","password":"{pass}"}}"#)
}

fn set_cookie(resp: &http::Response<Body>) -> TestResult<Option<String>> {
    resp.headers()
        .get(http::header::SET_COOKIE)
        .map(|value| value.to_str().map(String::from).map_err(Into::into))
        .transpose()
}

fn cookie_header(resp: &http::Response<Body>) -> TestResult<String> {
    resp.headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|value| {
            Ok(value
                .to_str()?
                .split(';')
                .next()
                .ok_or("empty set-cookie")?
                .to_string())
        })
        .collect::<TestResult<Vec<_>>>()
        .map(|cookies| cookies.join("; "))
}

/// Test-only provider used to exercise the callback-to-session boundary without an IdP.
/// Its RP-initiated logout target is deliberately an unbound loopback port: the configured
/// upstream is unavailable, while local logout must still complete.
struct TrustedSsoProvider {
    logout_url: reqwest::Url,
}

#[async_trait]
impl pw_sso::registry::SsoProvider for TrustedSsoProvider {
    async fn begin(
        &self,
        request: pw_sso::registry::BeginLogin,
    ) -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        Ok(pw_sso::registry::LoginStart {
            redirect: reqwest::Url::parse(&format!(
                "https://trusted.example/authorize?state={}&nonce={}",
                request.state, request.nonce
            ))
            .map_err(|error| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: error.to_string(),
            })?,
            state_cookie: None,
            saml_request: None,
            saml_post: None,
        })
    }

    async fn complete(
        &self,
        callback: pw_sso::registry::CallbackInput,
    ) -> std::result::Result<pw_sso::registry::Authentication, pw_sso::registry::ProviderError>
    {
        if callback.code.as_deref() != Some("trusted-code")
            || callback.expected_nonce.as_deref().is_none()
        {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Token,
                message: "trusted fixture rejected callback".into(),
            });
        }
        Ok(pw_sso::registry::Authentication {
            username: "federated-operator".into(),
            roles: vec!["admin".into()],
            traits: Traits::new(),
            auth_context: pw_sso::registry::AuthContext {
                methods: vec!["oidc".into(), "mfa".into()],
                provider_context: Some("fixture-mfa".into()),
                saml_logout: None,
                oidc_subject_binding: Some("ab".repeat(32)),
                issuer: Some("https://trusted.example".into()),
                stable_subject: Some("fixture-subject-1".into()),
                workforce_upstream_id: None,
                authority_until_unix: None,
            },
            connector: "default".into(),
            mapping_explanation: None,
        })
    }

    async fn diagnose(&self) -> pw_sso::registry::DiagnosticReport {
        pw_sso::registry::DiagnosticReport {
            connector: "default".into(),
            passed: true,
            category: None,
        }
    }

    async fn candidate_trust_digest(&self) -> pw_errs::Result<ring::digest::Digest> {
        Ok(ring::digest::digest(
            &ring::digest::SHA256,
            b"trusted-test-provider",
        ))
    }

    fn logout_redirect(&self) -> Option<reqwest::Url> {
        Some(self.logout_url.clone())
    }
}
struct TrustedSsoFactory {
    logout_url: reqwest::Url,
}

#[async_trait]
impl pw_sso::registry::ProviderFactory for TrustedSsoFactory {
    async fn build(
        &self,
        _resource: &pw_sso::resource::SsoConnectorResource,
        _secrets: pw_sso::registry::ResolvedConnectorSecrets,
    ) -> pw_errs::Result<Arc<dyn pw_sso::registry::SsoProvider>> {
        Ok(Arc::new(TrustedSsoProvider {
            logout_url: self.logout_url.clone(),
        }))
    }
}
async fn trusted_sso_harness() -> TestResult<(axum::Router, Arc<pw_websession::Manager>)> {
    let logout_url = reqwest::Url::parse("https://trusted.example/logout")?;
    trusted_sso_harness_with_logout_url(logout_url).await
}

async fn trusted_sso_harness_with_logout_url(
    logout_url: reqwest::Url,
) -> TestResult<(axum::Router, Arc<pw_websession::Manager>)> {
    let backend = MemoryBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let (admin_state, sessions) = state_inner_with(
        backend, audit, None, true, None, false, ConnectorSource::Trusted(logout_url),
    ).await?;
    Ok((web_router(admin_state, &sessions)?, sessions))
}

async fn send_form(
    app: &axum::Router,
    uri: &str,
    cookie: &str,
    nonce: &str,
    form: &str,
) -> TestResult<http::Response<Body>> {
    let req = request_with_transport(
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded"),
        Body::from(form.to_string()),
        nonce,
    )
    .await?;
    Ok(app.clone().oneshot(req).await?)
}
async fn send_query(
    app: &axum::Router,
    uri: &str,
    cookie: &str,
    nonce: &str,
) -> TestResult<http::Response<Body>> {
    let req = request_with_transport(
        Request::builder()
            .method("GET")
            .uri(uri)
            .header("cookie", cookie),
        Body::empty(),
        nonce,
    )
    .await?;
    Ok(app.clone().oneshot(req).await?)
}

#[tokio::test]
async fn local_login_requires_session_and_browser_nonce_pair() -> TestResult {
    let (app, _) = web_harness().await?;
    let login = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "pw")),
    )
    .await?;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookies = cookie_header(&login)?;
    let session = required(
        cookies
            .split("; ")
            .find(|cookie| cookie.starts_with("pathward_session=")),
        "issued session cookie",
    )?;

    // A copied session cookie is not sufficient: `send` supplies no browser cookie here.
    let copied_only = send(&app, "GET", "/admin/v1/session", Some(session), None).await?;
    assert_eq!(copied_only.status(), StatusCode::UNAUTHORIZED);

    let wrong_nonce = format!("{session}; __Host-pathward_browser={FIXTURE_BROWSER_NONCE}");
    let wrong_pair = send(&app, "GET", "/admin/v1/session", Some(&wrong_nonce), None).await?;
    assert_eq!(wrong_pair.status(), StatusCode::UNAUTHORIZED);

    let protected = send(&app, "GET", "/admin/v1/session", Some(&cookies), None).await?;
    assert_eq!(protected.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a05_portal_session_does_not_grant_console_or_skip_csrf() -> TestResult {
    let (app, _) = web_harness().await?;
    let resp=send(&app,"POST","/web/auth/login",None,Some(&creds("alice","pw"))).await?;
    let cookies=cookie_header(&resp)?;
    let bootstrap=send(&app,"GET","/web/api/session",Some(&cookies),None).await?;
    assert_eq!(bootstrap.status(),StatusCode::OK);
    assert!(required(set_cookie(&bootstrap)?,"missing csrf")?.starts_with("csrf="));
    assert_eq!(send(&app,"GET","/admin/v1/session",Some(&cookies),None).await?.status(),StatusCode::FORBIDDEN);
    let body=serde_json::json!({"expected_revision":3,"command":{"op":"launch","kind":"app","id":"work","upstream_id":"00u-test"}}).to_string();
    let path="/web/api/okta/test/work/governance/portal";
    assert_eq!(send(&app,"POST",path,None,Some(&body)).await?.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app,"POST",path,Some(&cookies),Some(&body)).await?.status(),StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn login_valid_issues_session_cookie_and_204() -> TestResult {
    let (app, _) = web_harness().await?;
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "pw")),
    )
    .await?;
    // SPA login: 204 + Set-Cookie (no redirect; the client navigates).
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let cookie = required(set_cookie(&resp)?, "session cookie set")?;
    assert!(cookie.starts_with("pathward_session="), "got: {cookie}");
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("Secure") && cookie.contains("SameSite=Lax")
    );
    let cookies = cookie_header(&resp)?;
    assert!(cookies.contains("pathward_session="));
    let browser = cookies
        .split("; ")
        .find(|value| value.starts_with("__Host-pathward_browser="))
        .ok_or("browser binding cookie set")?;
    assert_eq!(
        browser.trim_start_matches("__Host-pathward_browser=").len(),
        64
    );
    // No placeholder `=username` cookie.
    assert!(!cookie.contains("pathward_session=root;"));
    Ok(())
}

#[tokio::test]
async fn login_throttles_repeated_failures() -> TestResult {
    // A tight limiter: 2 attempts/window. The 3rd failed attempt is throttled with 429.
    let (admin_state, sessions) = state().await?;
    let web = Arc::new(crate::WebState {
        downstream: Default::default(),
        backend: admin_state.backend.clone(),
        sessions,
        web_users: admin_state.web_users.clone(),
        device_logins: Arc::new(pw_websession::device_login::DeviceLoginStore::new(
            admin_state.backend.clone(),
            admin_state.audit.clone(),
        )?),
        providers: Arc::new(pw_sso::registry::ProviderRegistry::new()),
        roles: admin_state.roles.clone(),
        audit: admin_state.audit.clone(),
        metrics: admin_state.metrics.clone(),
        login_transactions: Arc::new(pw_sso::transaction::LoginTransactionStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::new(2, Duration::from_secs(60))),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
        routing: Arc::new(pw_config::SsoRoutingConfig::default()),
    });
    let app = crate::web_app(web, None);

    // Two wrong-password attempts are allowed (401)...
    for _ in 0..2 {
        let resp = send(
            &app,
            "POST",
            "/web/auth/login",
            None,
            Some(&creds("root", "wrong")),
        )
        .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    // ...the third is throttled.
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "wrong")),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[tokio::test]
async fn scim_create_rejects_duplicate() -> TestResult {
    let (st, _) = state().await?;
    let u = serde_json::json!({ "username": "dana", "display_name": "" });
    let (s1, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/users",
        Some("admin-tok"),
        true,
        Some(u.clone()),
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    let (s2, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/users",
        Some("admin-tok"),
        true,
        Some(u),
    )
    .await?;
    assert_eq!(s2, StatusCode::CONFLICT);

    let g = serde_json::json!({ "name": "eng", "members": [] });
    let (s3, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/groups",
        Some("admin-tok"),
        true,
        Some(g.clone()),
    )
    .await?;
    assert_eq!(s3, StatusCode::OK);
    let (s4, _) = call(
        st,
        "POST",
        "/admin/v1/groups",
        Some("admin-tok"),
        true,
        Some(g),
    )
    .await?;
    assert_eq!(s4, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn login_invalid_is_401_with_no_cookie() -> TestResult {
    let (app, _) = web_harness().await?;
    // Wrong password.
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "nope")),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookie(&resp)?.is_none());
    // Unknown user.
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("ghost", "pw")),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookie(&resp)?.is_none());
    Ok(())
}

#[tokio::test]
async fn end_to_end_login_then_authorized_console_call() -> TestResult {
    let (app, _) = web_harness().await?;
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "pw")),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let issued_cookies = cookie_header(&resp)?;
    let resp = send(
        &app,
        "GET",
        "/admin/v1/session",
        Some(&issued_cookies),
        None,
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf = required(set_cookie(&resp)?, "csrf cookie set by /session")?;
    assert!(csrf.starts_with("csrf="));

    // Logout returns 204 + clears the cookie, and the same token is then rejected.
    let lo = send(
        &app,
        "POST",
        "/web/auth/logout",
        Some(&issued_cookies),
        None,
    )
    .await?;
    assert_eq!(lo.status(), StatusCode::NO_CONTENT);
    assert!(required(set_cookie(&lo)?, "logout clearing cookie")?.contains("Max-Age=0"));
    let resp = send(
        &app,
        "GET",
        "/admin/v1/session",
        Some(&issued_cookies),
        None,
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn sso_login_redirects_and_callback_rejects_bad_state() -> TestResult {
    let (admin_state, sessions) = state().await?;
    let sso_cfg = pw_config::SsoConfig {
        connectors: vec![pw_config::SsoConnectorConfig {
            name: "okta".into(),
            issuer: "https://okta.example.com".into(),
            client_id: "client-1".into(),
            client_secret: "shhh".into(),
            redirect_uri: "https://proxy/web/sso/okta/callback".into(),
            scopes: "openid email".into(),
            username_claim: "email".into(),
            trait_allowlist: Vec::new(),
            stable_subject_claim: "sub".into(),
            verified_email_claim: None,
            claim_key: "groups".into(),
            claim_mappings: vec![pw_config::ClaimMappingConfig {
                claim: "groups".into(),
                value: "admins".into(),
                roles: vec!["admin".into()],
            }],
            authorization_endpoint: Some("https://okta.example.com/authorize".into()),
            token_endpoint: Some("https://okta.example.com/token".into()),
            jwks_uri: Some("https://okta.example.com/jwks".into()),
            credential_ttl_secs: None,
            cap_by_evidence_expiry: true,
        }],
        resources: Vec::new(),
        routing: pw_config::SsoRoutingConfig::default(),
    };
    let web = Arc::new(crate::WebState {
        downstream: Default::default(),
        backend: admin_state.backend.clone(),
        sessions,
        web_users: admin_state.web_users.clone(),
        device_logins: Arc::new(pw_websession::device_login::DeviceLoginStore::new(
            admin_state.backend.clone(),
            admin_state.audit.clone(),
        )?),
        providers: {
            let providers = Arc::new(pw_sso::registry::ProviderRegistry::new());
            let role_names = ["admin".to_string()].into_iter().collect();
            let mut resources = sso_cfg.to_resources(&role_names)?;
            let resource = required(resources.first_mut(), "backend SSO resource")?;
            resource.revision = 0;
            pw_adminops::sso::put_connector(
                &admin_state.backend,
                resource,
                &role_names,
                &admin_state.audit,
                "fixture",
                pw_adminops::OperationContext {
                    operation_id: "sso-test-connector".to_owned(),
                    checks: Vec::new(),
                },
            )
            .await?;
            let resolver = pw_sso::registry::SecretMapResolver::new([
                ("shhh".into(), "shhh".into()),
                ("test-secret".into(), "secret".into()),
            ])?;
            providers
                .start_backend(
                    admin_state.backend.clone(),
                    admin_state.audit.clone(),
                    Vec::new(),
                    role_names,
                    Arc::new(resolver),
                    Arc::new(crate::OidcProviderFactory),
                )
                .await?;
            providers
        },
        roles: admin_state.roles.clone(),
        audit: admin_state.audit.clone(),
        metrics: admin_state.metrics.clone(),
        login_transactions: Arc::new(pw_sso::transaction::LoginTransactionStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
        routing: Arc::new(pw_config::SsoRoutingConfig::default()),
    });
    let app = crate::web_app(web, None);

    // Login redirects to the IdP authorization endpoint with a state param.
    let resp = send(&app, "GET", "/web/sso/okta/login", None, None).await?;
    let sso_cookies = cookie_header(&resp)?;
    let loc = required(
        resp.headers().get(http::header::LOCATION),
        "SSO redirect location",
    )?
    .to_str()?;
    assert!(loc.starts_with("https://okta.example.com/authorize?"));
    assert!(loc.contains("state="));
    assert!(loc.contains("client_id=client-1"));
    let state = required(
        loc.split("state=")
            .nth(1)
            .and_then(|tail| tail.split('&').next()),
        "SSO state query value",
    )?
    .to_string();
    let error_callback = format!(
        "/web/sso/okta/callback?error=access_denied&error_description=raw-secret&state={state}"
    );
    let resp = send(&app, "GET", &error_callback, Some(&sso_cookies), None).await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    assert!(!String::from_utf8_lossy(&bytes).contains("raw-secret"));
    let replay = format!("/web/sso/okta/callback?code=x&state={state}");
    let resp = send(&app, "GET", &replay, Some(&sso_cookies), None).await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // A callback with an unknown state is rejected (no IdP call attempted).
    let resp = send(
        &app,
        "GET",
        "/web/sso/okta/callback?code=x&state=bogus",
        Some(&sso_cookies),
        None,
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // The public connectors endpoint advertises the SSO connector (secret-free) for the SPA.
    let resp = send(&app, "GET", "/web/auth/connectors", None, None).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("\"okta\""), "got: {text}");
    assert!(text.contains("/web/sso/okta/login"));
    // Never leaks the client secret.
    assert!(!text.contains("shhh"));
    Ok(())
}

#[tokio::test]
async fn sso_callback_consumes_transaction_and_binds_session_to_browser() -> TestResult {
    let (app, sessions) = trusted_sso_harness().await?;
    let start = send(&app, "GET", "/web/sso/default/login", None, None).await?;
    assert_eq!(start.status(), StatusCode::FOUND);
    let start_cookies = cookie_header(&start)?;
    let location =
        required(start.headers().get(http::header::LOCATION), "SSO redirect")?.to_str()?;
    let state = required(
        location
            .split("state=")
            .nth(1)
            .and_then(|tail| tail.split('&').next()),
        "SSO transaction state",
    )?;
    let flow_cookie = format!("__Host-pathward_flow_{state}=");
    let browser_nonce = required(
        start_cookies
            .split("; ")
            .find_map(|c| c.strip_prefix(flow_cookie.as_str())),
        "per-transaction browser nonce",
    )?;
    assert_ne!(browser_nonce, FIXTURE_BROWSER_NONCE);
    // A real browser keeps both cookies when a second tab begins before the first returns.
    let second_start = send(
        &app,
        "GET",
        "/web/sso/default/login",
        Some(&start_cookies),
        None,
    )
    .await?;
    let second_cookies = cookie_header(&second_start)?;
    let cookie_jar = format!("{start_cookies}; {second_cookies}");

    let callback = send_query(
        &app,
        &format!("/web/sso/default/callback?state={state}&code=trusted-code"),
        &cookie_jar,
        browser_nonce,
    )
    .await?;
    assert_eq!(callback.status(), StatusCode::FOUND);
    assert_eq!(
        callback
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/web/admin")
    );
    let issued = cookie_header(&callback)?;
    assert!(issued.contains("pathward_session=eyJ"));
    let issued_nonce = required(
        issued
            .split("; ")
            .find_map(|cookie| cookie.strip_prefix("__Host-pathward_browser=")),
        "SSO callback browser nonce",
    )?;
    assert_eq!(issued_nonce, browser_nonce);
    let protected = send(&app, "GET", "/admin/v1/session", Some(&issued), None).await?;
    assert_eq!(protected.status(), StatusCode::OK);
    let session_token = required(
        issued.split("; ").find_map(|cookie| cookie.strip_prefix("pathward_session=")),
        "issued session",
    )?;
    let login = sessions.validate(session_token).await?;
    assert!(login.context.authentication_methods().iter().any(|method| method == "mfa"));
    assert!(!login.context.identity().mfa_verified, "ordinary SSO is not an action-bound step-up");

    // The consumed transaction cannot mint another session on callback replay.
    let replay = send_query(
        &app,
        &format!("/web/sso/default/callback?state={state}&code=trusted-code"),
        &start_cookies,
        browser_nonce,
    )
    .await?;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert!(set_cookie(&replay)?.is_none());

    // A transaction started in this browser cannot be completed from a different nonce.
    assert!(!second_cookies.contains(browser_nonce));
    let second_location = required(
        second_start.headers().get(http::header::LOCATION),
        "second SSO redirect",
    )?
    .to_str()?;
    let second_state = required(
        second_location
            .split("state=")
            .nth(1)
            .and_then(|tail| tail.split('&').next()),
        "second SSO state",
    )?;
    let mismatch = send_form(
        &app,
        "/web/sso/default/callback",
        &start_cookies,
        browser_nonce,
        &format!("state={second_state}&code=trusted-code"),
    )
    .await?;
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);
    assert!(set_cookie(&mismatch)?.is_none());
    let second_prefix = format!("__Host-pathward_flow_{second_state}=");
    let second_nonce = required(
        second_cookies
            .split("; ")
            .find_map(|c| c.strip_prefix(second_prefix.as_str())),
        "second tab nonce",
    )?;
    let second_finish = send_form(
        &app,
        "/web/sso/default/callback",
        &cookie_jar,
        second_nonce,
        &format!("state={second_state}&code=trusted-code"),
    )
    .await?;
    assert_eq!(second_finish.status(), StatusCode::FOUND);
    let second_session = cookie_header(&second_finish)?;
    assert_eq!(
        send(
            &app,
            "GET",
            "/admin/v1/session",
            Some(&second_session),
            None
        )
        .await?
        .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn logout_revokes_local_session_before_unavailable_upstream_redirect() -> TestResult {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind("127.0.0.1:0".parse()?)?;
    let port = socket.local_addr()?.port();
    let logout_url = reqwest::Url::parse(&format!(
        "https://127.0.0.1:{port}/unavailable-logout"
    ))?;
    let (app, _) = trusted_sso_harness_with_logout_url(logout_url.clone()).await?;
    let start = send(&app, "GET", "/web/sso/default/login", None, None).await?;
    let flow_cookies = cookie_header(&start)?;
    let location = required(start.headers().get(http::header::LOCATION), "SSO redirect")?
        .to_str()?;
    let state = required(
        location
            .split("state=")
            .nth(1)
            .and_then(|tail| tail.split('&').next()),
        "SSO transaction state",
    )?;
    let flow_cookie = format!("__Host-pathward_flow_{state}=");
    let browser_nonce = required(
        flow_cookies
            .split("; ")
            .find_map(|cookie| cookie.strip_prefix(flow_cookie.as_str())),
        "browser nonce",
    )?;
    let callback = send_query(
        &app,
        &format!("/web/sso/default/callback?state={state}&code=trusted-code"),
        &flow_cookies,
        browser_nonce,
    )
    .await?;
    assert_eq!(callback.status(), StatusCode::FOUND);
    let session_cookies = cookie_header(&callback)?;
    assert_eq!(
        send(
            &app,
            "GET",
            "/admin/v1/session",
            Some(&session_cookies),
            None,
        )
        .await?
        .status(),
        StatusCode::OK
    );

    let logout = send(
        &app,
        "POST",
        "/web/auth/logout",
        Some(&session_cookies),
        None,
    )
    .await?;
    assert_eq!(logout.status(), StatusCode::OK);
    // A browser discards expired session and binding cookies before following the return.
    let set_cookies = cookie_header(&logout)?;
    let return_cookie = required(set_cookies.split("; ").find(|cookie| {
        cookie.starts_with("pathwarden_logout_state=")
    }), "logout browser cookie")?;
    assert!(logout.headers().get_all(http::header::SET_COOKIE).iter().any(|v| v.to_str().is_ok_and(|s|
        s.starts_with("pathward_session=") && s.contains("Max-Age=0"))));
    let body = axum::body::to_bytes(logout.into_body(), 8192).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    let destination = reqwest::Url::parse(required(json["redirect"].as_str(), "provider logout URL")?)?;
    assert_eq!(destination.origin(), logout_url.origin());
    assert_eq!(destination.path(), logout_url.path());
    let state = required(destination.query_pairs().find(|(k,_)| k == "state"), "logout state")?.1;
    let callback = format!("/web/auth/logout/return?state={state}");
    assert_eq!(send(&app,"GET",&callback,None,None).await?.status(), StatusCode::FORBIDDEN);
    let mixup = format!("/web/sso/default/logout?RelayState={state}");
    assert_eq!(send(&app,"GET",&mixup,Some(return_cookie),None).await?.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app,"GET",&callback,Some(return_cookie),None).await?.status(), StatusCode::SEE_OTHER);
    assert_eq!(send(&app,"GET",&callback,Some(return_cookie),None).await?.status(), StatusCode::FORBIDDEN);
    let connection = tokio::time::timeout(
        Duration::from_millis(250),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await;
    assert!(
        matches!(connection, Ok(Err(_))),
        "offline upstream unexpectedly accepted a TCP connection: {connection:?}"
    );

    // The configured upstream is intentionally offline; regardless of redirect failure, the
    // original local cookie is no longer accepted by the protected resource.
    assert_eq!(
        send(
            &app,
            "GET",
            "/admin/v1/session",
            Some(&session_cookies),
            None,
        )
        .await?
        .status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}
#[tokio::test]

async fn login_works_without_console_mounted() -> TestResult {
    // web_app with console = None still serves login (admin_ui disabled case).
    let (admin_state, sessions) = state().await?;
    let web_users = admin_state.web_users.clone();
    let web = Arc::new(crate::WebState {
        downstream: Default::default(),
        backend: admin_state.backend.clone(),
        sessions,
        web_users,
        device_logins: Arc::new(pw_websession::device_login::DeviceLoginStore::new(
            admin_state.backend.clone(),
            admin_state.audit.clone(),
        )?),
        providers: Arc::new(pw_sso::registry::ProviderRegistry::new()),
        roles: admin_state.roles.clone(),
        audit: admin_state.audit.clone(),
        metrics: admin_state.metrics.clone(),
        login_transactions: Arc::new(pw_sso::transaction::LoginTransactionStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
        routing: Arc::new(pw_config::SsoRoutingConfig::default()),
    });
    let app = crate::web_app(web, None);
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "pw")),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    // The SPA (login UI included) is still served even with the console API disabled — login is
    // public and part of the SPA, so its document must load regardless of admin_ui_enabled.
    let resp = send(&app, "GET", "/web/login", None, None).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    assert!(String::from_utf8_lossy(&bytes)
        .to_lowercase()
        .contains("<!doctype html>"));
    // The console API handler is not mounted: /admin/v1/session falls through to the SPA asset
    // fallback (HTML), not the real JSON session handler (which would set a csrf cookie).
    let resp = send(
        &app,
        "GET",
        "/admin/v1/session",
        Some("pathward_session=admin-tok"),
        None,
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        set_cookie(&resp)?.is_none(),
        "the real session handler (csrf cookie) must not be active"
    );
    let ctype = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .map(|value| value.to_str())
        .transpose()?
        .unwrap_or("");
    assert!(
        ctype.starts_with("text/html"),
        "API path should serve the SPA fallback, got {ctype}"
    );
    Ok(())
}

// --- trusted clusters (federation) (specs/trusted-clusters; Requirement 10) -------------------

#[tokio::test]
async fn federation_lists_require_admin() -> TestResult {
    let (st, _) = state().await?;
    let (status, _) = call(
        st.clone(),
        "GET",
        "/admin/v1/federation/remote_clusters",
        Some("user-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn federation_remote_and_trusted_empty_for_admin() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st.clone(),
        "GET",
        "/admin/v1/federation/remote_clusters",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(|a| a.len()), Some(0));

    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/federation/trusted",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(|a| a.len()), Some(0));
    Ok(())
}

#[tokio::test]
async fn federation_mint_token_returns_token_once() -> TestResult {
    let (st, _) = state().await?;
    // Admin + CSRF -> mints a token (the test state has a persistent CA).
    let (status, body) = call(
        st,
        "POST",
        "/admin/v1/federation/tokens",
        Some("admin-tok"),
        true,
        Some(serde_json::json!({})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["token"]
            .as_str()
            .map(|t| !t.is_empty())
            .unwrap_or(false),
        "mint must return a non-empty token"
    );
    // Enriched leaf-join coordinates accompany the token (Requirement 5.3).
    assert_eq!(body["cluster_name"], "test-cluster");
    assert_eq!(body["root_addr"], "pathwarden-server:8443");
    assert_eq!(body["tunnel_addr"], "pathwarden-server:8443");
    Ok(())
}

#[tokio::test]
async fn federation_mint_token_refused_without_persistent_ca() -> TestResult {
    // An ephemeral-CA (dev) cluster must refuse to mint federation tokens (Requirement 14.3).
    let (st, _) = state_ephemeral_ca().await?;
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/federation/tokens",
        Some("admin-tok"),
        true,
        Some(serde_json::json!({})),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn federation_mint_token_needs_csrf() -> TestResult {
    let (st, _) = state().await?;
    // Mutation without the CSRF double-submit is forbidden by the middleware.
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/federation/tokens",
        Some("admin-tok"),
        false,
        Some(serde_json::json!({})),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

// --- relay provisioning / Resources summary / connector agents (specs/resources-console) -------

#[derive(serde::Serialize)]
struct SeedBot {
    name: String,
    permitted_roles: Vec<String>,
    last_join_time: SystemTime,
}

async fn seed_bot(
    st: &Arc<AdminState>,
    name: &str,
    roles: &[&str],
    last_join: SystemTime,
) -> TestResult {
    let bot = SeedBot {
        name: name.into(),
        permitted_roles: roles.iter().map(|s| s.to_string()).collect(),
        last_join_time: last_join,
    };
    st.backend
        .put(Item::new(
            format!("/bots/{name}"),
            serde_json::to_vec(&bot)?,
        ))
        .await?;
    Ok(())
}

fn relay_body(node: &str) -> serde_json::Value {
    serde_json::json!({
        "node_name": node,
        "roles": ["node", "app", "proxy"],
        "apps": [{ "name": "echo", "uri": "tcp://127.0.0.1:9000" }],
        "ttl_secs": 3600
    })
}

#[tokio::test]
async fn create_relay_returns_token_and_yaml_without_secret() -> TestResult {
    let (st, _) = state().await?;
    let (status, body) = call(
        st.clone(),
        "POST",
        "/admin/v1/relays",
        Some("admin-tok"),
        true,
        Some(relay_body("relay-1")),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let token = required(body["token"].as_str(), "relay join token")?;
    let yaml = required(body["yaml"].as_str(), "relay configuration YAML")?;
    assert!(!token.is_empty());
    assert!(yaml.contains("relay-1"));
    assert!(yaml.contains("tcp://127.0.0.1:9000"));
    assert!(yaml.contains("pathwarden-server:8443"));
    // The token must never appear in the generated YAML.
    assert!(!yaml.contains(token));

    // The relay definition was persisted and is listable.
    let (status, defs) = call(
        st,
        "GET",
        "/admin/v1/relays/defs",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(defs.as_array().map(|a| a.len()), Some(1));
    assert_eq!(defs[0]["node_name"], "relay-1");
    Ok(())
}

#[tokio::test]
async fn create_relay_duplicate_name_conflicts() -> TestResult {
    let (st, _) = state().await?;
    let (s1, _) = call(
        st.clone(),
        "POST",
        "/admin/v1/relays",
        Some("admin-tok"),
        true,
        Some(relay_body("relay-1")),
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    let (s2, _) = call(
        st,
        "POST",
        "/admin/v1/relays",
        Some("admin-tok"),
        true,
        Some(relay_body("relay-1")),
    )
    .await?;
    assert_eq!(s2, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn create_relay_rejects_out_of_range_ttl() -> TestResult {
    let (st, _) = state().await?;
    let mut body = relay_body("relay-1");
    body["ttl_secs"] = serde_json::json!(10); // below MIN_TTL_SECS
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/relays",
        Some("admin-tok"),
        true,
        Some(body),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn create_relay_rejects_multi_use_tokens() -> TestResult {
    let (st, _) = state().await?;
    let mut body = relay_body("relay-1");
    body["multi_use"] = serde_json::json!(true);
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/relays",
        Some("admin-tok"),
        true,
        Some(body),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    Ok(())
}

#[tokio::test]
async fn create_relay_needs_csrf() -> TestResult {
    let (st, _) = state().await?;
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/relays",
        Some("admin-tok"),
        false,
        Some(relay_body("relay-1")),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn create_pathway_disabled_returns_404() -> TestResult {
    // The default test state has pathways disabled (None), so create must 404 (not 500).
    let (st, _) = state().await?;
    let (status, _) = call(
        st,
        "POST",
        "/admin/v1/pathways",
        Some("admin-tok"),
        true,
        Some(serde_json::json!({ "backend": "mock", "roles": [] })),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn pathway_backend_options_are_registered_and_defaulted() -> TestResult {
    let (st, _) = state_with_pathways().await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/pathways/backends",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["backends"], serde_json::json!(["mock"]));
    assert_eq!(body["default_backend"], "mock");
    Ok(())
}

#[tokio::test]
async fn create_pathway_succeeds_and_returns_dto() -> TestResult {
    // The live browser session is delegated by the shared CredentialAuthority; the resulting
    // Pathway remains owned by the authenticated session user.
    let (st, sessions) = state_with_pathways().await?;
    let token = String::from_utf8(
        st.backend
            .get("/webadmin_test/tokens/admin-tok")
            .await?
            .value,
    )?;
    let parent = sessions.validate(&token).await?.context;
    let (status, body) = call(
        st.clone(),
        "POST",
        "/admin/v1/pathways",
        Some("admin-tok"),
        true,
        Some(serde_json::json!({ "backend": "mock", "network": "in_memory", "roles": ["viewer"] })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["backend"], "mock");
    assert_eq!(body["owner"], "root");
    assert_eq!(body["status"], "ready");
    let pathway_id = body["id"].as_str().ok_or("pathway id missing")?;
    let ca = pw_ca::CertAuthority::load_or_init(
        "test-cluster",
        pw_ca::Encryptor::from_master(b"unit-key")?,
        st.backend.clone(),
        st.audit.clone(),
    )
    .await?;
    let operation_id = body["operation_id"]
        .as_str()
        .ok_or("operation id missing")?;
    let operation = ca.operation_status(operation_id, "root").await?;
    let certificate = operation
        .public_certificate
        .ok_or("missing Pathway credential")?;
    let der = rustls::pki_types::CertificateDer::from(pw_ca::pem_to_der(&certificate)?);
    let mut roots = rustls::RootCertStore::empty();
    for ca in ca.ca_certs(pw_ca::CaType::Tls).await? {
        roots.add(rustls::pki_types::CertificateDer::from(pw_ca::pem_to_der(
            &ca,
        )?))?;
    }
    rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), pw_tls::crypto_provider())
        .build()?
        .verify_client_cert(&der, &[], rustls::pki_types::UnixTime::now())?;
    let identity = pw_identity::parse_cert_der(der.as_ref())?;
    assert_eq!(identity.identity.username, "root");
    assert_eq!(identity.identity.roles, ["viewer"]);
    assert!(!identity.renewable);
    assert!(identity.not_after <= parent.expires_at().min(parent.source_expires_at()));
    let route = identity.route_to_app.ok_or("missing Pathway scope")?;
    assert_eq!(route.name, format!("pathway/{pathway_id}"));
    assert_eq!(route.session_id, pathway_id);
    Ok(())
}

#[tokio::test]
async fn resources_summary_reports_counts() -> TestResult {
    let (st, _) = state().await?;
    seed_bot(&st, "bot-1", &["app"], SystemTime::now()).await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/resources/summary",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["connectors"]["count"], 1);
    assert_eq!(body["relays"]["count"], 0);
    assert_eq!(body["pathways"]["count"], 0);
    assert_eq!(body["remote_clusters"]["count"], 0);
    Ok(())
}

#[tokio::test]
async fn resources_summary_preserves_counts_when_one_source_fails() -> TestResult {
    let (st, _) = state().await?;
    seed_bot(&st, "bot-1", &["app"], SystemTime::now()).await?;
    st.backend
        .put(Item::new(
            "/remote_clusters/broken",
            b"not valid json".to_vec(),
        ))
        .await?;

    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/resources/summary",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["connectors"]["count"], 1);
    assert!(body["connectors"]["error"].is_null());
    assert!(body["remote_clusters"]["count"].is_null());
    assert!(body["remote_clusters"]["error"].is_string());
    Ok(())
}

#[tokio::test]
async fn connector_agents_lists_bots_and_empty_is_ok() -> TestResult {
    let (st, _) = state().await?;
    // Empty → [].
    let (status, body) = call(
        st.clone(),
        "GET",
        "/admin/v1/connector_agents",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(|a| a.len()), Some(0));

    // Seed two bots: a fresh one (online) and a stale one (offline).
    seed_bot(&st, "bot-fresh", &["app", "proxy"], SystemTime::now()).await?;
    seed_bot(
        &st,
        "bot-stale",
        &["app"],
        SystemTime::now() - Duration::from_secs(7200),
    )
    .await?;
    let (status, body) = call(
        st,
        "GET",
        "/admin/v1/connector_agents",
        Some("admin-tok"),
        false,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let arr = required(body.as_array(), "connector agent list")?;
    assert_eq!(arr.len(), 2);
    let fresh = required(
        arr.iter().find(|agent| agent["name"] == "bot-fresh"),
        "fresh connector agent",
    )?;
    assert_eq!(
        fresh["impersonate_roles"],
        serde_json::json!(["app", "proxy"])
    );
    assert_eq!(fresh["online"], true);
    let stale = required(
        arr.iter().find(|agent| agent["name"] == "bot-stale"),
        "stale connector agent",
    )?;
    assert_eq!(stale["online"], false);
    Ok(())
}

#[tokio::test]
async fn conflicting_connector_sources_do_not_starve_readiness() -> TestResult {
    let (state, _) = state().await?;
    let roles = ["admin".to_string(), "viewer".to_string()]
        .into_iter()
        .collect();
    let resources: Vec<_> =
        pw_sso::registry::load_backend_resources(&state.backend, &state.audit, &roles)
            .await?
            .into_iter()
            .map(|authority| authority.resource)
            .collect();
    let connector = resources
        .first()
        .ok_or("missing conflicting connector fixture")?;
    let binding = (connector.name.clone(), connector.revision);
    let providers = pw_sso::registry::ProviderRegistry::new();
    let resolver =
        pw_sso::registry::SecretMapResolver::new([("test-secret".into(), "secret".into())])?;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        providers.start_backend(
            state.backend.clone(),
            state.audit.clone(),
            resources,
            roles,
            Arc::new(resolver),
            Arc::new(crate::OidcProviderFactory),
        ),
    )
    .await?;
    assert!(result.is_err(), "conflicting sources unexpectedly started");
    assert!(
        providers
            .provider_authority(&binding.0, binding.1)
            .await
            .is_err(),
        "conflicting connector obtained usable provider authority"
    );
    Ok(())
}

#[tokio::test]
async fn static_sso_connector_issues_a_usable_browser_session() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let (state, sessions) = state_inner_with(
        backend,
        audit,
        None,
        true,
        None,
        false,
        ConnectorSource::Static,
    )
    .await?;
    let authority = state.providers.provider_authority("default", 0).await?;
    let transport = anonymous_transport_context(Some("192.0.2.7".parse()?)).await?;
    let operation = "static-connector-login";
    let context = sessions
        .complete_login(
            operation,
            CompletedLogin {
                identity: pw_identity::Identity {
                    username: "root".into(),
                    roles: vec!["admin".into()],
                    traits: Traits::new(),
                    mfa_verified: false,
                },
                connector_id: "default".into(),
                authentication_methods: vec!["oidc".into()],
                oidc_subject_binding: None,
                connector_revision: None,
                saml_subject_binding: None,
                saml_logout: None,
                source_binding: transport.browser_binding(FIXTURE_BROWSER_NONCE)?,
                source_ip: Some("192.0.2.7".parse()?),
                credential_expires_at: SystemTime::now() + Duration::from_secs(3600),
                flow_id: operation.into(),
                checks: authority.checks.conditions().to_vec(),
                login_token_id: None,
            },
        )
        .await?;
    let (token, _) = sessions.issue(operation, &context).await?;
    let validated = sessions.validate(&token).await?;
    assert_eq!(validated.context.source_identity().username, "root");
    assert_eq!(validated.context.connector_id(), "default");
    Ok(())
}

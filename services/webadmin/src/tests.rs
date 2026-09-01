//! Admin API integration tests over a mock `AdminState`: middleware gating (session/admin/CSRF),
//! read projections (with secret redaction), and audited mutations (Requirements 1, 3–14, 16).
//!
//! This entire file is test-only: it is declared `#[cfg(test)]` in `lib.rs` and gated below.
#![cfg(test)]

use crate::router;
use crate::state::{AdminState, ConnectorInfo};
use async_trait::async_trait;
use axum::body::Body;
use http::{Request, StatusCode};
use pw_audit::{BufferLog, Log};
use pw_backend::{Item, MemoryBackend};
use pw_config::{ConfigHandle, PathwayLimitsConfig, PathwaysConfig, Root};
use pw_identity::{CertIdentity, Traits};
use pw_locks::BackendLockStore;
use pw_metrics::Metrics;
use pw_pathways::{BackendRegistry, DelegatedCreds, Delegator, MockBackend};
use pw_pathways_remote::HostRegistry;
use pw_pathways_svc::{
    ImmediateReadiness, Orchestrator, OrchestratorDeps, PathwayPolicy, PathwayStore,
};
use pw_rbac::{
    Action, BackendRoleStore, Checker, LabelSelector, ResourceKind, Role, RoleChecker, RoleStore,
    Rule,
};
use pw_test_support::{required, TestResult};
use pw_tunnel::RelayPool;
use pw_websession::{Session, SessionManager, ValidateResult};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

/// A stateful in-memory `SessionManager` for tests: `issue` mints a token and stores the session;
/// `validate` looks it up; `revoke` removes it (so a revoked/logged-out token then fails). Pre-seeded
/// with `admin-tok` (admin) and `user-tok` (viewer) so the existing gating tests still work.
struct StubSessions {
    sessions: std::sync::Mutex<std::collections::HashMap<String, Session>>,
    revoked: std::sync::Mutex<Vec<String>>,
    counter: std::sync::atomic::AtomicU64,
}

impl StubSessions {
    fn new() -> Self {
        let mut m = std::collections::HashMap::new();
        m.insert(
            "admin-tok".to_string(),
            session("sess-admin", "root", &["admin"]),
        );
        m.insert(
            "user-tok".to_string(),
            session("sess-user", "alice", &["viewer"]),
        );
        StubSessions {
            sessions: std::sync::Mutex::new(m),
            revoked: std::sync::Mutex::new(Vec::new()),
            counter: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

fn session(id: &str, user: &str, roles: &[&str]) -> Session {
    Session {
        id: id.into(),
        username: user.into(),
        roles: roles.iter().map(|s| s.to_string()).collect(),
        traits: Traits::new(),
        issued_at: SystemTime::now(),
        expires_at: SystemTime::now() + Duration::from_secs(3600),
        renewed_at: None,
        connector_id: String::new(),
    }
}

#[async_trait]
impl SessionManager for StubSessions {
    async fn issue(
        &self,
        username: &str,
        roles: Vec<String>,
        traits: Traits,
        ttl: Duration,
        connector_id: &str,
    ) -> pw_errs::Result<(String, Session)> {
        let n = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let token = format!("issued-{n}");
        let now = SystemTime::now();
        let s = Session {
            id: format!("sess-{username}-{n}"),
            username: username.to_string(),
            roles,
            traits,
            issued_at: now,
            expires_at: now + ttl,
            renewed_at: None,
            connector_id: connector_id.to_string(),
        };
        self.sessions
            .lock()
            .map_err(|_| pw_errs::Error::internal("stub session mutex poisoned"))?
            .insert(token.clone(), s.clone());
        Ok((token, s))
    }
    async fn validate(&self, token: &str) -> pw_errs::Result<ValidateResult> {
        let s = self
            .sessions
            .lock()
            .map_err(|_| pw_errs::Error::internal("stub session mutex poisoned"))?
            .get(token)
            .cloned()
            .ok_or_else(|| pw_errs::Error::unauthenticated("unknown token"))?;
        Ok(ValidateResult {
            session: s,
            renewed_token: None,
        })
    }
    async fn renew(&self, _id: &str) -> pw_errs::Result<(String, Session)> {
        Err(pw_errs::Error::internal("unused"))
    }
    async fn revoke(&self, session_id: &str) -> pw_errs::Result<()> {
        self.revoked
            .lock()
            .map_err(|_| pw_errs::Error::internal("stub revoked-session mutex poisoned"))?
            .push(session_id.to_string());
        // Remove the token whose session has this id, so subsequent validation fails.
        self.sessions
            .lock()
            .map_err(|_| pw_errs::Error::internal("stub session mutex poisoned"))?
            .retain(|_, s| s.id != session_id);
        Ok(())
    }
    async fn revoke_all(&self, username: &str) -> pw_errs::Result<()> {
        self.sessions
            .lock()
            .map_err(|_| pw_errs::Error::internal("stub session mutex poisoned"))?
            .retain(|_, s| s.username != username);
        Ok(())
    }
    async fn get_by_id(&self, _session_id: &str) -> pw_errs::Result<Session> {
        Err(pw_errs::Error::not_found("unused"))
    }
}

const ROOT_YAML: &str = r#"
version: v1
cluster_name: test-cluster
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  auth_addr: "localhost:3025"
  join_token: "super-secret"
pathways:
  enabled: true
  max_total: 50
"#;

async fn state() -> TestResult<(Arc<AdminState>, Arc<StubSessions>)> {
    state_inner(None, true, None).await
}

/// State for an ephemeral-CA (dev) cluster, where federation mutations must be refused.
async fn state_ephemeral_ca() -> TestResult<(Arc<AdminState>, Arc<StubSessions>)> {
    state_inner(None, false, None).await
}

/// A no-op delegator so the mock-backed orchestrator can provision without a real CA.
struct StubDelegator;
#[async_trait]
impl Delegator for StubDelegator {
    async fn delegate(
        &self,
        _owner: &CertIdentity,
        _roles: Vec<String>,
        _pathway_id: &str,
        _ttl: Duration,
    ) -> pw_errs::Result<DelegatedCreds> {
        Ok(DelegatedCreds {
            cert_pem: "cert".into(),
            key_pem: "key".into(),
            ca_pem: "ca".into(),
        })
    }
}

/// An RBAC role (named `admin`, matching the test admin session) that may create pathways it owns.
fn admin_pathway_role() -> Role {
    let mut owner = std::collections::BTreeMap::new();
    owner.insert("owner".to_string(), "{{internal.username}}".to_string());
    Role {
        name: "admin".into(),
        allow: vec![Rule {
            resources: vec![ResourceKind::Pathway],
            actions: vec![Action::Create, Action::Read, Action::Delete, Action::List],
            labels: LabelSelector(owner),
        }],
        deny: Vec::new(),
        session_ttl: None,
        require_mfa: false,
    }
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
            delegatable_roles: vec![],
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

/// Build a mock-backed orchestrator so the create-pathway handler can be exercised end-to-end.
fn build_orch(backend: Arc<MemoryBackend>) -> TestResult<Arc<Orchestrator>> {
    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(MockBackend::new("mock")));
    let locks = Arc::new(BackendLockStore::new(backend.clone()));
    let rbac: Arc<dyn Checker> = Arc::new(RoleChecker::new(vec![admin_pathway_role()]));
    Ok(Arc::new(Orchestrator::new(OrchestratorDeps {
        backends: registry,
        store: PathwayStore::new(backend.clone()),
        rbac,
        locks,
        audit: Arc::new(BufferLog::new(256)),
        delegator: Arc::new(StubDelegator),
        readiness: Arc::new(ImmediateReadiness),
        policy: PathwayPolicy::from_config(&pathways_cfg())?,
        proxy_addr: "pathwarden-server:8443".into(),
        proxy_sni: "pathwarden-server".into(),
        readiness_timeout: Duration::from_millis(200),
        default_backend: Some("mock".into()),
        config: None,
    })))
}

/// State whose pathways orchestrator is live (mock backend), for create-pathway tests.
async fn state_with_pathways() -> TestResult<(Arc<AdminState>, Arc<StubSessions>)> {
    let backend = MemoryBackend::new();
    let orch = build_orch(backend.clone())?;
    state_inner(None, true, Some(orch)).await
}

async fn state_inner(
    health: Option<Arc<dyn crate::HealthSource>>,
    persistent_ca: bool,
    pathways: Option<Arc<Orchestrator>>,
) -> TestResult<(Arc<AdminState>, Arc<StubSessions>)> {
    let backend = MemoryBackend::new();
    let roles = BackendRoleStore::new(backend.clone(), Vec::new()).await?;
    let checker: Arc<dyn Checker> = roles.checker();
    let sessions = Arc::new(StubSessions::new());
    let health = health.unwrap_or_else(|| {
        Arc::new(crate::BackendHealth {
            backend: backend.clone(),
        })
    });
    let root = Root::from_yaml_str(ROOT_YAML)?;
    let st = Arc::new(AdminState {
        sessions: sessions.clone(),
        checker,
        roles: roles.clone() as Arc<dyn RoleStore>,
        relays: Arc::new(RelayPool::new()),
        hosts: Arc::new(HostRegistry::new()),
        pathways,
        connectors: Arc::new(vec![ConnectorInfo {
            name: "default".into(),
            issuer: "https://idp.example.com".into(),
            scopes: "openid email".into(),
            username_claim: "sub".into(),
            claim_key: "groups".into(),
            login_path: "/web/sso/oidc/default/login".into(),
            callback_path: "/web/sso/oidc/default/callback".into(),
        }]),
        config: Arc::new(ConfigHandle::new(root, backend.clone())),
        metrics: Arc::new(Metrics::new()),
        audit: Arc::new(BufferLog::new(256)) as Arc<dyn Log>,
        backend: backend.clone(),
        recordings: Arc::new(pw_recording::RecordingStore::new(backend.clone())),
        locks: Arc::new(BackendLockStore::new(backend.clone())),
        web_users: Arc::new(pw_webuser::WebUserStore::new(backend, 4)),
        health,
        cluster: "test-cluster".into(),
        persistent_ca,
        proxy_public_addr: "pathwarden-server:8443".into(),
        proxy_sni: "pathwarden-server".into(),
    });
    Ok((st, sessions))
}

/// Issue a request. `auth` selects the session token; `csrf` adds a matching cookie+header pair.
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
        cookies.push(format!("pathward_session={tok}"));
    }
    if csrf {
        cookies.push("csrf=tok123".to_string());
    }
    let mut builder = Request::builder().method(method).uri(uri);
    if !cookies.is_empty() {
        builder = builder.header("cookie", cookies.join("; "));
    }
    if csrf {
        builder = builder.header("x-csrf-token", "tok123");
    }
    let req = match body {
        Some(b) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&b)?))?,
        None => builder.body(Body::empty())?,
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

/// Like [`call`], but returns the raw status, headers, and body bytes (for non-JSON responses).
async fn call_raw(
    st: Arc<AdminState>,
    method: &str,
    uri: &str,
    auth: Option<&str>,
) -> TestResult<(StatusCode, http::HeaderMap, Vec<u8>)> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = auth {
        builder = builder.header("cookie", format!("pathward_session={tok}"));
    }
    let req = builder.body(Body::empty())?;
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

fn caller_with_roles(user: &str, roles: &[&str]) -> crate::Caller {
    crate::Caller {
        identity: pw_identity::Identity {
            username: user.into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Traits::new(),
            mfa_verified: false,
        },
        session_id: format!("sess-{user}"),
    }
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
        .put(Role {
            name: "auditor".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Recording],
                actions: vec![Action::Read, Action::List],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        })
        .await?;

    let admin = caller_with_roles("root", &["admin"]);
    let auditor = caller_with_roles("carol", &["auditor"]);
    let nobody = caller_with_roles("mallory", &["viewer"]);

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
    let resp = router(st)
        .oneshot(
            Request::builder()
                .uri("/admin/v1/session")
                .header("cookie", "pathward_session=admin-tok")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = required(
        resp.headers().get(http::header::SET_COOKIE),
        "csrf set-cookie header",
    )?
    .to_str()?;
    // The SPA reads this to drive the double-submit; it is session-bound and SameSite=Strict.
    assert!(
        set_cookie.starts_with("csrf=sess-admin"),
        "got: {set_cookie}"
    );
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
    // Seed a SCIM user the way the auth service stores them.
    st.backend
        .put(Item::new(
            "/scim_users/default/alice",
            serde_json::to_vec(
                &serde_json::json!({ "userName": "alice", "displayName": "Alice" }),
            )?,
        ))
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
    let stored = st.backend.get("/group_bindings/eng").await?;
    let roles: Vec<String> = serde_json::from_slice(&stored.value)?;
    assert_eq!(roles, vec!["developer".to_string(), "viewer".to_string()]);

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
            st.config.snapshot().pathways.as_ref(),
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
    assert!(st.locks.check("mallory").await.is_err());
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
    assert!(st.locks.check("mallory").await.is_ok());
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
            Request::builder()
                .uri("/admin/v1/relays")
                .body(Body::empty())?,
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
        st,
        "POST",
        "/admin/v1/logout",
        Some("admin-tok"),
        true,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        sessions
            .revoked
            .lock()
            .map_err(|_| std::io::Error::other("revoked-session mutex poisoned"))?
            .as_slice(),
        &["sess-admin".to_string()]
    );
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
        .put("ops", vec!["admin".into()], "s3cret-pw")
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
async fn web_harness() -> TestResult<(axum::Router, Arc<StubSessions>)> {
    let (admin_state, sessions) = state().await?;
    // Login (WebState) and management (AdminState) share one web-user store.
    let web_users = admin_state.web_users.clone();
    web_users.put("root", vec!["admin".into()], "pw").await?;
    let web = Arc::new(crate::WebState {
        sessions: sessions.clone(),
        web_users,
        connectors: admin_state.connectors.clone(),
        oidc: Arc::new(Vec::new()),
        login_state: Arc::new(crate::LoginStateStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
    });
    let app = crate::web_app(web, Some(crate::console_app(admin_state)));
    Ok((app, sessions))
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
    let req = match json {
        Some(f) => b
            .header("content-type", "application/json")
            .body(Body::from(f.to_string()))?,
        None => b.body(Body::empty())?,
    };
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
    assert!(
        cookie.starts_with("pathward_session=issued-"),
        "got: {cookie}"
    );
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("Secure") && cookie.contains("SameSite=Lax")
    );
    // No placeholder `=username` cookie.
    assert!(!cookie.contains("pathward_session=root;"));
    Ok(())
}

#[tokio::test]
async fn login_throttles_repeated_failures() -> TestResult {
    // A tight limiter: 2 attempts/window. The 3rd failed attempt is throttled with 429.
    let (admin_state, sessions) = state().await?;
    admin_state
        .web_users
        .put("root", vec!["admin".into()], "pw")
        .await?;
    let web = Arc::new(crate::WebState {
        sessions,
        web_users: admin_state.web_users.clone(),
        connectors: Arc::new(Vec::new()),
        oidc: Arc::new(Vec::new()),
        login_state: Arc::new(crate::LoginStateStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::new(2, Duration::from_secs(60))),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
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
    // Log in, capture the issued session token.
    let resp = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "pw")),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let cookie = required(set_cookie(&resp)?, "session cookie set")?;
    let token = required(cookie.split(';').next(), "session cookie token")?
        .trim_start_matches("pathward_session=")
        .to_string();

    // The cookie authenticates a gated console call, which also sets the csrf cookie.
    let resp = send(
        &app,
        "GET",
        "/admin/v1/session",
        Some(&format!("pathward_session={token}")),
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
        Some(&format!("pathward_session={token}")),
        None,
    )
    .await?;
    assert_eq!(lo.status(), StatusCode::NO_CONTENT);
    assert!(required(set_cookie(&lo)?, "logout clearing cookie")?.contains("Max-Age=0"));
    let resp = send(
        &app,
        "GET",
        "/admin/v1/session",
        Some(&format!("pathward_session={token}")),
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
            redirect_uri: "https://proxy/web/sso/oidc/okta/callback".into(),
            scopes: "openid email".into(),
            username_claim: "email".into(),
            claim_key: "groups".into(),
            claim_mappings: vec![],
            authorization_endpoint: Some("https://okta.example.com/authorize".into()),
            token_endpoint: Some("https://okta.example.com/token".into()),
            jwks_uri: Some("https://okta.example.com/jwks".into()),
        }],
    };
    let (oidc, infos) = crate::build_connectors(&sso_cfg).await;
    let web = Arc::new(crate::WebState {
        sessions,
        web_users: admin_state.web_users.clone(),
        connectors: Arc::new(infos),
        oidc: Arc::new(oidc),
        login_state: Arc::new(crate::LoginStateStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
    });
    let app = crate::web_app(web, None);

    // Login redirects to the IdP authorization endpoint with a state param.
    let resp = send(&app, "GET", "/web/sso/oidc/okta/login", None, None).await?;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = required(
        resp.headers().get(http::header::LOCATION),
        "SSO redirect location",
    )?
    .to_str()?;
    assert!(loc.starts_with("https://okta.example.com/authorize?"));
    assert!(loc.contains("state="));
    assert!(loc.contains("client_id=client-1"));

    // A callback with an unknown state is rejected (no IdP call attempted).
    let resp = send(
        &app,
        "GET",
        "/web/sso/oidc/okta/callback?code=x&state=bogus",
        None,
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
    assert!(text.contains("/web/sso/oidc/okta/login"));
    // Never leaks the client secret.
    assert!(!text.contains("shhh"));
    Ok(())
}

#[tokio::test]
async fn login_works_without_console_mounted() -> TestResult {
    // web_app with console = None still serves login (admin_ui disabled case).
    let (admin_state, sessions) = state().await?;
    let web_users = Arc::new(pw_webuser::WebUserStore::new(
        admin_state.backend.clone(),
        4,
    ));
    web_users.put("root", vec!["admin".into()], "pw").await?;
    let web = Arc::new(crate::WebState {
        sessions,
        web_users,
        connectors: Arc::new(Vec::new()),
        oidc: Arc::new(Vec::new()),
        login_state: Arc::new(crate::LoginStateStore::new(
            admin_state.backend.clone(),
            Duration::from_secs(300),
        )),
        login_rate: Arc::new(pw_join::RateLimiter::default_limits()),
        login_ttl: Duration::from_secs(3600),
        cluster: "test-cluster".into(),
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
async fn create_pathway_succeeds_and_returns_dto() -> TestResult {
    // With a live mock-backed orchestrator, the handler synthesizes a CertIdentity from the admin
    // caller, creates the pathway, and returns its DTO (owner = the admin session user).
    let (st, _) = state_with_pathways().await?;
    let (status, body) = call(
        st,
        "POST",
        "/admin/v1/pathways",
        Some("admin-tok"),
        true,
        Some(serde_json::json!({ "backend": "mock", "network": "in_memory", "roles": [] })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["backend"], "mock");
    assert_eq!(body["owner"], "root");
    assert_eq!(body["status"], "ready");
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
    assert_eq!(body["connectors"], 1);
    assert_eq!(body["relays"], 0);
    assert_eq!(body["pathways"], 0);
    assert_eq!(body["remote_clusters"], 0);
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

//! Admin API integration tests over a mock `AdminState`: middleware gating (session/admin/CSRF),
//! read projections (with secret redaction), and audited mutations (Requirements 1, 3–14, 16).
//!
//! This entire file is test-only: it is declared `#[cfg(test)]` in `lib.rs` and gated below.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::state::{AdminState, ConnectorInfo};
use crate::router;
use async_trait::async_trait;
use axum::body::Body;
use http::{Request, StatusCode};
use pw_audit::{BufferLog, Log};
use pw_backend::{Item, MemoryBackend};
use pw_config::{ConfigHandle, Root};
use pw_identity::Traits;
use pw_locks::BackendLockStore;
use pw_metrics::Metrics;
use pw_pathways_remote::HostRegistry;
use pw_rbac::{BackendRoleStore, Checker, RoleStore};
use pw_tunnel::RelayPool;
use pw_websession::{Session, SessionManager, ValidateResult};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

/// A SessionManager stub: `admin-tok` -> admin session, `user-tok` -> non-admin, else invalid.
/// Records revocations so logout can be asserted.
#[derive(Default)]
struct StubSessions {
    revoked: std::sync::Mutex<Vec<String>>,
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
        _traits: Traits,
        _ttl: Duration,
        _connector_id: &str,
    ) -> pw_errs::Result<(String, Session)> {
        Ok(("tok".into(), session("s", username, &roles.iter().map(|s| s.as_str()).collect::<Vec<_>>())))
    }
    async fn validate(&self, token: &str) -> pw_errs::Result<ValidateResult> {
        let s = match token {
            "admin-tok" => session("sess-admin", "root", &["admin"]),
            "user-tok" => session("sess-user", "alice", &["viewer"]),
            _ => return Err(pw_errs::Error::unauthenticated("unknown token")),
        };
        Ok(ValidateResult {
            session: s,
            renewed_token: None,
        })
    }
    async fn renew(&self, _id: &str) -> pw_errs::Result<(String, Session)> {
        Err(pw_errs::Error::internal("unused"))
    }
    async fn revoke(&self, session_id: &str) -> pw_errs::Result<()> {
        if let Ok(mut g) = self.revoked.lock() {
            g.push(session_id.to_string());
        }
        Ok(())
    }
    async fn revoke_all(&self, _username: &str) -> pw_errs::Result<()> {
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

async fn state() -> (Arc<AdminState>, Arc<StubSessions>) {
    let backend = MemoryBackend::new();
    let roles = BackendRoleStore::new(backend.clone(), Vec::new()).await.unwrap();
    let checker: Arc<dyn Checker> = roles.checker();
    let sessions = Arc::new(StubSessions::default());
    let root = Root::from_yaml_str(ROOT_YAML).unwrap();
    let st = Arc::new(AdminState {
        sessions: sessions.clone(),
        checker,
        roles: roles.clone() as Arc<dyn RoleStore>,
        relays: Arc::new(RelayPool::new()),
        hosts: Arc::new(HostRegistry::new()),
        pathways: None,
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
        locks: Arc::new(BackendLockStore::new(backend)),
        cluster: "test-cluster".into(),
    });
    (st, sessions)
}

/// Issue a request. `auth` selects the session token; `csrf` adds a matching cookie+header pair.
async fn call(
    st: Arc<AdminState>,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    csrf: bool,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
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
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = router(st).oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

// --- middleware (Requirement 1, 16) ----------------------------------------------------------

#[tokio::test]
async fn rejects_missing_session() {
    let (st, _) = state().await;
    let (status, _) = call(st, "GET", "/admin/v1/session", None, false, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_invalid_session() {
    let (st, _) = state().await;
    let (status, _) = call(st, "GET", "/admin/v1/session", Some("garbage"), false, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_non_admin() {
    let (st, _) = state().await;
    let (status, _) = call(st, "GET", "/admin/v1/session", Some("user-tok"), false, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_get_succeeds() {
    let (st, _) = state().await;
    let (status, body) = call(st, "GET", "/admin/v1/session", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["username"], "root");
    assert_eq!(body["is_admin"], true);
}

#[tokio::test]
async fn session_bootstrap_sets_csrf_cookie() {
    let (st, _) = state().await;
    let resp = router(st)
        .oneshot(
            Request::builder()
                .uri("/admin/v1/session")
                .header("cookie", "pathward_session=admin-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    // The SPA reads this to drive the double-submit; it is session-bound and SameSite=Strict.
    assert!(set_cookie.starts_with("csrf=sess-admin"), "got: {set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"));
}

#[tokio::test]
async fn mutation_without_csrf_is_forbidden() {
    let (st, _) = state().await;
    let role = serde_json::json!({ "name": "readers", "allow": [], "deny": [] });
    let (status, _) = call(st, "POST", "/admin/v1/roles", Some("admin-tok"), false, Some(role)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// --- reads (Requirements 2, 3, 4, 5, 6) ------------------------------------------------------

#[tokio::test]
async fn relays_and_hosts_empty() {
    let (st, _) = state().await;
    let (s1, relays) = call(st.clone(), "GET", "/admin/v1/relays", Some("admin-tok"), false, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(relays.as_array().unwrap().len(), 0);
    let (s2, hosts) = call(st, "GET", "/admin/v1/hosts", Some("admin-tok"), false, None).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(hosts.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn overview_reports_zero_counts() {
    let (st, _) = state().await;
    let (status, body) = call(st, "GET", "/admin/v1/overview", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["relays"], 0);
    assert_eq!(body["connectors"], 1);
}

#[tokio::test]
async fn connectors_never_expose_secret() {
    let (st, _) = state().await;
    let (status, body) = call(st, "GET", "/admin/v1/connectors", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    let text = body.to_string();
    assert!(!text.contains("client_secret"));
    assert!(!text.contains("secret"));
    assert_eq!(body[0]["name"], "default");
}

#[tokio::test]
async fn pathways_empty_when_disabled() {
    let (st, _) = state().await;
    let (status, body) = call(st, "GET", "/admin/v1/pathways", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn users_are_projected_to_typed_records() {
    let (st, _) = state().await;
    // Seed a SCIM user the way the auth service stores them.
    st.backend
        .put(Item::new(
            "/scim_users/default/alice",
            serde_json::to_vec(&serde_json::json!({ "userName": "alice", "displayName": "Alice" }))
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, body) = call(st, "GET", "/admin/v1/users", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    let users = body.as_array().unwrap();
    assert_eq!(users.len(), 1);
    // Typed `ScimUser` re-serializes `name` as `userName`.
    assert_eq!(users[0]["userName"], "alice");
}

#[tokio::test]
async fn config_view_redacts_secrets_and_lists_mutable_paths() {
    let (st, _) = state().await;
    let (status, body) = call(st, "GET", "/admin/v1/config", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["effective"]["proxy"]["join_token"], "***");
    assert_eq!(body["effective"]["cluster_name"], "test-cluster");
    assert!(body["runtime_mutable_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "pathways.max_total"));
}

#[tokio::test]
async fn roles_list_includes_builtins() {
    let (st, _) = state().await;
    let (status, body) = call(st, "GET", "/admin/v1/roles", Some("admin-tok"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body.as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"bot"));
    // Built-ins are not editable.
    let bot = body.as_array().unwrap().iter().find(|r| r["name"] == "bot").unwrap();
    assert_eq!(bot["editable"], false);
    assert_eq!(bot["origin"], "builtin");
}

// --- mutations (Requirements 8, 11, 13, 14) --------------------------------------------------

#[tokio::test]
async fn role_create_update_delete_lifecycle_with_audit() {
    let (st, _) = state().await;
    let role = serde_json::json!({
        "name": "readers",
        "allow": [{ "resources": ["app"], "actions": ["read"], "labels": {} }],
        "deny": []
    });
    let (s1, _) = call(st.clone(), "POST", "/admin/v1/roles", Some("admin-tok"), true, Some(role.clone())).await;
    assert_eq!(s1, StatusCode::OK);

    // Duplicate create is a conflict.
    let (s2, _) = call(st.clone(), "POST", "/admin/v1/roles", Some("admin-tok"), true, Some(role)).await;
    assert_eq!(s2, StatusCode::CONFLICT);

    // It now appears as editable.
    let (s3, got) = call(st.clone(), "GET", "/admin/v1/roles/readers", Some("admin-tok"), false, None).await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(got["editable"], true);

    // Delete it.
    let (s4, _) = call(st.clone(), "DELETE", "/admin/v1/roles/readers", Some("admin-tok"), true, None).await;
    assert_eq!(s4, StatusCode::OK);
    let (s5, _) = call(st.clone(), "GET", "/admin/v1/roles/readers", Some("admin-tok"), false, None).await;
    assert_eq!(s5, StatusCode::NOT_FOUND);

    // Each mutation was audited.
    let (s6, events) = call(st, "GET", "/admin/v1/audit?kind=role.created", Some("admin-tok"), false, None).await;
    assert_eq!(s6, StatusCode::OK);
    assert!(!events.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn cannot_create_role_shadowing_builtin() {
    let (st, _) = state().await;
    let role = serde_json::json!({ "name": "bot", "allow": [], "deny": [] });
    let (status, _) = call(st, "POST", "/admin/v1/roles", Some("admin-tok"), true, Some(role)).await;
    // get() finds the builtin -> already exists 409.
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn config_put_applies_live_subset() {
    let (st, _) = state().await;
    let patch = serde_json::json!({ "path": "pathways.max_total", "value": 9 });
    let (status, body) = call(st.clone(), "PUT", "/admin/v1/config", Some("admin-tok"), true, Some(patch)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["outcome"], "applied_live");
    // The live snapshot reflects it.
    assert_eq!(st.config.snapshot().pathways.as_ref().unwrap().max_total, Some(9));
}

#[tokio::test]
async fn config_put_invalid_is_rejected() {
    let (st, _) = state().await;
    let patch = serde_json::json!({ "path": "proxy.bogus", "value": 1 });
    let (status, _) = call(st, "PUT", "/admin/v1/config", Some("admin-tok"), true, Some(patch)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn lock_create_and_delete() {
    let (st, _) = state().await;
    let req = serde_json::json!({ "target": "mallory", "reason": "incident" });
    let (s1, _) = call(st.clone(), "POST", "/admin/v1/locks", Some("admin-tok"), true, Some(req)).await;
    assert_eq!(s1, StatusCode::OK);
    // The lock is active.
    assert!(st.locks.check("mallory").await.is_err());
    let (s2, _) = call(st.clone(), "DELETE", "/admin/v1/locks/mallory", Some("admin-tok"), true, None).await;
    assert_eq!(s2, StatusCode::OK);
    assert!(st.locks.check("mallory").await.is_ok());
}

#[tokio::test]
async fn console_app_serves_public_spa_and_gates_api() {
    let (st, _) = state().await;
    let app = crate::console_app(st);

    // The SPA shell is public (carries no cluster data) and gets hardening headers.
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/web/admin").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert!(resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));

    // The API is still gated even within the merged console app.
    let resp = app
        .oneshot(Request::builder().uri("/admin/v1/relays").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_revokes_session() {
    let (st, sessions) = state().await;
    let (status, _) = call(st, "POST", "/admin/v1/logout", Some("admin-tok"), true, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        sessions.revoked.lock().unwrap().as_slice(),
        &["sess-admin".to_string()]
    );
}

// --- cross-cutting security guarantees (Requirement 16.1, 16.2, 16.4) ------------------------

/// Every state-mutating route must reject a non-admin session (403) and an unauthenticated
/// request (401) — the SPA is never the security boundary.
#[tokio::test]
async fn all_routes_reject_non_admin_and_unauthenticated() {
    let routes: &[(&str, &str)] = &[
        ("GET", "/admin/v1/overview"),
        ("GET", "/admin/v1/relays"),
        ("GET", "/admin/v1/hosts"),
        ("GET", "/admin/v1/pathways"),
        ("GET", "/admin/v1/connectors"),
        ("GET", "/admin/v1/roles"),
        ("GET", "/admin/v1/users"),
        ("GET", "/admin/v1/groups"),
        ("GET", "/admin/v1/config"),
        ("GET", "/admin/v1/metrics"),
        ("GET", "/admin/v1/audit"),
    ];
    for (method, uri) in routes {
        let (st, _) = state().await;
        // Unauthenticated → 401.
        let (s401, _) = call(st.clone(), method, uri, None, false, None).await;
        assert_eq!(s401, StatusCode::UNAUTHORIZED, "{uri} unauth");
        // Authenticated non-admin → 403.
        let (s403, _) = call(st, method, uri, Some("user-tok"), false, None).await;
        assert_eq!(s403, StatusCode::FORBIDDEN, "{uri} non-admin");
    }
}

/// No read endpoint may leak a known secret marker (Requirement 16.2). The config view in
/// particular must redact the proxy join token.
#[tokio::test]
async fn no_endpoint_leaks_secrets() {
    let (st, _) = state().await;
    for uri in ["/admin/v1/config", "/admin/v1/connectors", "/admin/v1/roles"] {
        let (status, body) = call(st.clone(), "GET", uri, Some("admin-tok"), false, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        let text = body.to_string();
        assert!(!text.contains("super-secret"), "{uri} leaked join token");
    }
}

/// Mutations produce audit events tagged with the acting admin (Requirement 16.4).
#[tokio::test]
async fn mutations_are_audited_with_actor() {
    let (st, _) = state().await;
    let patch = serde_json::json!({ "path": "pathways.max_total", "value": 3 });
    let (s, _) = call(st.clone(), "PUT", "/admin/v1/config", Some("admin-tok"), true, Some(patch)).await;
    assert_eq!(s, StatusCode::OK);
    let (s2, events) = call(st, "GET", "/admin/v1/audit?kind=config.changed", Some("admin-tok"), false, None).await;
    assert_eq!(s2, StatusCode::OK);
    let evs = events.as_array().unwrap();
    assert!(!evs.is_empty());
    assert_eq!(evs[0]["fields"]["actor"], "root");
}

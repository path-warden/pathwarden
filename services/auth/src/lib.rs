//! Auth Service: HTTP/JSON API for join, certificate issuance, and resource CRUD
//! (design.md §3.10; Requirements 2, 3, 5, 6, 8, 10, 13).
//!
//! Exposed as an [`axum::Router`] over shared [`AuthState`] so handlers are unit-testable via
//! `oneshot` without binding a port. The auth service speaks plain HTTP — the proxy terminates TLS
//! and forwards `pathward-auth` connections here. Identity for issuance endpoints comes from the
//! client certificate in `Authorization: Bearer <base64(DER)>`, never the request body.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod dto;
mod handlers;

pub use dto::*;

use pw_audit::Log;
use pw_backend::Backend;
use pw_ca::Issuer;
use pw_inventory::Registry;
use pw_join::{RateLimiter, Validator};
use pw_locks::LockStore;
use std::sync::Arc;
use std::time::Duration;

/// Per-endpoint TTL caps (Requirement 6.3).
#[derive(Debug, Clone)]
pub struct TtlCaps {
    pub renewal: Duration,
    pub app_cert: Duration,
    pub app_jwt: Duration,
    pub ssh_host: Duration,
    pub ssh_user: Duration,
    pub impersonated: Duration,
}

impl Default for TtlCaps {
    fn default() -> Self {
        TtlCaps {
            renewal: Duration::from_secs(12 * 3600),
            app_cert: Duration::from_secs(3600),
            app_jwt: Duration::from_secs(3600),
            ssh_host: Duration::from_secs(24 * 3600),
            ssh_user: Duration::from_secs(12 * 3600),
            impersonated: Duration::from_secs(3600),
        }
    }
}

/// Shared dependencies for all auth handlers.
pub struct AuthState {
    pub ca: Arc<dyn Issuer>,
    pub validator: Arc<dyn Validator>,
    pub rate: Arc<RateLimiter>,
    pub locks: Arc<dyn LockStore>,
    pub registry: Arc<dyn Registry>,
    pub backend: Arc<dyn Backend>,
    pub audit: Arc<dyn Log>,
    pub cluster: String,
    pub caps: TtlCaps,
    /// Default join cert TTL.
    pub join_cert_ttl: Duration,
}

/// Build the auth API router.
pub fn router(state: Arc<AuthState>) -> axum::Router {
    use axum::routing::{delete, get, post, put};
    axum::Router::new()
        .route("/auth/v1/join", post(handlers::join))
        .route("/auth/v1/ca/certs", get(handlers::ca_certs))
        .route("/auth/v1/issue/tls", post(handlers::issue_tls))
        .route(
            "/auth/v1/issue/tls/impersonate",
            post(handlers::issue_tls_impersonate),
        )
        .route("/auth/v1/issue/tls/app", post(handlers::issue_tls_app))
        .route("/auth/v1/issue/ssh", post(handlers::issue_ssh))
        .route("/auth/v1/issue/ssh/host", post(handlers::issue_ssh_host))
        .route("/auth/v1/issue/jwt/app", post(handlers::issue_jwt_app))
        .route("/auth/v1/bots/:name", get(handlers::get_bot))
        .route("/auth/v1/locks", post(handlers::create_lock))
        .route("/auth/v1/locks/:target", delete(handlers::delete_lock))
        .route("/auth/v1/ca/rotate", post(handlers::rotate_ca))
        .route("/auth/v1/audit", get(handlers::search_audit))
        .route(
            "/auth/v1/resources/:kind/:ns/:name",
            put(handlers::put_resource).delete(handlers::delete_resource),
        )
        .route("/auth/v1/resources/:kind/:ns", get(handlers::list_resources))
        .with_state(state)
}

/// Bind `listen_addr` and serve the auth API until `shutdown` resolves. The auth service speaks
/// plain HTTP (the proxy fronts TLS), so this is a plain `axum::serve`.
pub async fn serve<F>(state: Arc<AuthState>, listen_addr: &str, shutdown: F) -> pw_errs::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|e| pw_errs::Error::unavailable(format!("auth bind {listen_addr}: {e}")))?;
    axum::serve(listener, router(state).into_make_service())
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| pw_errs::Error::internal(format!("auth serve: {e}")))?;
    Ok(())
}

/// Backend key for a bot record.
pub(crate) fn bot_key(name: &str) -> String {
    format!("/bots/{name}")
}

/// Hex SHA-256 of a token's plaintext (returned to joiners to detect token rotation).
pub(crate) fn token_hash(token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    hex::encode(digest.as_ref())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use base64::Engine;
    use pw_backend::MemoryBackend;
    use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_identity::parse_cert_der;
    use pw_inventory::BackendRegistry;
    use pw_join::{AllowedToken, TokenValidator};
    use pw_locks::{BackendLockStore, Lock};
    use std::time::SystemTime;
    use tower::ServiceExt;

    fn build() -> (Arc<AuthState>, Arc<CertAuthority>) {
        let backend = MemoryBackend::new();
        let ca = Arc::new(
            CertAuthority::new("test", Encryptor::from_master(b"unit-key").unwrap()).unwrap(),
        );
        let tokens = vec![
            AllowedToken::from_plaintext("nodetok", vec!["node".into()], 4).unwrap(),
            AllowedToken::from_plaintext("bottok", vec!["bot".into()], 4)
                .unwrap()
                .with_impersonate(vec!["viewer".into()]),
        ];
        let validator = Arc::new(TokenValidator::new(tokens, backend.clone()));
        let state = Arc::new(AuthState {
            ca: ca.clone(),
            validator,
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            locks: Arc::new(BackendLockStore::new(backend.clone())),
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            backend,
            audit: Arc::new(pw_audit::BufferLog::new(256)),
            cluster: "test".into(),
            caps: TtlCaps::default(),
            join_cert_ttl: Duration::from_secs(12 * 3600),
        });
        (state, ca)
    }

    async fn bearer(
        ca: &CertAuthority,
        username: &str,
        roles: Vec<String>,
        renewable: bool,
        bot_name: Option<String>,
    ) -> String {
        let pair = ca
            .issue_tls(TlsCertReq {
                username: username.into(),
                roles,
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable,
                bot_name,
                pinned_ip: None,
                route_to_app: None,
            })
            .await
            .unwrap();
        let der = pw_ca::pem_to_der(&pair.cert_pem).unwrap();
        format!(
            "Bearer {}",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    }

    fn post(uri: &str, body: serde_json::Value) -> http::Request<axum::body::Body> {
        http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    async fn send(
        state: &Arc<AuthState>,
        req: http::Request<axum::body::Body>,
    ) -> (StatusCode, Vec<u8>) {
        let resp = router(state.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    use axum::http::StatusCode;

    #[tokio::test]
    async fn join_with_valid_token_returns_cert_and_roles() {
        let (state, _ca) = build();
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "node_name": "n1"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.roles, vec!["node"]);
        assert!(resp.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(!resp.ca_cert_pem.is_empty());
        assert_eq!(resp.token_hash.len(), 64);
    }

    #[tokio::test]
    async fn join_writes_bot_record_with_permitted_roles() {
        let (state, _ca) = build();
        let (status, _body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let item = state.backend.get("/bots/ci-bot").await.unwrap();
        let record: BotRecord = serde_json::from_slice(&item.value).unwrap();
        assert_eq!(record.permitted_roles, vec!["viewer"]);
    }

    #[tokio::test]
    async fn join_with_bad_token_is_denied() {
        let (state, _ca) = build();
        let (status, _) = send(
            &state,
            post("/auth/v1/join", serde_json::json!({"token": "wrong"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn ca_certs_returns_active_certs() {
        let (state, _ca) = build();
        let req = http::Request::builder()
            .uri("/auth/v1/ca/certs")
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CaCertsResp = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.certs.len(), 1);
    }

    #[tokio::test]
    async fn issue_tls_without_cert_is_unauthorized() {
        let (state, _ca) = build();
        let (status, _) = send(&state, post("/auth/v1/issue/tls", serde_json::json!({}))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn renew_requires_renewable_cert() {
        let (state, ca) = build();
        // Renewable cert -> renew succeeds.
        let auth = bearer(&ca, "bot1", vec!["bot".into()], true, Some("bot1".into())).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from("{\"renew\":true}"))
            .unwrap();
        let (status, _) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);

        // Non-renewable cert -> renew rejected.
        let auth2 = bearer(&ca, "alice", vec!["viewer".into()], false, None).await;
        let req2 = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("authorization", &auth2)
            .body(axum::body::Body::from("{\"renew\":true}"))
            .unwrap();
        let (status2, _) = send(&state, req2).await;
        assert_eq!(status2, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn locked_user_is_denied_issuance() {
        let (state, ca) = build();
        state.locks.create(Lock::new("alice", "incident")).await.unwrap();
        let auth = bearer(&ca, "alice", vec!["viewer".into()], true, None).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let (status, _) = send(&state, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn ttl_is_capped_silently() {
        let (state, ca) = build();
        let auth = bearer(&ca, "alice", vec!["viewer".into()], true, None).await;
        // Request 1000h; cap is 12h. Response is 200 (cap is silent), cert respects the cap.
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"ttl_secs": 1000 * 3600})).unwrap(),
            ))
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body).unwrap();
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem).unwrap()).unwrap();
        let max = SystemTime::now() + Duration::from_secs(13 * 3600);
        assert!(parsed.not_after <= max, "TTL must be capped to ~12h");
    }

    #[tokio::test]
    async fn issue_jwt_app_returns_token() {
        let (state, ca) = build();
        let auth = bearer(&ca, "alice", vec!["app".into()], false, None).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/jwt/app")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"app_name": "grafana"})).unwrap(),
            ))
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: JwtResp = serde_json::from_slice(&body).unwrap();
        assert!(!resp.token.is_empty());
        assert!(resp.expires_at > 0);
    }

    #[tokio::test]
    async fn impersonate_issues_nonrenewable_cert_for_permitted_roles() {
        let (state, ca) = build();
        // Seed the bot record (permitted: viewer) via a bot join.
        send(
            &state,
            post("/auth/v1/join", serde_json::json!({"token": "bottok", "bot_name": "ci-bot"})),
        )
        .await;
        let auth = bearer(&ca, "ci-bot", vec!["bot".into()], true, Some("ci-bot".into())).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"roles": ["viewer"]})).unwrap(),
            ))
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body).unwrap();
        let parsed =
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem).unwrap()).unwrap();
        assert_eq!(parsed.identity.roles, vec!["viewer"]);
        assert!(!parsed.renewable, "impersonated cert must be non-renewable");
        assert_eq!(parsed.bot_name, None, "must not carry bot_name");
    }

    #[tokio::test]
    async fn impersonate_rejects_non_bot_cert() {
        let (state, ca) = build();
        let auth = bearer(&ca, "alice", vec!["viewer".into()], false, None).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"roles": ["viewer"]})).unwrap(),
            ))
            .unwrap();
        let (status, _) = send(&state, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn impersonate_rejects_roles_outside_permitted_set() {
        let (state, ca) = build();
        send(
            &state,
            post("/auth/v1/join", serde_json::json!({"token": "bottok", "bot_name": "ci-bot"})),
        )
        .await;
        let auth = bearer(&ca, "ci-bot", vec!["bot".into()], true, Some("ci-bot".into())).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"roles": ["admin"]})).unwrap(),
            ))
            .unwrap();
        let (status, _) = send(&state, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn issue_app_requires_impersonated_cert_and_embeds_route() {
        let (state, ca) = build();
        // Impersonated cert: non-bot, non-renewable.
        let auth = bearer(&ca, "ci-bot", vec!["viewer".into()], false, None).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"app_name": "grafana"})).unwrap(),
            ))
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body).unwrap();
        let parsed =
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem).unwrap()).unwrap();
        let route = parsed.route_to_app.expect("app cert must carry route");
        assert_eq!(route.name, "grafana");
    }

    #[tokio::test]
    async fn issue_app_rejects_bot_cert() {
        let (state, ca) = build();
        // A renewable bot cert must NOT be usable for app access directly.
        let auth = bearer(&ca, "ci-bot", vec!["bot".into()], true, Some("ci-bot".into())).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .header("authorization", &auth)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"app_name": "grafana"})).unwrap(),
            ))
            .unwrap();
        let (status, _) = send(&state, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_can_create_and_delete_lock() {
        let (state, ca) = build();
        let admin = bearer(&ca, "root", vec!["admin".into()], false, None).await;
        // Create a lock for alice.
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/locks")
            .header("content-type", "application/json")
            .header("authorization", &admin)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"target": "alice", "reason": "incident"}))
                    .unwrap(),
            ))
            .unwrap();
        assert_eq!(send(&state, req).await.0, StatusCode::OK);
        // The lock now blocks alice.
        assert!(matches!(
            state.locks.check("alice").await,
            Err(pw_errs::Error::AccessDenied(_))
        ));
        // Delete it.
        let del = http::Request::builder()
            .method("DELETE")
            .uri("/auth/v1/locks/alice")
            .header("authorization", &admin)
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(send(&state, del).await.0, StatusCode::OK);
        assert!(state.locks.check("alice").await.is_ok());
    }

    #[tokio::test]
    async fn non_admin_cannot_create_lock() {
        let (state, ca) = build();
        let user = bearer(&ca, "alice", vec!["viewer".into()], false, None).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/locks")
            .header("content-type", "application/json")
            .header("authorization", &user)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"target": "bob"})).unwrap(),
            ))
            .unwrap();
        assert_eq!(send(&state, req).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_can_rotate_ca() {
        let (state, ca) = build();
        let admin = bearer(&ca, "root", vec!["admin".into()], false, None).await;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/ca/rotate")
            .header("content-type", "application/json")
            .header("authorization", &admin)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({"ca_type": "tls"})).unwrap(),
            ))
            .unwrap();
        assert_eq!(send(&state, req).await.0, StatusCode::OK);
        // Both old and new CA certs are now active.
        assert_eq!(ca.ca_certs(pw_ca::CaType::Tls).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn audit_search_returns_events_for_admin() {
        let (state, ca) = build();
        // Generate an audit event by joining.
        send(
            &state,
            post("/auth/v1/join", serde_json::json!({"token": "nodetok", "node_name": "n1"})),
        )
        .await;
        let admin = bearer(&ca, "root", vec!["admin".into()], false, None).await;
        let req = http::Request::builder()
            .uri("/auth/v1/audit?kind=cert.issued")
            .header("authorization", &admin)
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let events: Vec<pw_audit::AuditEvent> = serde_json::from_slice(&body).unwrap();
        assert!(events.iter().any(|e| e.kind == "cert.issued"));
    }

    #[tokio::test]
    async fn get_bot_requires_matching_bot_cert() {
        let (state, ca) = build();
        // Seed a bot record.
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            ),
        )
        .await;

        // Correct bot cert reads its own record.
        let auth = bearer(&ca, "ci-bot", vec!["bot".into()], true, Some("ci-bot".into())).await;
        let req = http::Request::builder()
            .uri("/auth/v1/bots/ci-bot")
            .header("authorization", &auth)
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = send(&state, req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: BotResp = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.permitted_roles, vec!["viewer"]);

        // A bot cert for a different name cannot read it.
        let other = bearer(&ca, "evil", vec!["bot".into()], true, Some("evil".into())).await;
        let req2 = http::Request::builder()
            .uri("/auth/v1/bots/ci-bot")
            .header("authorization", &other)
            .body(axum::body::Body::empty())
            .unwrap();
        let (status2, _) = send(&state, req2).await;
        assert_eq!(status2, StatusCode::FORBIDDEN);
    }
}

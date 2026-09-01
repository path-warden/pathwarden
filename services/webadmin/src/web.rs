//! The unified browser web layer (specs/admin-console-completion + specs/shadcn-console-ui).
//!
//! One Axum app serves the SPA assets (login/portal/console) under `/web` and the auth actions the
//! SPA calls. Local login is a client `fetch` (the SvelteKit static SPA has no SSR form actions):
//! `POST /web/login` verifies a [`pw_webuser::WebUserStore`], issues a real session via the auth
//! [`SessionManager`], sets the `pathward_session` cookie, and returns `204`. SSO is unchanged
//! (server-side redirects). The security model (rate limiting, CSRF, session issuance) is identical
//! to the previous server-rendered flow; only the request/response encoding changed.

use crate::auth::SESSION_COOKIE;
use crate::sso::{LoginStateStore, OidcConnector};
use crate::state::ConnectorInfo;
use axum::extract::{Json, Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use http::{header, StatusCode};
use pw_identity::Traits;
use pw_websession::SessionManager;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// Shared state for the browser web layer (login/SSO).
pub struct WebState {
    pub sessions: Arc<dyn SessionManager>,
    pub web_users: Arc<pw_webuser::WebUserStore>,
    /// Configured SSO connectors (secret-free); empty when no SSO is configured.
    pub connectors: Arc<Vec<ConnectorInfo>>,
    /// Full OIDC connectors (with secrets/endpoints) driving the SSO flow; empty when no SSO.
    pub oidc: Arc<Vec<OidcConnector>>,
    /// Single-use OIDC state/nonce store.
    pub login_state: Arc<LoginStateStore>,
    /// Throttles failed local logins (keyed by username) to blunt online password guessing. The
    /// counter resets on success, so a correct login is never blocked.
    pub login_rate: Arc<pw_join::RateLimiter>,
    pub login_ttl: Duration,
    pub cluster: String,
}

/// Build the unified web app: the SPA auth actions, the SPA static assets (login/portal/console UI),
/// and the optional `/admin/v1` console API merged in. The SPA assets are served **always** — login
/// is public and is part of the SPA, so it must load regardless of whether the admin console API is
/// enabled. Only the API (the `console` arg, `Some` when `admin_ui_enabled`) is gated; when it is
/// `None`, the bare asset router is mounted so `GET /web`, `/web/login`, and `/web/admin/*` still
/// serve the SPA entry document. Security headers are applied to the whole app.
pub fn web_app(web: Arc<WebState>, console: Option<Router>) -> Router {
    // Auth actions live under /web/auth/* so they do NOT collide with the SPA's own client routes
    // (e.g. the SPA renders /web/login and /web — those paths must fall through to the SPA document,
    // so a server route there would shadow them with a 405).
    let app = Router::new()
        .route("/web/auth/login", post(login_submit))
        // POST so the session-revoking logout can't be triggered by link prefetching.
        .route("/web/auth/logout", post(logout))
        .route("/web/auth/connectors", get(connectors))
        .route("/web/sso/oidc/:name/login", get(sso_login))
        .route("/web/sso/oidc/:name/callback", get(sso_callback))
        .with_state(web);
    // `console` (Some) already bundles the asset router; when it is None, mount the assets directly so
    // the SPA (login included) is always reachable.
    let app = match console {
        Some(console) => app.merge(console),
        None => app.merge(crate::console_router()),
    };
    app.layer(axum::middleware::from_fn(crate::security_headers))
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

/// Build the `Set-Cookie` value for the session token.
fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; Secure; SameSite=Lax; Path=/")
}

/// A small JSON error body for the SPA to surface inline.
fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// `POST /web/login` — verify local credentials (JSON) and, on success, issue a session and return
/// `204` with the session cookie. Failure returns `401`/`429`/`503` with a JSON `{error}`.
async fn login_submit(State(web): State<Arc<WebState>>, Json(form): Json<LoginForm>) -> Response {
    // Throttle failed attempts per username to blunt online guessing.
    if !web.login_rate.check(&form.username) {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again shortly.",
        );
    }
    let roles = match web.web_users.verify(&form.username, &form.password).await {
        Ok(Some(roles)) => {
            web.login_rate.record_success(&form.username);
            roles
        }
        Ok(None) => {
            web.login_rate.record_failure(&form.username);
            return err(StatusCode::UNAUTHORIZED, "Invalid username or password.");
        }
        Err(_) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Login temporarily unavailable.",
            )
        }
    };

    let mut traits = Traits::new();
    traits.insert("username".to_string(), vec![form.username.clone()]);
    match web
        .sessions
        .issue(&form.username, roles, traits, web.login_ttl, "local")
        .await
    {
        Ok((token, _session)) => (
            StatusCode::NO_CONTENT,
            [(header::SET_COOKIE, session_cookie(&token))],
        )
            .into_response(),
        Err(_) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not establish a session.",
        ),
    }
}

/// Issue a session for an authenticated SSO identity and return a 302-to-console response with the
/// session cookie. Used by the SSO callback (a full-page redirect flow).
async fn issue_session_redirect(web: &WebState, username: &str, roles: Vec<String>) -> Response {
    let mut traits = Traits::new();
    traits.insert("username".to_string(), vec![username.to_string()]);
    match web
        .sessions
        .issue(username, roles, traits, web.login_ttl, "sso")
        .await
    {
        Ok((token, _session)) => (
            StatusCode::FOUND,
            [
                (header::LOCATION, "/web/admin".to_string()),
                (header::SET_COOKIE, session_cookie(&token)),
            ],
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not establish a session.",
        )
            .into_response(),
    }
}

/// Public, secret-free connector list for the SPA login page (`GET /web/auth/connectors`).
#[derive(Serialize)]
struct LoginConnector {
    name: String,
    login_path: String,
}

async fn connectors(State(web): State<Arc<WebState>>) -> Json<Vec<LoginConnector>> {
    Json(
        web.connectors
            .iter()
            .map(|c| LoginConnector {
                name: c.name.clone(),
                login_path: c.login_path.clone(),
            })
            .collect(),
    )
}

/// `GET /web/sso/oidc/:name/login` — start the OIDC flow: mint a single-use state/nonce, redirect.
async fn sso_login(State(web): State<Arc<WebState>>, Path(name): Path<String>) -> Response {
    let Some(conn) = web.oidc.iter().find(|c| c.name == name) else {
        return (StatusCode::NOT_FOUND, "unknown connector").into_response();
    };
    let (state, nonce) = match web.login_state.create(&name).await {
        Ok(pair) => pair,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
    };
    (
        StatusCode::FOUND,
        [(header::LOCATION, conn.login_redirect(&state, &nonce))],
    )
        .into_response()
}

#[derive(Deserialize)]
struct CallbackParams {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
}

/// `GET /web/sso/oidc/:name/callback` — verify state, exchange code, issue a session.
async fn sso_callback(
    State(web): State<Arc<WebState>>,
    Path(name): Path<String>,
    Query(params): Query<CallbackParams>,
) -> Response {
    // Verify + consume the state; it must belong to this connector.
    let (nonce, connector) = match web.login_state.consume(&params.state).await {
        Ok(Some(pair)) => pair,
        _ => return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response(),
    };
    if connector != name {
        return (StatusCode::FORBIDDEN, "state/connector mismatch").into_response();
    }
    let Some(conn) = web.oidc.iter().find(|c| c.name == name) else {
        return (StatusCode::NOT_FOUND, "unknown connector").into_response();
    };
    match conn.handle_callback(&params.code, &nonce).await {
        Ok((username, roles)) => issue_session_redirect(&web, &username, roles).await,
        Err(e) => {
            tracing::debug!("oidc callback failed: {e}");
            (StatusCode::FORBIDDEN, "sso authentication failed").into_response()
        }
    }
}

/// Read a cookie value from the `Cookie` header.
fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let raw = match headers.get(header::COOKIE)?.to_str() {
        Ok(value) => value,
        Err(error) => {
            tracing::debug!(%error, "web cookie header is not valid text");
            return None;
        }
    };
    raw.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k.trim() == name {
            Some(v.trim())
        } else {
            None
        }
    })
}

/// `POST /web/logout` — revoke the current session (best-effort), clear the cookie, return `204`.
async fn logout(State(web): State<Arc<WebState>>, headers: http::HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        match web.sessions.validate(token).await {
            Ok(validated) => {
                if let Err(error) = web.sessions.revoke(&validated.session.id).await {
                    tracing::warn!(%error, "web logout session revocation failed");
                }
            }
            Err(error) => tracing::debug!(%error, "web logout token was not a live session"),
        }
    }
    let cleared = format!("{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cleared)]).into_response()
}

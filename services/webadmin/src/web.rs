//! The unified browser web layer (specs/admin-console-completion; Requirements 1, 4).
//!
//! One Axum app serves the public login/portal routes (always) and, when the admin console is
//! enabled, the console assets + `/admin/v1` API merged in. This replaces the proxy's bespoke
//! single-shot responder. Local login verifies a [`pw_webuser::WebUserStore`] and issues a real
//! session via the auth [`SessionManager`], setting the `pathward_session` cookie the console
//! middleware validates.

use crate::auth::SESSION_COOKIE;
use crate::sso::{LoginStateStore, OidcConnector};
use crate::state::ConnectorInfo;
use axum::extract::{Form, Path, Query, State};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use http::{header, StatusCode};
use pw_identity::Traits;
use pw_websession::SessionManager;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

/// Shared state for the browser web layer (login/portal/SSO).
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

/// Build the unified web app: public login/portal routes, plus the optional console subtree merged
/// in. Security headers are applied to the whole app.
pub fn web_app(web: Arc<WebState>, console: Option<Router>) -> Router {
    let mut app = Router::new()
        .route("/web/login", get(login_page).post(login_submit))
        // POST so the session-revoking logout can't be triggered by link prefetching.
        .route("/web/logout", post(logout))
        .route("/web/sso/oidc/:name/login", get(sso_login))
        .route("/web/sso/oidc/:name/callback", get(sso_callback))
        .route("/web", get(portal))
        .route("/web/", get(portal))
        .with_state(web);
    if let Some(console) = console {
        app = app.merge(console);
    }
    app.layer(axum::middleware::from_fn(crate::security_headers))
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

const LOGIN_PAGE: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>pathwarden — sign in</title>
<style>body{font-family:sans-serif;max-width:22rem;margin:5rem auto}input{width:100%;padding:.5rem;margin:.25rem 0;box-sizing:border-box}button{padding:.5rem 1rem}.err{color:#c00}</style>
</head><body>
<h1>pathwarden</h1>
<form method="post" action="/web/login">
  {ERROR}
  <p><input name="username" placeholder="username" autofocus></p>
  <p><input name="password" type="password" placeholder="password"></p>
  <p><button type="submit">Sign in</button></p>
</form>
{SSO}
</body></html>"#;

fn login_html(error: Option<&str>, connectors: &[ConnectorInfo]) -> String {
    let err = match error {
        Some(e) => format!("<p class=\"err\">{e}</p>"),
        None => String::new(),
    };
    let sso = if connectors.is_empty() {
        String::new()
    } else {
        let links: String = connectors
            .iter()
            .map(|c| format!("<p><a href=\"{}\">Sign in with {}</a></p>", c.login_path, c.name))
            .collect();
        format!("<hr>{links}")
    };
    LOGIN_PAGE.replace("{ERROR}", &err).replace("{SSO}", &sso)
}

async fn login_page(State(web): State<Arc<WebState>>) -> Html<String> {
    Html(login_html(None, &web.connectors))
}

const PORTAL_PAGE: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>pathwarden</title></head><body style="font-family:sans-serif;max-width:32rem;margin:4rem auto">
<h1>pathwarden</h1>
<p><a href="/web/admin">Admin console</a>
 · <form method="post" action="/web/logout" style="display:inline">
   <button type="submit" style="background:none;border:none;color:#06c;cursor:pointer;padding:0">Log out</button>
 </form></p>
</body></html>"#;

async fn portal() -> Html<&'static str> {
    Html(PORTAL_PAGE)
}

/// Build the `Set-Cookie` value for the session token.
fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; Secure; SameSite=Lax; Path=/")
}

/// Verify local credentials and, on success, issue a session and redirect to the console.
async fn login_submit(State(web): State<Arc<WebState>>, Form(form): Form<LoginForm>) -> Response {
    // Throttle failed attempts per username to blunt online guessing.
    if !web.login_rate.check(&form.username) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(login_html(Some("Too many attempts. Try again shortly."), &web.connectors)),
        )
            .into_response();
    }
    let roles = match web.web_users.verify(&form.username, &form.password).await {
        Ok(Some(roles)) => {
            web.login_rate.record_success(&form.username);
            roles
        }
        Ok(None) => {
            web.login_rate.record_failure(&form.username);
            return (
                StatusCode::UNAUTHORIZED,
                Html(login_html(Some("Invalid username or password."), &web.connectors)),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Html(login_html(Some("Login temporarily unavailable."), &web.connectors)),
            )
                .into_response();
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
            StatusCode::FOUND,
            [
                (header::LOCATION, "/web/admin".to_string()),
                (header::SET_COOKIE, session_cookie(&token)),
            ],
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Html(login_html(Some("Could not establish a session."), &web.connectors)),
        )
            .into_response(),
    }
}

/// Issue a session for an authenticated identity and return a 302-to-console response with the
/// session cookie. Shared by local login and SSO callback.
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
            Html(login_html(Some("Could not establish a session."), &web.connectors)),
        )
            .into_response(),
    }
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
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k.trim() == name {
            Some(v.trim())
        } else {
            None
        }
    })
}

/// Revoke the current session (best-effort) and clear the cookie.
async fn logout(State(web): State<Arc<WebState>>, headers: http::HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        if let Ok(validated) = web.sessions.validate(token).await {
            let _ = web.sessions.revoke(&validated.session.id).await;
        }
    }
    let cleared = format!("{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, "/web/login".to_string()),
            (header::SET_COOKIE, cleared),
        ],
    )
        .into_response()
}

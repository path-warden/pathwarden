//! Session resolution, admin-role gating, and CSRF for the admin API (Requirement 1, 16).
//!
//! Every `/admin/v1` request passes through [`require_admin`], which resolves the
//! `pathward_session` cookie to a web session (server-side validated, so logout/locks take effect
//! immediately), requires the `admin` role, and — for state-changing methods — enforces a CSRF
//! double-submit (`X-CSRF-Token` header equal to the non-`HttpOnly` `csrf` cookie). The resolved
//! [`Caller`] is placed in request extensions for handlers.

use crate::state::AdminState;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use http::{Method, StatusCode};
use pw_identity::Identity;
use std::sync::Arc;

/// Cookie carrying the web-session token.
pub const SESSION_COOKIE: &str = "pathward_session";
/// Non-`HttpOnly` cookie carrying the CSRF token (echoed by the SPA in `X-CSRF-Token`).
pub const CSRF_COOKIE: &str = "csrf";
/// Header the SPA sends with the CSRF token on mutating requests.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// The authenticated caller, inserted into request extensions by [`require_admin`].
#[derive(Debug, Clone)]
pub struct Caller {
    pub identity: Identity,
    pub session_id: String,
}

impl Caller {
    pub fn is_admin(&self) -> bool {
        self.identity.roles.iter().any(|r| r == "admin")
    }
}

fn deny(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Extract a cookie value from the `Cookie` header.
fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let raw = match headers.get(http::header::COOKIE)?.to_str() {
        Ok(value) => value,
        Err(error) => {
            tracing::debug!(%error, "admin cookie header is not valid text");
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

/// Whether the HTTP method mutates state and therefore requires a CSRF token.
fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    )
}

/// Axum middleware enforcing session + admin role + CSRF. Registered with `from_fn_with_state`.
pub async fn require_admin(
    State(state): State<Arc<AdminState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let headers = req.headers().clone();

    // 1. Session cookie must be present and resolve to a live web session.
    let token = match cookie(&headers, SESSION_COOKIE) {
        Some(t) => t.to_string(),
        None => return deny(StatusCode::UNAUTHORIZED, "no session"),
    };
    let validated = match state.sessions.validate(&token).await {
        Ok(v) => v,
        Err(_) => return deny(StatusCode::UNAUTHORIZED, "invalid or expired session"),
    };
    let session = validated.session;

    // 2. CSRF double-submit for mutating methods.
    if is_mutating(req.method()) {
        let header_tok = match headers.get(CSRF_HEADER) {
            Some(value) => match value.to_str() {
                Ok(token) => Some(token),
                Err(error) => {
                    tracing::debug!(%error, "CSRF header is not valid text");
                    None
                }
            },
            None => None,
        };
        let cookie_tok = cookie(&headers, CSRF_COOKIE);
        match (header_tok, cookie_tok) {
            (Some(h), Some(c)) if !h.is_empty() && h == c => {}
            _ => return deny(StatusCode::FORBIDDEN, "csrf check failed"),
        }
    }

    // 3. Require the admin role (server-side; the SPA is never the gate).
    let caller = Caller {
        identity: Identity {
            username: session.username.clone(),
            roles: session.roles.clone(),
            traits: session.traits.clone(),
            // Web-console sessions are not a cert step-up path; per-session MFA does not apply here.
            mfa_verified: false,
        },
        session_id: session.id.clone(),
    };
    if !caller.is_admin() {
        return deny(StatusCode::FORBIDDEN, "admin role required");
    }

    req.extensions_mut().insert(caller);
    next.run(req).await
}

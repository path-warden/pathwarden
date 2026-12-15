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
use pw_backend::authority::AdmissionChecks;
use pw_identity::{AuthContext, Identity, TransportContext, BROWSER_BINDING_COOKIE};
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
    pub context: AuthContext,
    pub session_id: String,
    /// Fresh session-policy authority, retained until the handler's conditional publication.
    pub admission: AdmissionChecks,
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
    req: Request,
    next: Next,
) -> Response {
    authenticate(&state.sessions, req, next, true).await
}

pub(crate) async fn require_portal(
    State(state): State<Arc<crate::WebState>>, req: Request, next: Next,
) -> Response {
    authenticate(&state.sessions, req, next, false).await
}

async fn authenticate(
    sessions: &Arc<dyn pw_websession::SessionManager>, mut req: Request, next: Next, admin_only: bool,
) -> Response {
    let headers = req.headers().clone();

    // 1. Session cookie must be present and resolve to a live web session.
    let token = match cookie(&headers, SESSION_COOKIE) {
        Some(t) => t.to_string(),
        None => return deny(StatusCode::UNAUTHORIZED, "no session"),
    };
    let validated = match sessions.validate(&token).await {
        Ok(v) => v,
        Err(_) => return deny(StatusCode::UNAUTHORIZED, "invalid or expired session"),
    };
    let session = validated.session;
    let context = validated.context.clone();
    let transport = match req.extensions().get::<TransportContext>() {
        Some(transport) => transport,
        None => return deny(StatusCode::UNAUTHORIZED, "missing transport context"),
    };
    let nonce = match cookie(&headers, BROWSER_BINDING_COOKIE) {
        Some(nonce) => nonce,
        None => return deny(StatusCode::UNAUTHORIZED, "no browser binding"),
    };
    let browser_binding = match transport.browser_binding(nonce) {
        Ok(binding) => binding,
        Err(_) => return deny(StatusCode::UNAUTHORIZED, "invalid browser binding"),
    };
    if browser_binding != context.source_binding() {
        return deny(
            StatusCode::UNAUTHORIZED,
            "session transport binding mismatch",
        );
    }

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
    // Re-evaluate the session policy at request time. The resulting predicates must survive
    // through the handler's own fresh RBAC proof and conditional publication.
    let admission = match sessions
        .authorize(&context, &context.identity().username)
        .await
    {
        Ok(admission) => admission,
        Err(_) => {
            return deny(
                StatusCode::FORBIDDEN,
                "session authority is no longer valid",
            )
        }
    };
    let caller = Caller {
        identity: context.identity().clone(),
        context,
        session_id: session.id.clone(),
        admission,
    };
    if admin_only && !caller.is_admin() {
        return deny(StatusCode::FORBIDDEN, "admin role required");
    }

    req.extensions_mut().insert(caller);
    let mut response = next.run(req).await;
    if let Some(token) = validated.renewed_token {
        let Ok(cookie) = http::HeaderValue::from_str(&crate::web::session_cookie(&token)) else {
            return deny(StatusCode::INTERNAL_SERVER_ERROR, "invalid session cookie");
        };
        response.headers_mut().append(http::header::SET_COOKIE, cookie);
    }
    response
}

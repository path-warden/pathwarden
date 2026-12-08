//! The admin web console API (`/admin/v1/*`) served on the proxy public ingress (specs/admin-web-ui).
//!
//! A single [`AdminState`] (assembled in `pathward-server`) backs every handler. The router applies
//! the [`require_admin`](auth::require_admin) middleware to all routes, so each endpoint is gated by
//! a live web session + the `admin` role server-side, with CSRF on mutations. Handlers are plain
//! axum functions returning `Result<Json<T>, AdminError>`, making them unit-testable with a mock
//! `AdminState`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod assets;
mod auth;
pub mod downstream;
mod error;
mod handlers;
mod health;
mod sso;
mod state;
#[cfg(test)]
mod tests;
mod web;

pub use assets::{console_router, CONSOLE_PREFIX};
// `console_app` is defined below and re-exported implicitly as a crate item.

pub use auth::{Caller, CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE};
pub use error::{AdminError, AdminResult};
pub use handlers::AdminMetricsSource;
pub use health::{BackendHealth, HealthReport, HealthSource};
pub use sso::OidcProviderFactory;
pub use state::AdminState;
pub use web::{web_app, WebState};

use axum::extract::Request;
use axum::middleware::{from_fn, from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use axum::Router;
use http::HeaderValue;
use pw_audit::AuditEvent;
use std::sync::Arc;

/// Build the admin API router. Every route is behind the admin-session middleware.
pub fn router(state: Arc<AdminState>) -> Router {
    Router::new()
        .route("/admin/v1/session", get(handlers::session))
        .route("/admin/v1/logout", post(handlers::logout))
        .route("/admin/v1/overview", get(handlers::overview))
        .route(
            "/admin/v1/identity-security/:tenant/:integration",
            get(handlers::telemetry::view).post(handlers::telemetry::change),
        )
        .route(
            "/admin/v1/okta/:tenant/:id",
            get(handlers::okta_status).post(handlers::okta_enroll),
        )
        .route("/admin/v1/okta/:tenant/:id/governance/policy", post(handlers::okta_policy))
        .route("/admin/v1/okta/:tenant/:id/lifecycle", post(handlers::okta_lifecycle))
        .route("/admin/v1/okta/:tenant/:id/governance/writes", post(handlers::okta_governance_writes))
        .route("/admin/v1/okta/:tenant/:id/candidate", put(handlers::okta_draft))
        .route("/admin/v1/okta/:tenant/:id/publish", post(handlers::okta_publish))
        .route("/admin/v1/okta/:tenant/:id/publish/step-up", post(handlers::okta_publish_begin))
        .route("/admin/v1/okta/:tenant/:id/publish/finish", post(handlers::okta_publish_finish))
        .route("/admin/v1/okta/:tenant/:id/rollback", post(handlers::okta_rollback))
        .route("/admin/v1/okta/:tenant/:id/default", post(handlers::okta_default))
        .route("/admin/v1/okta/:tenant/:id/candidate/test", post(handlers::okta_test_begin))
        .route("/admin/v1/okta/:tenant/:id/candidate/result", post(handlers::okta_test_finish))
        .route("/admin/v1/okta/candidate/claim", post(handlers::okta_test_claim))
        .route(
            "/admin/v1/resources/summary",
            get(handlers::resources_summary),
        )
        .route(
            "/admin/v1/relays",
            get(handlers::relays).post(handlers::create_relay),
        )
        .route("/admin/v1/relays/defs", get(handlers::list_relay_defs))
        .route(
            "/admin/v1/connector_agents",
            get(handlers::connector_agents),
        )
        .route("/admin/v1/hosts", get(handlers::hosts))
        .route(
            "/admin/v1/pathways",
            get(handlers::list_pathways).post(handlers::create_pathway),
        )
        .route(
            "/admin/v1/pathways/backends",
            get(handlers::pathway_backends),
        )
        .route("/admin/v1/pathways/:id", get(handlers::get_pathway))
        .route(
            "/admin/v1/pathways/:id",
            delete(handlers::terminate_pathway),
        )
        .route(
            "/admin/v1/pathways/:id/force-hide",
            post(handlers::force_hide_pathway),
        )
        .route(
            "/admin/v1/pathways/cleanup",
            get(handlers::cleanup_status_all),
        )
        .route("/admin/v1/pathways/unowned", get(handlers::unowned_pathways))
        .route(
            "/admin/v1/pathways/:id/cleanup",
            get(handlers::cleanup_status).post(handlers::retry_cleanup),
        )
        .route("/admin/v1/connectors", get(handlers::connectors))
        .route("/admin/v1/connectors/health", get(handlers::candidate::health))
        .route("/admin/v1/connectors/:name/manage", post(handlers::candidate::manage))
        .route("/admin/v1/connectors/:name/candidate/test", post(handlers::candidate::begin))
        .route("/admin/v1/connectors/:name/candidate/result", post(handlers::candidate::finish))
        .route("/admin/v1/connectors/candidate/claim", post(handlers::candidate::claim))
        .route(
            "/admin/v1/connectors/:name/diagnose",
            post(handlers::diagnose_connector),
        )
        .route("/admin/v1/roles", get(handlers::list_roles))
        .route("/admin/v1/roles", post(handlers::create_role))
        .route("/admin/v1/roles/:name", get(handlers::get_role))
        .route("/admin/v1/roles/:name", put(handlers::update_role))
        .route("/admin/v1/roles/:name", delete(handlers::delete_role))
        .route("/admin/v1/users", get(handlers::list_users))
        .route("/admin/v1/federated-aliases", get(handlers::list_federated_aliases))
        .route("/admin/v1/federated-aliases/rebind", post(handlers::rebind_federated_alias))
        .route("/admin/v1/users", post(handlers::create_user))
        .route("/admin/v1/users/:name", delete(handlers::delete_user))
        .route("/admin/v1/groups", get(handlers::list_groups))
        .route("/admin/v1/groups", post(handlers::create_group))
        .route("/admin/v1/groups/:name", delete(handlers::delete_group))
        .route(
            "/admin/v1/groups/:name/binding",
            put(handlers::put_group_binding),
        )
        .route("/admin/v1/webusers", get(handlers::list_webusers))
        .route("/admin/v1/webusers", post(handlers::create_webuser))
        .route("/admin/v1/webusers/:name", put(handlers::update_webuser))
        .route("/admin/v1/webusers/:name", delete(handlers::delete_webuser))
        .route("/admin/v1/config", get(handlers::get_config))
        .route("/admin/v1/config", put(handlers::put_config))
        .route("/admin/v1/metrics", get(handlers::metrics))
        .route("/admin/v1/audit", get(handlers::audit_search))
        // Session recordings (specs/session-recording; REQ-024, REQ-027, REQ-028).
        .route("/admin/v1/recordings", get(handlers::list_recordings))
        .route("/admin/v1/recordings/:id", get(handlers::get_recording))
        .route(
            "/admin/v1/recordings/:id/stream",
            get(handlers::stream_recording),
        )
        .route(
            "/admin/v1/recordings/:id/export",
            get(handlers::export_recording),
        )
        .route("/admin/v1/locks", get(handlers::list_locks))
        .route("/admin/v1/locks", post(handlers::create_lock))
        .route("/admin/v1/locks/:target", delete(handlers::delete_lock))
        // Trusted clusters (federation) (specs/trusted-clusters; Requirement 10).
        .route(
            "/admin/v1/federation/remote_clusters",
            get(handlers::federation_remote_clusters),
        )
        .route(
            "/admin/v1/federation/remote_clusters/:name",
            delete(handlers::federation_delete_remote),
        )
        .route(
            "/admin/v1/federation/trusted",
            get(handlers::federation_trusted_clusters),
        )
        .route(
            "/admin/v1/federation/trusted/:name",
            delete(handlers::federation_delete_trusted),
        )
        .route(
            "/admin/v1/federation/tokens",
            post(handlers::federation_mint_token),
        )
        .layer(from_fn_with_state(state.clone(), auth::require_admin))
        .with_state(state)
}

/// The full console application: the `/admin/v1` API, the embedded SPA assets under
/// [`CONSOLE_PREFIX`], and browser-hardening response headers (Requirement 15, 16.5). This is what
/// the proxy ingress serves; the static SPA shell is public (it carries no cluster data), while every
/// `/admin/v1` route stays behind the admin-session middleware.
pub fn console_app(state: Arc<AdminState>) -> Router {
    router(state)
        .merge(console_router())
        .layer(from_fn(security_headers))
}

/// Apply single-origin hardening headers to every web response.
///
/// CSP is content-aware (specs/shadcn-console-ui §5): the SvelteKit SPA documents carry their own
/// hash-based CSP in a build-time `<meta>` (scripts hash-pinned, no `'unsafe-inline'` for scripts),
/// so we must NOT also send a `content-security-policy` *header* on SPA documents/assets — a header
/// `script-src 'self'` would not include the inline-bootstrap hash and would break the app. The
/// JSON `/admin/v1` API carries no HTML/scripts, so it keeps the strict header. `X-Frame-Options:
/// DENY` is sent on everything (meta CSP cannot express `frame-ancestors`).
async fn security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/admin/v1");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if is_api {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
        );
    }
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.entry("referrer-policy").or_insert(HeaderValue::from_static("same-origin"));
    resp
}

/// Emit a mandatory audit event tagged with the acting admin.
///
/// Security mutations must not report success when durable audit acceptance fails.
pub(crate) async fn audit(
    state: &AdminState,
    event: AuditEvent,
    actor: &str,
) -> Result<(), pw_errs::Error> {
    state
        .audit
        .emit(event.with("actor", actor))
        .await
        .map(|_| ())
}

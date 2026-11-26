//! The unified browser web layer (specs/admin-console-completion + specs/shadcn-console-ui).
//!
//! One Axum app serves the SPA assets (login/portal/console) under `/web` and the auth actions the
//! SPA calls. Local login is a client `fetch` (the SvelteKit static SPA has no SSR form actions):
//! `POST /web/login` verifies a [`pw_webuser::WebUserStore`], issues a real session via the auth
//! [`SessionManager`], sets the `pathward_session` cookie, and returns `204`. SSO is unchanged
//! (server-side redirects). The security model (rate limiting, CSRF, session issuance) is identical
//! to the previous server-rendered flow; only the request/response encoding changed.

use crate::SESSION_COOKIE;
use axum::body::Body;
use axum::extract::{Extension, Form, Json, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use http::{header, StatusCode};
use pw_identity::{Identity, Traits, TransportContext, BROWSER_BINDING_COOKIE};
use pw_websession::{device_login::DeviceLoginStore, CompletedLogin, SessionManager};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

#[path = "logout_flow.rs"]
mod logout_flow;

/// Shared state for the browser web layer (login/SSO).
pub struct WebState {
    pub backend: Arc<dyn pw_backend::Backend>,
    pub sessions: Arc<dyn SessionManager>,
    pub web_users: Arc<pw_webuser::WebUserStore>,
    pub device_logins: Arc<DeviceLoginStore>,
    /// Atomically published SSO providers and secret-free connector summaries.
    pub providers: Arc<pw_sso::registry::ProviderRegistry>,
    /// Authoritative local role catalog used to reject stale connector mappings.
    pub roles: Arc<dyn pw_rbac::RoleStore>,
    pub audit: Arc<dyn pw_audit::Log>,
    pub metrics: Arc<pw_metrics::Metrics>,
    /// Single-use, hashed SSO login transaction store.
    pub login_transactions: Arc<pw_sso::transaction::LoginTransactionStore>,
    /// Throttles failed local logins (keyed by username) to blunt online password guessing. The
    /// counter resets on success, so a correct login is never blocked.
    pub login_rate: Arc<pw_join::RateLimiter>,
    pub cluster: String,
    pub login_ttl: Duration,
    /// Validated cluster preference and identifier routes. This is immutable for a process lifetime;
    /// transactions therefore remain bound to the selected connector revision.
    pub routing: Arc<pw_config::SsoRoutingConfig>,
    /// Outbound SAML trust is enrolled separately from inbound login providers.
    pub downstream: crate::downstream::Installations,
}
/// Legacy connectors remain transaction-bound. A reviewed connector TTL opts in
/// to a longer authority, still clamped by local and signed upstream caps.
fn credential_authority_deadline_at(
    now: std::time::SystemTime,
    web_ttl: Duration,
    transaction_until: std::time::SystemTime,
    connector_ttl_secs: Option<u64>,
    upstream_until_unix: Option<u64>,
) -> std::time::SystemTime {
    use std::time::UNIX_EPOCH;
    let mut until = match connector_ttl_secs {
        Some(seconds) => now
            .checked_add(Duration::from_secs(seconds).min(web_ttl))
            .unwrap_or(UNIX_EPOCH),
        None => transaction_until,
    };
    if let Some(seconds) = upstream_until_unix {
        until = until.min(UNIX_EPOCH.checked_add(Duration::from_secs(seconds)).unwrap_or(UNIX_EPOCH));
    }
    until
}

fn credential_authority_deadline(
    web: &WebState,
    transaction_until: std::time::SystemTime,
    connector_ttl_secs: Option<u64>,
    upstream_until_unix: Option<u64>,
) -> std::time::SystemTime {
    credential_authority_deadline_at(
        std::time::SystemTime::now(),
        web.login_ttl,
        transaction_until,
        connector_ttl_secs,
        upstream_until_unix,
    )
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
    let transactions = web.login_transactions.clone();
    let portal = Router::new()
        .route("/web/api/session", get(crate::handlers::session))
        .route("/web/api/actions", post(action_start))
        .route("/web/api/actions/:id", get(action_status))
        .route("/web/api/actions/:id/authenticate", post(action_flow::begin))
        .route("/web/api/actions/provider-return", post(action_flow::finish))
        .route("/web/api/actions/:id/deny", post(action_deny))
        .route("/web/api/actions/:id/cancel", post(action_cancel))
        .route("/web/api/okta/:tenant/:id/governance/:action", post(governance))
        .layer(axum::middleware::from_fn_with_state(web.clone(), crate::auth::require_portal));
    let app = Router::new()
        .route("/web/auth/login", post(login_submit))
        .route("/web/auth/connectors", get(connectors))
        // POST so the session-revoking logout can't be triggered by link prefetching.
        .route("/web/auth/logout", post(logout))
        .route("/web/auth/logout/return", get(logout_flow::oidc))
        .route("/web/sso/:name/logout", get(logout_flow::saml))
        .route("/web/auth/route", post(route_connector_post))
        .route("/web/auth/default/login", get(default_login))
        .route("/web/auth/candidate-result.js", get(|| async {
            ([(header::CONTENT_TYPE, "application/javascript")], include_str!("candidate-result.js"))
        }))
        .route("/web/sso/:name/login", get(sso_login))
        .route(
            "/web/sso/:name/callback",
            get(sso_callback_get).post(sso_callback_post),
        )
        .route("/web/sso/:name/landing", get(sso_landing))
        .merge(portal)
        .merge(crate::downstream::router(web.clone()))
        .with_state(web);
    // `console` (Some) already bundles the asset router; when it is None, mount the assets directly so
    // the SPA (login included) is always reachable.
    let app = match console {
        Some(console) => app.merge(console.layer(Extension(transactions))),
        None => app.merge(crate::console_router()),
    };
    app.layer(axum::middleware::from_fn(crate::security_headers))
}

async fn governance(
    State(s): State<Arc<WebState>>, Extension(caller): Extension<crate::Caller>,
    Path((tenant,id,action)): Path<(String,String,String)>, Json(input): Json<pw_adminops::okta::governance::Command>,
) -> crate::AdminResult<Json<serde_json::Value>> {
    use pw_adminops::okta;
    if !matches!(action.as_str(),"portal"|"review") {return Err(pw_errs::Error::not_found("unknown portal action").into());}
    let authority=okta::OktaAuthority::from_request(s.backend.clone(),caller.identity,s.roles.clone(),caller.admission)?;
    let ctx = okta::governance::Governance::new(
        &s.backend,
        &s.audit,
        &authority,
        okta::RevisionTarget {
            cluster: &s.cluster,
            tenant: &tenant,
            integration_id: &id,
            expected_revision: input.expected_revision,
        },
    );
    Ok(Json(okta::governance::command(&ctx,&action,input.command).await?))
}

#[path = "action_flow.rs"]
mod action_flow;
#[derive(Deserialize)]
struct ActionStartInput {
    target_digest: String,
    action_digest: String,
    algorithm: String,
    context: String,
    requester_key: String,
    kind: pw_adminops::actions::Kind,
    ttl_secs: u64,
}

fn action_operation_id(caller: &crate::Caller, context: &str, headers: &http::HeaderMap) -> Option<String> {
    let key = headers.get("idempotency-key")?.to_str().ok()?;
    if key.is_empty() || key.len() > 128 {
        return None;
    }
    Some(crate::handlers::operation_id_for(headers, &caller.identity.username, context))
}


async fn action_start(State(web): State<Arc<WebState>>, Extension(caller): Extension<crate::Caller>, headers: http::HeaderMap, Json(input): Json<ActionStartInput>) -> Response {
    let operation_id = action_operation_id(&caller, &input.context, &headers);
    let connector = caller.context.connector_id();
    let Some(revision) = web.providers.snapshot().revision(connector) else {
        return err(StatusCode::FORBIDDEN, "approval provider is not active");
    };
    let policy_revision = match web.roles.authority(&caller.identity.roles).await.and_then(|authority| authority.policy_digest()) {
        Ok(digest) => hex::encode(digest),
        Err(_) => return err(StatusCode::FORBIDDEN, "current role policy unavailable"),
    };
    let request = pw_adminops::actions::Request {
        principal: caller.identity.username.clone(),
        subject_binding: match action_flow::subject(&caller) {
            Ok(subject) => subject.to_owned(),
            Err(_) => return err(StatusCode::FORBIDDEN, "verified federated subject required"),
        },
        session_id: caller.session_id,
        operation_id,
        target_digest: input.target_digest,
        action_digest: input.action_digest,
        policy_revision,
        algorithm: input.algorithm,
        context: input.context,
        requester_key: input.requester_key,
        connector: connector.to_owned(),
        connector_revision: revision.to_string(),
        kind: input.kind,
        ttl_secs: input.ttl_secs,
    };
    match pw_adminops::actions::start(&web.backend, request).await {
        Ok(challenge) => Json(challenge).into_response(),
        Err(error) => err(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}

async fn action_status(State(web): State<Arc<WebState>>, Extension(caller): Extension<crate::Caller>, Path(id): Path<String>) -> Response {
    match pw_adminops::actions::pending(&web.backend, &id).await {
        Ok(p) if caller.identity.username == p.principal
            && caller.session_id == p.session_id
            && caller.context.connector_id() == p.connector
            && caller.context.federated_subject_binding() == Some(p.subject_binding.as_str()) =>
        {
            ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({
                "status": p.status, "kind": p.kind, "target_digest": p.target_digest,
                "action_digest": p.action_digest, "expires_at_unix": p.expires_at_unix,
            }))).into_response()
        }
        _ => err(StatusCode::NOT_FOUND, "unknown action"),
    }
}


async fn action_deny(State(web): State<Arc<WebState>>, Extension(caller): Extension<crate::Caller>, Path(id): Path<String>) -> Response {
    action_reject(web, id, pw_adminops::actions::Status::Denied, caller).await
}

async fn action_cancel(State(web): State<Arc<WebState>>, Extension(caller): Extension<crate::Caller>, Path(id): Path<String>) -> Response {
    action_reject(web, id, pw_adminops::actions::Status::Cancelled, caller).await
}

async fn action_reject(web: Arc<WebState>, id: String, status: pw_adminops::actions::Status, caller: crate::Caller) -> Response {
    let subject = match caller.context.federated_subject_binding() {
        Some(subject) => subject,
        None => return err(StatusCode::FORBIDDEN, "verified federated subject required"),
    };
    match pw_adminops::actions::reject(&web.backend, &id, status, &caller.identity.username, subject, &caller.session_id).await {
        Ok(()) => Json(serde_json::json!({"status": status})).into_response(),
        Err(error) => err(StatusCode::FORBIDDEN, &error.to_string()),
    }
}


#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub login_token_id: Option<String>,
}

/// Build the `Set-Cookie` value for the session token.
pub(super) fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; Secure; SameSite=Lax; Path=/")
}

fn browser_binding_cookie(nonce: &str) -> String {
    format!("{BROWSER_BINDING_COOKIE}={nonce}; HttpOnly; Secure; SameSite=Lax; Path=/")
}

// Each pending flow needs its own host-only cookie: beginning an SSO flow
// must neither replace the authenticated session binding nor cancel another tab.
fn flow_cookie_name(state: &str) -> Option<String> {
    (state.len() == 32 && state.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("__Host-pathward_flow_{state}"))
}

fn flow_cookie(name: &str, nonce: &str, ttl: u64) -> String {
    format!("{name}={nonce}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={ttl}")
}

fn fresh_browser_nonce() -> Result<String, ()> {
    let mut bytes = [0_u8; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| ())?;
    Ok(hex::encode(bytes))
}

/// A small JSON error body for the SPA to surface inline.
fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// `POST /web/login` — verify local credentials (JSON) and, on success, issue a session and return
/// `204` with the session cookie. Failure returns `401`/`429`/`503` with a JSON `{error}`.
async fn login_submit(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    headers: HeaderMap,
    Json(form): Json<LoginForm>,
) -> Response {
    if !web.login_rate.check(&form.username) {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again shortly.",
        );
    }
    let authority = match web
        .web_users
        .verify_authority(&form.username, &form.password)
        .await
    {
        Ok(Some(authority)) => {
            web.login_rate.record_success(&form.username);
            authority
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
    let browser_nonce = match fresh_browser_nonce() {
        Ok(nonce) => nonce,
        Err(()) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not establish a session.",
            )
        }
    };
    let source_binding = match transport.browser_binding(&browser_nonce) {
        Ok(binding) => binding,
        Err(_) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not establish a session.",
            )
        }
    };
    let mut traits = Traits::new();
    let (login_token_check, login_return_uri) = match form.login_token_id.as_deref() {
        Some(token) => {
            let check = match web.device_logins.pending_guard_for(token, "local", None).await {
                Ok(check) => check,
                Err(_) => return err(StatusCode::FORBIDDEN, "invalid or expired login token"),
            };
            let return_uri = match web.device_logins.return_uri(token).await {
                Ok(value) => value,
                Err(_) => return err(StatusCode::FORBIDDEN, "invalid or expired login token"),
            };
            (Some(check), return_uri)
        }
        None => (None, None),
    };
    traits.insert("username".to_string(), vec![form.username.clone()]);
    let operation_id = crate::handlers::operation_id_for(&headers, &form.username, "session.issue");
    let login = CompletedLogin {
        identity: Identity {
            username: authority.user.username.clone(),
            roles: authority.user.roles.clone(),
            traits,
            mfa_verified: false,
        },
        connector_id: "local".to_string(),
        connector_revision: None,
        authentication_methods: vec!["password".to_string()],
        oidc_subject_binding: None,
        saml_subject_binding: None,
        saml_logout: None,
        source_binding,
        source_ip: transport.source_ip(),
        credential_expires_at: std::time::SystemTime::now()
            .checked_add(web.login_ttl)
            .unwrap_or(std::time::SystemTime::now()),
        flow_id: operation_id.clone(),
        login_token_id: form.login_token_id,
        checks: {
            let mut checks = vec![authority.check];
            if let Some(check) = login_token_check {
                checks.push(check);
            }
            checks
        },
    };
    let context = match web.sessions.complete_login(&operation_id, login).await {
        Ok(context) => context,
        Err(_) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not establish a session.",
            )
        }
    };
    match web.sessions.issue(&operation_id, &context).await {
        Ok((token, _session)) => {
            let mut response = match login_return_uri.as_deref() {
                Some(uri) => (
                    StatusCode::SEE_OTHER,
                    [(header::LOCATION, uri.to_string())],
                )
                    .into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            };
            let headers = response.headers_mut();
            headers.append(
                header::SET_COOKIE,
                HeaderValue::from_str(&session_cookie(&token))
                    .unwrap_or_else(|_| HeaderValue::from_static("")),
            );
            headers.append(
                header::SET_COOKIE,
                HeaderValue::from_str(&browser_binding_cookie(&browser_nonce))
                    .unwrap_or_else(|_| HeaderValue::from_static("")),
            );
            response
        }
        Err(_) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not establish a session.",
        ),
    }
}

/// Issue a session for an authenticated SSO identity and return a 302-to-console response with the
/// session cookie. Used by the SSO callback (a full-page redirect flow).
async fn issue_session_redirect(
    web: &WebState,
    operation_id: &str,
    login: CompletedLogin,
    browser_nonce: &str,
    return_uri: Option<String>,
) -> Response {
    let context = match web.sessions.complete_login(operation_id, login).await {
        Ok(context) => context,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not establish a session.",
            )
                .into_response()
        }
    };
    match web.sessions.issue(operation_id, &context).await {
        Ok((token, _session)) => {
            let has_return_uri = return_uri.is_some();
            let mut response = match return_uri {
                Some(uri) => (StatusCode::SEE_OTHER, [(header::LOCATION, uri)]).into_response(),
                None => (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/web/admin".to_string())],
                )
                    .into_response(),
            };
            if has_return_uri {
                response.headers_mut().insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
            }
            for cookie in [
                session_cookie(&token),
                browser_binding_cookie(browser_nonce),
            ] {
                if let Ok(value) = HeaderValue::from_str(&cookie) {
                    response.headers_mut().append(header::SET_COOKIE, value);
                }
            }
            response
        }
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not establish a session.",
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct RouteQuery {
    #[serde(default)]
    hint: Option<String>,
}

#[derive(Serialize)]
struct RouteResult {
    preference: pw_config::SsoPreference,
    connector: Option<String>,
    label: Option<String>,
}


async fn route_connector_post(
    State(web): State<Arc<WebState>>,
    Json(query): Json<RouteQuery>,
) -> Response {
    let snapshot = web.providers.snapshot();
    let route = query.hint.as_deref().and_then(|hint| web.routing.route(hint));
    let available = route.filter(|rule| snapshot.revision(&rule.connector).is_some());
    let mut preference = web.routing.preference;
    if available.is_none() && preference == pw_config::SsoPreference::NamedDefault {
        // Do not send a known-but-offline route to a different organization's IdP.
        // Without a healthy default, leave the chooser and local recovery available.
        let default = if route.is_none() {
            pw_adminops::okta::login_default(&web.backend, &web.audit, &web.cluster).await.ok().flatten()
        } else { None };
        if !default.is_some_and(|(name, revision)| snapshot.revision(&name) == Some(revision)) {
            preference = pw_config::SsoPreference::Chooser;
        }
    }
    Json(RouteResult {
        preference,
        connector: available.map(|rule| rule.connector.clone()),
        label: available.and_then(|rule| rule.label.clone()),
    }).into_response()
}
#[derive(Serialize)]
struct LoginConnector {
    name: String,
    login_path: String,
    default: bool,
    label: Option<String>,
    /// Visible lifetime authority preview; absent means callback transaction-bound.
    credential_ttl_secs: Option<u64>,
    cap_by_evidence_expiry: bool,
}
async fn connectors(State(web): State<Arc<WebState>>) -> Response {
    let default = if matches!(web.routing.preference, pw_config::SsoPreference::NamedDefault) {
        match pw_adminops::okta::login_default(&web.backend, &web.audit, &web.cluster).await {
            Ok(value) => value,
            Err(_) => return err(StatusCode::SERVICE_UNAVAILABLE, "Default SSO unavailable."),
        }
    } else {
        None
    };
    let summaries = web.providers.snapshot().summaries();
    let mut result = Vec::with_capacity(summaries.len());
    for connector in summaries {
        let selected = matches!(web.routing.preference, pw_config::SsoPreference::NamedDefault)
            && default.as_ref().is_some_and(|(name, revision)| {
                *name == connector.name && *revision == connector.revision
            });
        let label = web
            .routing
            .rules
            .iter()
            .find(|rule| rule.connector == connector.name)
            .and_then(|rule| rule.label.clone());
        result.push(LoginConnector {
            login_path: if selected {
                "/web/auth/default/login".into()
            } else {
                format!("/web/sso/{}/login", connector.name)
            },
            label,
            name: connector.name,
            default: selected,
            credential_ttl_secs: connector.credential_ttl_secs,
            cap_by_evidence_expiry: connector.cap_by_evidence_expiry,
        });
    }
    if matches!(web.routing.preference, pw_config::SsoPreference::NamedDefault)
        && default.is_some()
        && !result.iter().any(|entry| entry.default) {
        return err(StatusCode::SERVICE_UNAVAILABLE, "Default SSO unavailable.");
    }
    result.sort_unstable_by(|a, b| b.default.cmp(&a.default).then_with(|| a.name.cmp(&b.name)));
    Json(result).into_response()
}

#[derive(Deserialize, Default)]
struct SsoStartQuery {
    #[serde(default)]
    login_token_id: Option<String>,
    #[serde(default, alias = "callback")]
    callback_uri: Option<String>,
    #[serde(default, alias = "return_uri")]
    return_to: Option<String>,
}

async fn default_login(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    Query(query): Query<SsoStartQuery>,
) -> Response {
    if !matches!(web.routing.preference, pw_config::SsoPreference::NamedDefault) {
        return err(StatusCode::NOT_FOUND, "No default SSO connector.");
    }
    match pw_adminops::okta::login_default(&web.backend, &web.audit, &web.cluster).await {
        Ok(Some((name, revision))) => start_sso(&web, transport, name, Some(revision), query).await,
        Ok(None) => err(StatusCode::NOT_FOUND, "No default SSO connector."),
        Err(_) => err(StatusCode::SERVICE_UNAVAILABLE, "Default SSO unavailable."),
    }
}
fn verified_console_return(value: Option<&str>) -> Option<String> {
    let route = value?;
    if route.contains('%')
        || route.contains('?')
        || route.contains('#')
        || !route.starts_with('/')
        || route.starts_with("//")
    {
        return None;
    }
    matches!(
        route,
        "/web/admin"
            | "/web/admin/connectors"
            | "/web/admin/okta"
            | "/web/admin/roles"
            | "/web/admin/relays"
            | "/web/admin/config"
            | "/web/admin/locks"
            | "/web/admin/users"
            | "/web/admin/webusers"
            | "/web/admin/recordings"
            | "/web/admin/remote-clusters"
            | "/web/admin/trusted-clusters"
            | "/web/admin/connector-agents"
            | "/web/admin/pathways"
            | "/web/admin/hosts"
            | "/web/admin/resources"
            | "/web/admin/audit"
    )
    .then(|| route.to_string())
}

async fn sso_login(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    Path(name): Path<String>,
    Query(query): Query<SsoStartQuery>,
) -> Response {
    start_sso(&web, transport, name, None, query).await
}

async fn start_sso(
    web: &WebState,
    transport: TransportContext,
    name: String,
    required_revision: Option<u64>,
    query: SsoStartQuery,
) -> Response {
    let snapshot = web.providers.snapshot();
    let Some(summary) = snapshot
        .summaries()
        .into_iter()
        .find(|item| item.name == name && required_revision.is_none_or(|r| r == item.revision))
    else {
        return (StatusCode::NOT_FOUND, "unknown connector").into_response();
    };
    let redirect_target = verified_console_return(query.return_to.as_deref());
    if query.return_to.is_some() && redirect_target.is_none() {
        return (StatusCode::BAD_REQUEST, "invalid console return route").into_response();
    };
    let browser_nonce = match fresh_browser_nonce() {
        Ok(nonce) => nonce,
        Err(()) => return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
    };
    let source_binding = match transport.browser_binding(&browser_nonce) {
        Ok(binding) => binding,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
    };
    let protocol = match summary.kind {
        pw_sso::resource::SsoConnectorKind::Oidc | pw_sso::resource::SsoConnectorKind::OktaOidc => {
            pw_sso::transaction::LoginProtocol::Oidc
        }
        pw_sso::resource::SsoConnectorKind::Github => pw_sso::transaction::LoginProtocol::Github,
        pw_sso::resource::SsoConnectorKind::Saml => pw_sso::transaction::LoginProtocol::Saml,
    };
    let provider = match web
        .providers
        .provider_authority(&name, summary.revision)
        .await
    {
        Ok(authority) => authority.provider,
        Err(_) => return (StatusCode::NOT_FOUND, "unknown connector").into_response(),
    };
    if !provider.validate_callback_uri(query.callback_uri.as_deref()) {
        return (StatusCode::FORBIDDEN, "unregistered callback").into_response();
    }
    let selected_callback = match provider.select_callback_uri(query.callback_uri.as_deref()) {
        Ok(value) => value,
        Err(_) => return (StatusCode::FORBIDDEN, "unregistered callback").into_response(),
    };
    let transaction = match web
        .login_transactions
        .create(pw_sso::transaction::NewLoginTransaction {
            purpose: pw_sso::transaction::TransactionPurpose::Login,
            tester: None,
            connector: name.clone(),
            login_token_id: query.login_token_id,
            revision: summary.revision,
            protocol,
            redirect_target,
            requested_auth_context: pw_sso::transaction::RequestedAuthContext::default(),
            source_binding,
        })
        .await
    {
        Ok(transaction) => transaction,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
    };
    if let Some(callback) = selected_callback.as_ref() {
        if web.login_transactions.attach_callback_uri(&transaction.state, callback.clone()).await.is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response();
        }
    }
    let Some(cookie_name) = flow_cookie_name(&transaction.state) else {
        return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response();
    };
    let saml_state =
        (protocol == pw_sso::transaction::LoginProtocol::Saml).then(|| transaction.state.clone());
    match provider
        .begin(pw_sso::registry::BeginLogin {
            state: transaction.state,
            nonce: transaction.nonce,
            pkce_verifier: transaction.pkce_verifier,
            return_to: selected_callback,
        })
        .await
    {
        Ok(start) => {
            match (saml_state, start.saml_request) {
                (Some(state), Some(request)) => {
                    if web
                        .login_transactions
                        .attach_saml_request(&state, request)
                        .await
                        .is_err()
                    {
                        return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable")
                            .into_response();
                    }
                }
                (None, None) => {}
                _ => return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
            }
            let mut response = if let Some(form) = start.saml_post {
                let escape = |value: &str| {
                    value
                        .replace('&', "&amp;")
                        .replace('"', "&quot;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                };
                let fields = form
                    .fields
                    .iter()
                    .map(|(name, value)| {
                        format!(
                            "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                            escape(name),
                            escape(value)
                        )
                    })
                    .collect::<String>();
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    format!(
                        "<!doctype html><form method=\"post\" action=\"{}\">{}{}</form><script>document.forms[0].submit()</script>",
                        escape(&form.action),
                        fields,
                        "<noscript><button type=\"submit\">Continue</button></noscript>"
                    ),
                )
                    .into_response()
            } else {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, start.redirect.to_string())],
                )
                    .into_response()
            };
            if let Ok(value) = HeaderValue::from_str(&flow_cookie(
                &cookie_name,
                &browser_nonce,
                web.login_transactions.ttl().as_secs(),
            )) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            if let Some(state_cookie) = start.state_cookie {
                if let Ok(value) = HeaderValue::from_str(&state_cookie) {
                    response.headers_mut().append(header::SET_COOKIE, value);
                }
            }
            response
        }
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
    }
}

#[derive(Deserialize)]
struct CallbackParams {
    #[serde(default, alias = "SAMLResponse")]
    code: String,
    #[serde(default, alias = "RelayState")]
    state: String,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct LandingQuery {
    handle: String,
}

async fn sso_landing(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<LandingQuery>,
) -> Response {
    let state = match web.login_transactions.staged_state(&query.handle).await {
        Ok(value) => value,
        Err(_) => {
            return (StatusCode::FORBIDDEN, "invalid or expired login result").into_response()
        }
    };
    let Some(cookie_name) = flow_cookie_name(&state) else {
        return (StatusCode::FORBIDDEN, "invalid or expired login result").into_response();
    };
    let flow_nonce = match cookie(&headers, &cookie_name) {
        Some(value) => value,
        None => return (StatusCode::FORBIDDEN, "invalid or expired login result").into_response(),
    };
    let source_binding = match transport.browser_binding(flow_nonce) {
        Ok(binding) => binding,
        Err(_) => {
            return (StatusCode::FORBIDDEN, "invalid or expired login result").into_response()
        }
    };
    let staged = match web
        .login_transactions
        .take_staged_saml(&query.handle, &source_binding)
        .await
    {
        Ok(value) => value,
        Err(_) => {
            return (StatusCode::FORBIDDEN, "invalid or expired login result").into_response()
        }
    };
    if staged.state != state || staged.source_binding != source_binding {
        return (StatusCode::FORBIDDEN, "invalid or expired login result").into_response();
    }
    let Some(summary) = web
        .providers
        .snapshot()
        .summaries()
        .into_iter()
        .find(|item| {
            item.name == name && item.revision == staged.revision && staged.connector == name
        })
    else {
        return (
            StatusCode::FORBIDDEN,
            "connector revision is no longer active",
        )
            .into_response();
    };
    let authority = match web
        .providers
        .provider_authority(&name, summary.revision)
        .await
    {
        Ok(authority) => authority,
        Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                "connector revision is no longer active",
            )
                .into_response()
        }
    };
    let staged_upstream_until = staged.authentication.auth_context.authority_until_unix;
    let mut response = release_federated_login(
        &web,
        &headers,
        &transport,
        flow_nonce,
        authority.checks,
        VerifiedFlow {
            authentication: staged.authentication,
            source_binding,
            device: staged.login_token_id,
            return_target: staged.redirect_target,
            // only governs callback delivery; it must not shorten the reviewed
            // connector authority granted by the web layer.
            authority_until: credential_authority_deadline(
                &web,
                std::time::UNIX_EPOCH
                    .checked_add(Duration::from_secs(staged.expires_at_unix))
                    .unwrap_or(std::time::UNIX_EPOCH),
                summary.credential_ttl_secs,
                staged_upstream_until,
            ),
            consumed: staged.authority,
            managed_owner: authority.managed_owner,
            connector_revision: summary.revision,
        },
    ).await;
    if let Ok(clear) = HeaderValue::from_str(&flow_cookie(&cookie_name, "", 0)) {
        response.headers_mut().append(header::SET_COOKIE, clear);
    }
    response
}

struct VerifiedFlow {
    authentication: pw_sso::registry::Authentication,
    source_binding: String,
    device: Option<String>,
    return_target: Option<String>,
    /// Absolute authority deadline for the issued credential. This is deliberately
    /// independent of the one-use transaction's consume-by deadline.
    authority_until: std::time::SystemTime,
    consumed: pw_backend::Condition,
    managed_owner: Option<String>,
    connector_revision: u64,
}

/// Apply generic workforce admission after provider verification and before role-catalog checks.
/// The store receives the verified issuer and immutable provider subject; aliases are only used for
/// explicit, operator-approved temporary adoption and never become the external identity.
pub(crate) async fn apply_generic_workforce(
    store: &pw_adminops::workforce::Store,
    web_cluster: &str,
    auth: &mut pw_sso::registry::Authentication,
    checks: &mut pw_backend::authority::AdmissionChecks,
    authority_until: &mut std::time::SystemTime,
) -> pw_errs::Result<bool> {
    let issuer = auth
        .auth_context
        .issuer
        .as_deref()
        .ok_or_else(|| pw_errs::Error::access_denied("verified issuer missing"))?;
    let method = auth
        .auth_context
        .methods
        .first()
        .map(String::as_str)
        .ok_or_else(|| pw_errs::Error::access_denied("verified authentication method missing"))?;
    let decision = store
        .admit(
            web_cluster,
            &auth.connector,
            issuer,
            method,
            if method=="oidc" {auth.auth_context.workforce_upstream_id.as_deref()} else {auth.auth_context.stable_subject.as_deref()},
            &auth.username,
        )
        .await?;
    checks.add_conditions(decision.checks);
    let granted = if let Some(grant) = decision.grant {
        auth.username = grant.username;
        auth.roles = grant.roles;
        if grant.fresh_until != i64::MAX {
            let until = std::time::UNIX_EPOCH
                .checked_add(Duration::from_secs(grant.fresh_until.max(0) as u64))
                .ok_or_else(|| pw_errs::Error::access_denied("workforce freshness is invalid"))?;
            *authority_until = (*authority_until).min(until);
        }
        true
    } else {
        false
    };
    Ok(granted)
}

/// Both callback paths must issue against the same role, provider and device authority.
async fn release_federated_login(
    web: &WebState,
    headers: &HeaderMap,
    transport: &TransportContext,
    nonce: &str,
    mut checks: pw_backend::authority::AdmissionChecks,
    mut flow: VerifiedFlow,
) -> Response {
    let mut auth = flow.authentication;
    let saml_subject_binding = if auth.auth_context.methods.iter().any(|method| method == "saml") {
        match (auth.auth_context.issuer.as_deref(), auth.auth_context.stable_subject.as_deref()) {
            (Some(issuer), Some(subject)) => match pw_webuser::federated_principal(
                &auth.connector, issuer, Some(subject), &auth.username,
            ) {
                Ok(binding) => Some(binding),
                Err(_) => return (StatusCode::FORBIDDEN, "invalid verified SAML subject").into_response(),
            },
            _ => None,
        }
    } else {
        None
    };
    let mut workforce_bound = false;
    if let Some(owner) = flow.managed_owner.as_deref() {
        let (cluster, tenant, integration_id) =
            match pw_adminops::okta::login::owner_coordinates(owner) {
                Ok(value) => value,
                Err(_) => {
                    return (StatusCode::FORBIDDEN, "workforce authentication failed")
                        .into_response()
                }
            };
        if cluster != web.cluster {
            return (StatusCode::FORBIDDEN, "workforce authentication failed").into_response();
        }
        let (integration, integration_check) = match pw_adminops::okta::accepted_snapshot(
            &web.backend,
            &web.audit,
            &cluster,
            &tenant,
            &integration_id,
        )
        .await
        {
            Ok(Some(value)) => value,
            _ => {
                return (
                    StatusCode::FORBIDDEN,
                    "authentication authority unavailable",
                )
                    .into_response()

            }
        };
        checks.add_conditions(vec![integration_check]);
        if !integration.enabled || integration.active_revision != Some(flow.connector_revision) {
            return (StatusCode::FORBIDDEN, "workforce authentication failed").into_response();
        }
        if matches!(
            integration.mode,
            pw_adminops::okta::IntegrationMode::ReadOnly
                | pw_adminops::okta::IntegrationMode::Managed
        ) {
            let upstream_id = match pw_adminops::okta::login::verified_upstream_id(
                &auth.auth_context,
                &integration,
            ) {
                Ok(value) => value,
                Err(_) => {
                    return (StatusCode::FORBIDDEN, "workforce authentication failed")
                        .into_response()
                }
            };
            let subjects = match pw_adminops::okta::identity::SubjectStore::new(
                web.backend.clone(),
                web.audit.clone(),
            ) {
                Ok(value) => value,
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authentication authority unavailable",
                    )
                        .into_response()
                }
            };
            let (binding, subject_check) = match subjects.login_binding(owner, upstream_id).await {
                Ok(value) => value,
                Err(_) => {
                    return (StatusCode::FORBIDDEN, "workforce authentication failed")
                        .into_response()
                }
            };
            checks.add_conditions(vec![subject_check]);
            auth.username = binding.subject;
            workforce_bound = true;
        }
    }
    if flow.managed_owner.is_none() {
        let workforce = pw_adminops::workforce::Store::new(web.backend.clone(), web.audit.clone());
        match apply_generic_workforce(
            &workforce,
            &web.cluster,
            &mut auth,
            &mut checks,
            &mut flow.authority_until,
        )
        .await
        {
            Ok(bound) => workforce_bound = bound,
            Err(_) => {
                return (StatusCode::FORBIDDEN, "workforce authentication failed").into_response()
            }
        }
    }
    match web.roles.authority(&auth.roles).await {
        Ok(snapshot)
            if !auth.roles.is_empty()
                && auth
                    .roles
                    .iter()
                    .all(|name| snapshot.roles.contains_key(name)) =>
        {
            checks.extend(snapshot.checks);
        }
        _ => {
            web.metrics.record_sso_result(false);
            let _ = web
                .audit
                .emit(
                    pw_audit::AuditEvent::new("sso.login_failure")
                        .with("actor", "anonymous")
                        .with("connector", &auth.connector)
                        .with("stage", "role_mapping")
                        .with("category", "mapping"),
                )
                .await;
            return (StatusCode::FORBIDDEN, "sso authentication failed").into_response();
        }
    }
    checks.add_conditions(vec![flow.consumed]);
    if let Some(token) = flow.device.as_deref() {
        match web
            .device_logins
            .pending_guard_for(token, &auth.connector, Some(flow.connector_revision))
            .await
        {
            Ok(check) => checks.add_conditions(vec![check]),
            Err(_) => {
                return (StatusCode::FORBIDDEN, "invalid or expired login token").into_response()
            }
        }
    }
    let response = checks
        .commit(|mut conditions| async move {
            if flow.authority_until <= std::time::SystemTime::now() {
                return Ok((StatusCode::FORBIDDEN, "authentication authority expired").into_response());
            }
            if !workforce_bound {
                let context = &auth.auth_context;
                let Some(issuer) = context.issuer.as_deref() else {
                    return Ok((StatusCode::FORBIDDEN, "missing identity authority").into_response());
                };
                if context.stable_subject.is_none() && !context.methods.iter().any(|m| m == "saml") {
                    return Ok((StatusCode::FORBIDDEN, "missing stable subject").into_response());
                }
                conditions.push(pw_locks::unclaimed_alias(&auth.username));
                conditions.extend(pw_scim::unclaimed_alias(&auth.username)?);
                match web.web_users.bind_federated(&auth.connector, issuer,
                    context.stable_subject.as_deref(), &auth.username, &conditions).await {
                    Ok((principal, fences)) => {
                        conditions.extend(pw_scim::unclaimed_alias(&principal)?);
                        auth.username = principal;
                        conditions.extend(fences);
                    }
                    Err(pw_errs::Error::AccessDenied(_) | pw_errs::Error::AlreadyExists(_)) => {
                        return Ok((StatusCode::FORBIDDEN, "identity binding requires review").into_response());
                    }
                    Err(error) => return Err(error),
                }
            }
            let mut traits = auth.traits;
            traits.insert("username".into(), vec![auth.username.clone()]);
            let operation_id = crate::handlers::operation_id_for(headers, &auth.username, "session.issue");
            let return_uri = match flow.return_target.clone() {
                Some(route) => Some(route),
                None => match flow.device.as_deref() {
                    Some(token_id) => match web.device_logins.return_uri(token_id).await {
                        Ok(value) => value,
                        Err(_) => return Ok((StatusCode::FORBIDDEN, "invalid device login").into_response()),
                    },
                    None => None,
                },
            };
            let login = CompletedLogin {
                identity: Identity {
                    username: auth.username,
                    roles: auth.roles,
                    traits,
                    // Provider methods describe sign-in; this flow never consumed an
                    // action-bound step-up. Do not transfer them into credential authority.
                    mfa_verified: false,
                },
                connector_id: auth.connector.clone(),
                connector_revision: Some(flow.connector_revision),
                authentication_methods: auth.auth_context.methods.clone(),
                oidc_subject_binding: auth.auth_context.oidc_subject_binding.clone(),
                saml_subject_binding,
                saml_logout: auth.auth_context.saml_logout.map(|subject| pw_identity::SamlLogoutContext {
                    subject, connector: auth.connector.clone(), revision: flow.connector_revision,
                }),
                source_ip: transport.source_ip(),
                source_binding: flow.source_binding,
                credential_expires_at: flow.authority_until,
                login_token_id: flow.device,
                flow_id: operation_id.clone(),
                checks: conditions,
            };
            Ok(issue_session_redirect(web, &operation_id, login, nonce, return_uri).await)
        })
        .await
        .unwrap_or_else(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication authority unavailable",
            )
                .into_response()
        });
    web.metrics
        .record_sso_result(response.status().is_redirection());
    response
}

/// Return a no-store, no-referrer document that resumes the flow with a same-site GET.
fn sso_landing_document(location: &str) -> Response {
    let escaped = location
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let body = format!(
        "<!doctype html><meta name=\"referrer\" content=\"no-referrer\">\
         <meta http-equiv=\"refresh\" content=\"0;url={escaped}\">\
         <a href=\"{escaped}\">Continue</a>"
    );
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        ],
        Body::from(body),
    )
        .into_response()
}

async fn sso_callback_post(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Form(params): Form<CallbackParams>,
) -> Response {
    sso_callback_inner(web, transport, http::Method::POST, headers, name, params).await
}

async fn sso_callback_get(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(params): Query<CallbackParams>,
) -> Response {
    sso_callback_inner(web, transport, http::Method::GET, headers, name, params).await
}

fn callback_route_matches(uri: &str, connector: &str, headers: &HeaderMap) -> bool {
    let Ok(url) = reqwest::Url::parse(uri) else { return false };
    let expected = format!("/web/sso/{connector}/callback");
    if url.path() != expected || url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    let Some(host) = headers.get(header::HOST).and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let Ok(authority) = http::uri::Authority::from_maybe_shared(host.to_owned()) else {
        return false;
    };
    let expected_port = url.port_or_known_default();
    let actual_port = authority.port_u16().or_else(|| match url.scheme() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    });
    url.host_str().is_some_and(|value| value.eq_ignore_ascii_case(authority.host()))
        && expected_port == actual_port
}

async fn callback_denied(
    web: &WebState,
    connector: &str,
    protocol: &str,
    error: pw_sso::registry::ProviderError,
) -> Response {
    web.metrics.record_sso_result(false);
    tracing::debug!(category = ?error.category, protocol, "sso callback failed");
    let _ = web
        .audit
        .emit(
            pw_audit::AuditEvent::new("sso.login_failure")
                .with("actor", "anonymous")
                .with("connector", connector)
                .with("protocol", protocol)
                .with("stage", "callback")
                .with("category", format!("{:?}", error.category).to_lowercase()),
        )
        .await;
    (StatusCode::FORBIDDEN, "sso authentication failed").into_response()
}

// Provider redirects can be cross-site. This landing never authorizes an action
// or issues a credential: the same-origin POST still needs the original session.
fn operator_callback_document(params: CallbackParams, name: &str, purpose: &'static str) -> Response {
    let payload = serde_json::json!({
        "state": params.state, "code": params.code, "error": params.error, "connector": name,
    }).to_string().replace('<', "\\u003c");
    let html = format!("<!doctype html><meta charset=utf-8><title>SSO verification</title>\
        <p role=status>Verifying response…</p><a href=/web/admin/okta>Return to enrollment</a>\
        <script type=application/json id=callback data-purpose={purpose}>{payload}</script>\
        <script src=/web/auth/candidate-result.js></script>");
    ([
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"),
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
    ], html).into_response()
}

async fn sso_callback_inner(
    web: Arc<WebState>,
    transport: TransportContext,
    method: http::Method,
    headers: HeaderMap,
    name: String,
    params: CallbackParams,
) -> Response {
    if action_flow::valid_state(&params.state) {
        use pw_sso::resource::SsoConnectorKind;
        let kind = web.providers.snapshot().summaries().into_iter()
            .find(|s| s.name == name).map(|s| s.kind);
        if !matches!((kind, method), (Some(SsoConnectorKind::Oidc | SsoConnectorKind::OktaOidc), http::Method::GET)
            | (Some(SsoConnectorKind::Saml), http::Method::POST)) {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        return operator_callback_document(params, &name, "action");
    }
    if let Some(ticket) = params.state.strip_prefix("p1.") {
        if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return StatusCode::FORBIDDEN.into_response();
        }
        if method != http::Method::GET {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        return operator_callback_document(params, &name, "publish");
    }
    let Some(cookie_name) = flow_cookie_name(&params.state) else {
        return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response();
    };
    match web.login_transactions.candidate_callback_route(&params.state, &name).await {
        Ok(Some((protocol, destination))) => {
            if destination.as_deref().is_some_and(|uri| !callback_route_matches(uri, &name, &headers)) {
                return (StatusCode::FORBIDDEN, "unregistered callback").into_response();
            }
            use pw_sso::transaction::LoginProtocol;
            if !matches!(
                (protocol, method),
                (
                    LoginProtocol::Oidc | LoginProtocol::Github,
                    http::Method::GET
                ) | (LoginProtocol::Saml, http::Method::POST)
            ) {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            return operator_callback_document(params, &name, "test");
        }
        Ok(None) => {}
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "SSO state unavailable").into_response(),
    }
    let Some(summary) = web
        .providers
        .snapshot()
        .summaries()
        .into_iter()
        .find(|item| item.name == name)
    else {
        return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response();
    };
    if summary.kind == pw_sso::resource::SsoConnectorKind::Saml {
        if method != http::Method::POST {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                "SAML response requires POST",
            )
                .into_response();
        }
        let transaction = match web
            .login_transactions
            .consume_saml(&params.state, &name, summary.revision)
            .await
        {
            Ok(value) => value,
            Err(_) => {
                return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response()
            }
        };
        if transaction.callback_uri.as_deref().is_some_and(|uri| !callback_route_matches(uri, &name, &headers)) {
            return (StatusCode::FORBIDDEN, "unregistered callback").into_response();
        }
        let provider_authority = match web
            .providers
            .provider_authority(&name, transaction.revision)
            .await
        {
            Ok(value) => value,
            Err(_) => {
                return (
                    StatusCode::FORBIDDEN,
                    "connector revision is no longer active",
                )
                    .into_response()
            }
        };
        let authentication = match provider_authority
            .provider
            .complete(pw_sso::registry::CallbackInput {
                state: params.state.clone(),
                code: (!params.code.is_empty()).then_some(params.code),
                error: params.error,
                pkce_verifier: Some(transaction.pkce_verifier),
                expected_nonce: Some(transaction.nonce),
                redirect_uri: transaction.callback_uri.clone(),
                saml_request: transaction.saml_request,
            })
            .await
        {
            Ok(value) => value,
            Err(error) => return callback_denied(&web, &name, "saml", error).await,
        };
        let handle = match web
            .login_transactions
            .stage_saml_result(&params.state, authentication)
            .await
        {
            Ok(value) => value,
            Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "sso unavailable").into_response(),
        };
        let location = format!("/web/sso/{name}/landing?handle={handle}");
        return sso_landing_document(&location);
    }
    let nonce = match cookie(&headers, &cookie_name) {
        Some(nonce) if nonce.len() == 64 => nonce,
        _ => return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response(),
    };
    let source_binding = match transport.browser_binding(nonce) {
        Ok(binding) => binding,
        Err(_) => return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response(),
    };
    let transaction = match web
        .login_transactions
        .consume(&params.state, &name, summary.revision, &source_binding)
        .await
    {
        Ok(transaction) => transaction,
        Err(_) => return (StatusCode::FORBIDDEN, "invalid or expired login state").into_response(),
    };
    if transaction.callback_uri.as_deref().is_some_and(|uri| !callback_route_matches(uri, &name, &headers)) {
        return (StatusCode::FORBIDDEN, "unregistered callback").into_response();
    }
    let provider_authority = match web
        .providers
        .provider_authority(&name, transaction.revision)
        .await
    {
        Ok(authority) => authority,
        Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                "connector revision is no longer active",
            )
                .into_response()
        }
    };
    let provider = provider_authority.provider;
    let mut response = match provider
        .complete(pw_sso::registry::CallbackInput {
            state: params.state,
            code: (!params.code.is_empty()).then_some(params.code),
            error: params.error,
            pkce_verifier: Some(transaction.pkce_verifier),
            expected_nonce: Some(transaction.nonce),
            redirect_uri: transaction.callback_uri.clone(),
            saml_request: transaction.saml_request,
        })
        .await
    {
        Ok(authentication) => {
            if authentication.connector != name {
                return (StatusCode::FORBIDDEN, "sso authentication failed").into_response();
            }
            let upstream_until = authentication.auth_context.authority_until_unix;
            release_federated_login(
                &web,
                &headers,
                &transport,
                nonce,
                provider_authority.checks,
                VerifiedFlow {
                    authentication,
                    source_binding: transaction.source_binding,
                    device: transaction.login_token_id,
                    return_target: transaction.redirect_target,
                    authority_until: credential_authority_deadline(
                        &web,
                        std::time::UNIX_EPOCH
                            .checked_add(Duration::from_secs(transaction.expires_at_unix))
                            .unwrap_or(std::time::UNIX_EPOCH),
                        summary.credential_ttl_secs,
                        upstream_until,
                    ),
                    consumed: transaction.authority,
                    managed_owner: provider_authority.managed_owner,
                    connector_revision: transaction.revision,
                },
            )
            .await
        }
        Err(error) => {
            let protocol = if summary.kind == pw_sso::resource::SsoConnectorKind::Github {
                "github"
            } else {
                "oidc"
            };
            callback_denied(&web, &name, protocol, error).await
        }
    };
    if let Ok(clear) = HeaderValue::from_str(&flow_cookie(&cookie_name, "", 0)) {
        response.headers_mut().append(header::SET_COOKIE, clear);
    }
    response
}

/// Read a cookie value from the `Cookie` header.
fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k.trim() == name).then_some(v.trim())
    })
}

/// Revoke the local session first, then optionally begin a correlated front-channel provider logout.
async fn logout(
    State(web): State<Arc<WebState>>,
    Extension(transport): Extension<TransportContext>,
    headers: http::HeaderMap,
) -> Response {
    let browser_binding = cookie(&headers, BROWSER_BINDING_COOKIE)
        .and_then(|nonce| transport.browser_binding(nonce).ok());
    let mut upstream = None;
    if let (Some(token), Some(binding)) = (
        cookie(&headers, SESSION_COOKIE),
        browser_binding.as_deref(),
    ) {
        if let Ok(validated) = web.sessions.validate(token).await {
            if validated.context.source_binding() == binding {
                if web.sessions.revoke(&validated.context, &validated.session.id).await.is_err() {
                    return (StatusCode::SERVICE_UNAVAILABLE, "logout unavailable").into_response();
                }
                let snapshot = web.providers.snapshot();
                if let Some(summary) = snapshot
                    .summaries()
                    .into_iter()
                    .find(|item| item.name == validated.context.connector_id() &&
                        validated.context.saml_logout().is_none_or(|s| s.connector == item.name && s.revision == item.revision))
                {
                    if let Ok(authority) = web.providers.provider_authority(&summary.name, summary.revision).await {
                        let return_uri = authority.provider.logout_return_uri();
                        if let Ok(state) = fresh_browser_nonce() {
                            let saml = validated.context.saml_logout();
                            let request = pw_sso::registry::LogoutRequest {
                                post_logout_redirect_uri: return_uri,
                                client_id: None,
                                saml: saml.map(|value| value.subject.clone()),
                                state: state.clone(),
                            };
                            if let Ok(Some(start)) = authority.provider.begin_logout(request) {
                                if let Ok(browser) = authority.checks.commit(|checks| {
                                    logout_flow::remember(&web, &state, &summary.name, summary.revision, start.saml, checks)
                                }).await {
                                    upstream = Some((start.redirect, browser));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let cleared = format!("{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
    let cleared_binding = format!(
        "{BROWSER_BINDING_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    );
    let mut response = match upstream {
        Some((url, state)) => {
            let mut response = (
                StatusCode::OK,
                axum::Json(serde_json::json!({ "redirect": url.to_string() })),
            )
                .into_response();
            if let Ok(value) = HeaderValue::from_str(&format!(
                "pathwarden_logout_state={state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=300"
            )) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        }
        None => StatusCode::NO_CONTENT.into_response(),
    };
    for value in [cleared, cleared_binding] {
        if let Ok(value) = HeaderValue::from_str(&value) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}


#[cfg(test)]
mod lifetime_tests {
    use super::*;

    #[test]
    fn late_callback_only_extends_reviewed_authority() {
        use std::time::UNIX_EPOCH;
        let at = |minutes: u64| UNIX_EPOCH + Duration::from_secs(minutes * 60);
        let hour = Duration::from_secs(3600);
        let deadline = |ttl, upstream| credential_authority_deadline_at(at(9), hour, at(10), ttl, upstream);
        assert_eq!(deadline(None, None), at(10));
        assert_eq!(deadline(Some(3600), None), at(69));
        assert_eq!(deadline(Some(7200), None), at(69));
        assert_eq!(deadline(Some(3600), Some(14 * 60)), at(14));
        assert_eq!(deadline(Some(3600), Some(8 * 60)), at(8));
        assert_eq!(deadline(Some(3600), Some(u64::MAX)), UNIX_EPOCH);
    }

    #[test]
    fn callback_host_is_pinned_without_forwarded_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("proxy.example:443"));
        assert!(callback_route_matches(
            "https://proxy.example/web/sso/acme/callback",
            "acme",
            &headers
        ));
        headers.insert(header::HOST, HeaderValue::from_static("attacker.example:443"));
        assert!(!callback_route_matches(
            "https://proxy.example/web/sso/acme/callback",
            "acme",
            &headers
        ));
        headers.insert("x-forwarded-host", HeaderValue::from_static("proxy.example:443"));
        assert!(!callback_route_matches(
            "https://proxy.example/web/sso/acme/callback",
            "acme",
            &headers
        ));
    }

    #[test]
    fn console_return_routes_are_exact_internal_paths() {
        assert_eq!(verified_console_return(Some("/web/admin")), Some("/web/admin".into()));
        assert!(verified_console_return(Some("https://evil.test/web/admin")).is_none());
        assert!(verified_console_return(Some("/web/admin?next=/evil")).is_none());
        assert!(verified_console_return(Some("/web/admin%2Fevil")).is_none());
    }
}

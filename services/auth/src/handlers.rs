//! Auth API handlers (Requirements 2, 3, 5, 6, 8, 10, 13).

use crate::dto::*;
use crate::{bot_key, token_hash, AuthState};
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use http::{HeaderMap, StatusCode};
use pw_audit::{events, AuditEvent};
use pw_backend::Item;
use pw_ca::{CaType, JwtAppReq, SshHostReq, SshUserReq, TlsCertReq};
use pw_errs::Error;
use pw_identity::{cap_ttl, extract_client_cert, CertIdentity};
use pw_inventory::Resource;
use pw_join::JoinCtx;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

async fn emit(state: &AuthState, ev: AuditEvent) {
    let _ = state.audit.emit(ev).await;
}

fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-pathward-client-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string()
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve and validate the caller's client certificate. Emits `auth.failure` on rejection.
async fn authed_identity(
    state: &AuthState,
    headers: &HeaderMap,
) -> Result<CertIdentity, ApiError> {
    match extract_client_cert(headers) {
        Ok(id) => {
            if id.is_expired(SystemTime::now()) {
                emit(
                    state,
                    AuditEvent::new(events::AUTH_FAILURE).with("reason", "cert_expired"),
                )
                .await;
                return Err(ApiError(Error::access_denied("certificate expired")));
            }
            Ok(id)
        }
        Err(e) => {
            emit(
                state,
                AuditEvent::new(events::AUTH_FAILURE).with("reason", "no_client_cert"),
            )
            .await;
            Err(ApiError(e))
        }
    }
}

fn req_ttl(secs: u64, max: Duration) -> Duration {
    cap_ttl(Duration::from_secs(secs), max, max)
}

// --- join ------------------------------------------------------------------------------------

pub async fn join(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<JoinReq>,
) -> Result<Json<JoinResp>, Response> {
    let ip = client_ip(&headers);
    if !state.rate.check(&ip) {
        emit(
            &state,
            AuditEvent::new(events::BOT_JOIN_FAILURE).with("reason", "rate_limited"),
        )
        .await;
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited").into_response());
    }

    let ctx = JoinCtx {
        token: req.token.clone(),
        node_name: req.node_name.clone(),
        bot_name: req.bot_name.clone(),
    };
    let granted = match state.validator.validate(ctx).await {
        Ok(g) => g,
        Err(e) => {
            state.rate.record_failure(&ip);
            emit(
                &state,
                AuditEvent::new(events::BOT_JOIN_FAILURE).with("reason", e.to_string()),
            )
            .await;
            return Err(ApiError(e).into_response());
        }
    };
    state.rate.record_success(&ip);

    let is_bot = req.bot_name.is_some();
    let username = req
        .bot_name
        .clone()
        .or_else(|| req.node_name.clone())
        .unwrap_or_else(|| "instance".to_string());

    // Persist the bot record: the authority for permitted impersonation roles (Requirement 8.1).
    if let Some(bot_name) = &req.bot_name {
        let record = BotRecord {
            name: bot_name.clone(),
            permitted_roles: granted.impersonate_roles.clone(),
            last_join_time: SystemTime::now(),
        };
        let value = match serde_json::to_vec(&record) {
            Ok(v) => v,
            Err(e) => {
                return Err(ApiError(Error::internal(format!("bot record: {e}"))).into_response())
            }
        };
        if let Err(e) = state.backend.put(Item::new(bot_key(bot_name), value)).await {
            return Err(ApiError(e).into_response());
        }
    }

    let pair = match state
        .ca
        .issue_tls(TlsCertReq {
            username: username.clone(),
            roles: granted.roles.clone(),
            traits: Default::default(),
            cluster: state.cluster.clone(),
            ttl: state.join_cert_ttl,
            renewable: is_bot,
            bot_name: req.bot_name.clone(),
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
        })
        .await
    {
        Ok(p) => p,
        Err(e) => return Err(ApiError(e).into_response()),
    };

    let ca_certs = match state.ca.ca_certs(CaType::Tls).await {
        Ok(c) => c,
        Err(e) => return Err(ApiError(e).into_response()),
    };
    let ca_cert_pem = ca_certs.into_iter().next().unwrap_or_default();

    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &username)
            .with("cert_type", "tls"),
    )
    .await;

    Ok(Json(JoinResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
        ca_cert_pem,
        token_hash: token_hash(&req.token),
        roles: granted.roles,
    }))
}

// --- ca certs --------------------------------------------------------------------------------

pub async fn ca_certs(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<CaCertsResp> {
    let t = match headers
        .get("x-ca-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("tls")
    {
        "ssh" => CaType::Ssh,
        "jwt" => CaType::Jwt,
        _ => CaType::Tls,
    };
    let certs = state.ca.ca_certs(t).await?;
    Ok(Json(CaCertsResp { certs }))
}

// --- issuance --------------------------------------------------------------------------------

pub async fn issue_tls(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    body: Option<Json<IssueTlsReq>>,
) -> ApiResult<CertResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    if req.renew && !id.renewable {
        return Err(ApiError(Error::access_denied("certificate is not renewable")));
    }
    state.locks.check(&id.identity.username).await?;

    let ttl = req_ttl(req.ttl_secs, state.caps.renewal);
    let pair = state
        .ca
        .issue_tls(TlsCertReq {
            username: id.identity.username.clone(),
            roles: id.identity.roles.clone(),
            traits: id.identity.traits.clone(),
            cluster: state.cluster.clone(),
            ttl,
            renewable: id.renewable,
            bot_name: id.bot_name.clone(),
            pinned_ip: id.pinned_ip,
            route_to_app: None,
            route_to_cluster: None,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "tls"),
    )
    .await;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
    }))
}

pub async fn issue_ssh(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    body: Option<Json<IssueSshReq>>,
) -> ApiResult<SshResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    let principals = if req.principals.is_empty() {
        vec![id.identity.username.clone()]
    } else {
        req.principals
    };
    let ttl = req_ttl(req.ttl_secs, state.caps.ssh_user);
    let pair = state
        .ca
        .issue_ssh_user(SshUserReq {
            username: id.identity.username.clone(),
            principals,
            ttl,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "ssh_user"),
    )
    .await;
    Ok(Json(SshResp {
        cert: pair.cert_pem,
        key: pair.key_pem,
    }))
}

pub async fn issue_ssh_host(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    body: Option<Json<IssueSshReq>>,
) -> ApiResult<SshResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    let principals = if req.principals.is_empty() {
        vec![id.identity.username.clone()]
    } else {
        req.principals
    };
    let ttl = req_ttl(req.ttl_secs, state.caps.ssh_host);
    let pair = state
        .ca
        .issue_ssh_host(SshHostReq {
            node_name: id.identity.username.clone(),
            principals,
            ttl,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("node", &id.identity.username)
            .with("cert_type", "ssh_host"),
    )
    .await;
    Ok(Json(SshResp {
        cert: pair.cert_pem,
        key: pair.key_pem,
    }))
}

pub async fn issue_jwt_app(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<IssueJwtReq>,
) -> ApiResult<JwtResp> {
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    let ttl = req_ttl(req.ttl_secs, state.caps.app_jwt);
    let audience = if req.audience.is_empty() {
        req.app_name.clone()
    } else {
        req.audience.clone()
    };
    let (token, exp) = state
        .ca
        .issue_jwt_app(JwtAppReq {
            username: id.identity.username.clone(),
            roles: id.identity.roles.clone(),
            traits: id.identity.traits.clone(),
            app_name: req.app_name,
            session_id: req.session_id,
            audience,
            ttl,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "jwt_app"),
    )
    .await;
    Ok(Json(JwtResp {
        token,
        expires_at: unix_secs(exp),
    }))
}

// --- impersonation (hardened two-step model, Requirement 8) ----------------------------------

/// Issue an impersonated certificate. Requires a renewable `bot` certificate; the requested roles
/// must be a subset of the bot record's permitted roles. The result is **non-renewable** and carries
/// no `bot_name`, so it cannot recurse into impersonation again.
pub async fn issue_tls_impersonate(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<ImpersonateReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    // Guard: must be a bot cert (renewable + has the `bot` role + a bot_name).
    if !id.renewable || !id.identity.roles.iter().any(|r| r == "bot") {
        return Err(ApiError(Error::access_denied(
            "bot cert required for impersonation",
        )));
    }
    let bot_name = id
        .bot_name
        .clone()
        .ok_or_else(|| ApiError(Error::access_denied("bot cert missing bot_name")))?;
    state.locks.check(&bot_name).await?;

    // The bot record is the server-side authority for permitted roles.
    let item = state
        .backend
        .get(&bot_key(&bot_name))
        .await
        .map_err(|_| ApiError(Error::access_denied("bot record not found")))?;
    let record: BotRecord = serde_json::from_slice(&item.value)
        .map_err(|e| ApiError(Error::internal(format!("bot record decode: {e}"))))?;
    let permitted: std::collections::HashSet<&String> = record.permitted_roles.iter().collect();
    if !req.roles.iter().all(|r| permitted.contains(r)) {
        return Err(ApiError(Error::access_denied("requested roles not permitted")));
    }

    let ttl = req_ttl(0, state.caps.impersonated);
    let pair = state
        .ca
        .issue_tls(TlsCertReq {
            username: bot_name.clone(),
            roles: req.roles,
            traits: id.identity.traits.clone(),
            cluster: state.cluster.clone(),
            ttl,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("bot", &bot_name)
            .with("cert_type", "impersonated"),
    )
    .await;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
    }))
}

/// Issue an app-scoped certificate. Requires an **impersonated** certificate (not a bot cert and not
/// renewable), preventing a bot cert from being used directly for app access.
pub async fn issue_tls_app(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<IssueAppReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    if id.identity.roles.iter().any(|r| r == "bot") || id.renewable {
        return Err(ApiError(Error::access_denied(
            "impersonated cert required for app access",
        )));
    }
    state.locks.check(&id.identity.username).await?;

    // Optional cluster-wide RBAC: when enabled, app access is decided by the shared dynamic checker,
    // so a role edited in the admin console takes effect here live (Requirement 11).
    if state.enforce_app_rbac {
        state.checker.check_app_access(
            &id.identity,
            &pw_rbac::App {
                name: req.app_name.clone(),
                labels: Default::default(),
            },
        )?;
    }

    let session_id = if req.session_id.is_empty() {
        random_id()
    } else {
        req.session_id
    };
    let route = pw_identity::RouteToApp {
        name: req.app_name,
        session_id,
        target_port: req.target_port,
        cluster: state.cluster.clone(),
    };
    let ttl = req_ttl(req.ttl_secs, state.caps.app_cert);
    let pair = state
        .ca
        .issue_tls(TlsCertReq {
            username: id.identity.username.clone(),
            roles: id.identity.roles.clone(),
            traits: id.identity.traits.clone(),
            cluster: state.cluster.clone(),
            ttl,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: Some(route),
            route_to_cluster: None,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "app"),
    )
    .await;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
    }))
}

/// The role the Pathways orchestrator's service identity carries; only it may mint delegated
/// Pathway certs (specs/pathways §3.8).
const ROLE_PATHWAYS_ORCHESTRATOR: &str = "pathways-orchestrator";

/// Issue a Pathway's **delegated** certificate (specs/pathways §3.8; Requirement 9.1, 9.2).
///
/// Admitted only to the privileged orchestrator identity. Unlike `issue_tls_impersonate`, this sets
/// `username = owner` (so the Pathway is attributed to its owner) and binds the cert to the Pathway
/// via `route_to_app`. It is **non-renewable** and carries **no** `bot_name`, so it cannot recurse
/// into impersonation. The orchestrator is responsible for having constrained `roles` to a subset of
/// the owner's roles before calling (defense in depth lives there; this route trusts the privileged
/// caller). A locked owner is refused so revocation takes effect on the next mint.
pub async fn issue_tls_delegated(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<DelegatedReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    if !id
        .identity
        .roles
        .iter()
        .any(|r| r == ROLE_PATHWAYS_ORCHESTRATOR)
    {
        return Err(ApiError(Error::access_denied(
            "pathways-orchestrator role required",
        )));
    }
    // A delegated identity may never carry control-plane authority, bounding the blast radius even if
    // the orchestrator is compromised (defense in depth; the orchestrator also enforces this).
    const DENIED: &[&str] = &["admin", "bot", "pathways-orchestrator", "proxy"];
    if let Some(privileged) = req.roles.iter().find(|r| DENIED.contains(&r.as_str())) {
        return Err(ApiError(Error::access_denied(format!(
            "role '{privileged}' may not be delegated"
        ))));
    }
    // A locked owner cannot obtain a fresh delegated identity.
    state.locks.check(&req.owner).await?;

    let route = pw_identity::RouteToApp {
        name: format!("pathway/{}", req.pathway_id),
        session_id: req.pathway_id.clone(),
        target_port: 0,
        cluster: state.cluster.clone(),
    };
    let ttl = req_ttl(req.ttl_secs, state.caps.impersonated);
    let pair = state
        .ca
        .issue_tls(TlsCertReq {
            username: req.owner.clone(),
            roles: req.roles,
            traits: req.traits,
            cluster: state.cluster.clone(),
            ttl,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: Some(route),
            route_to_cluster: None,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &req.owner)
            .with("cert_type", "delegated")
            .with("pathway", &req.pathway_id),
    )
    .await;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
    }))
}

// --- Pathways lifecycle API (specs/pathways §3.9; Requirement 1) ------------------------------

fn orchestrator(state: &AuthState) -> Result<&Arc<pw_pathways_svc::Orchestrator>, ApiError> {
    state
        .pathways
        .as_ref()
        .ok_or_else(|| ApiError(Error::not_found("pathways not enabled")))
}

/// `POST /auth/v1/pathways` — create a Pathway and block until it is `Ready` (Requirement 1.1, 1.2).
pub async fn create_pathway(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<pw_pathways_svc::CreateReq>,
) -> ApiResult<pw_pathways_svc::Pathway> {
    let id = authed_identity(&state, &headers).await?;
    let orch = orchestrator(&state)?;
    let pathway = orch.create(&id, req).await?;
    Ok(Json(pathway))
}

/// `GET /auth/v1/pathways` — list the caller's Pathways (admin sees all).
pub async fn list_pathways(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<Vec<pw_pathways_svc::Pathway>> {
    let id = authed_identity(&state, &headers).await?;
    let orch = orchestrator(&state)?;
    Ok(Json(orch.list(&id).await?))
}

/// `GET /auth/v1/pathways/:id` — fetch one Pathway (generic denial for non-owners, Requirement 1.6).
pub async fn get_pathway(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<pw_pathways_svc::Pathway> {
    let caller = authed_identity(&state, &headers).await?;
    let orch = orchestrator(&state)?;
    Ok(Json(orch.get(&caller, &id).await?))
}

/// `DELETE /auth/v1/pathways/:id` — tear down and remove a Pathway (Requirement 1.4).
pub async fn delete_pathway(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = authed_identity(&state, &headers).await?;
    let orch = orchestrator(&state)?;
    orch.delete(&caller, &id).await?;
    Ok(StatusCode::OK)
}

// --- web sessions (browser auth) -------------------------------------------------------------

pub async fn create_web_session(
    State(state): State<Arc<AuthState>>,
    Json(req): Json<WebSessionReq>,
) -> ApiResult<WebSessionResp> {
    let ttl = if req.ttl_secs == 0 {
        Duration::from_secs(12 * 3600)
    } else {
        Duration::from_secs(req.ttl_secs)
    };
    // Merge roles granted by SCIM group membership (Requirement 19.3).
    let roles = merge_group_roles(&state, &req.username, req.roles).await;
    let (token, session) = state
        .web_sessions
        .issue(&req.username, roles, req.traits, ttl, &req.connector_id)
        .await?;
    Ok(Json(WebSessionResp {
        token,
        session_id: session.id,
    }))
}

pub async fn get_web_session(
    State(state): State<Arc<AuthState>>,
    Path(id): Path<String>,
) -> ApiResult<pw_websession::Session> {
    let session = state.web_sessions.get_by_id(&id).await?;
    Ok(Json(session))
}

pub async fn revoke_web_session(
    State(state): State<Arc<AuthState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.web_sessions.revoke(&id).await?;
    Ok(StatusCode::OK)
}

pub async fn revoke_web_sessions(
    State(state): State<Arc<AuthState>>,
    axum::extract::Query(q): axum::extract::Query<RevokeQuery>,
) -> Result<StatusCode, ApiError> {
    let username = q
        .username
        .ok_or_else(|| ApiError(Error::bad_parameter("username query param required")))?;
    state.web_sessions.revoke_all(&username).await?;
    Ok(StatusCode::OK)
}

// --- login tokens (CLI browser login) --------------------------------------------------------

fn login_token_key(id: &str) -> String {
    format!("/login_tokens/{id}")
}

pub async fn create_login_token(State(state): State<Arc<AuthState>>) -> ApiResult<LoginTokenResp> {
    let id = random_id();
    let token = LoginToken {
        id: id.clone(),
        status: "pending".to_string(),
        cert_pem: None,
        key_pem: None,
        ca_cert_pem: None,
    };
    let value = serde_json::to_vec(&token)
        .map_err(|e| ApiError(Error::internal(format!("login token: {e}"))))?;
    let expires_at = SystemTime::now() + Duration::from_secs(300);
    let item = Item::new(login_token_key(&id), value).with_expiry(expires_at);
    state.backend.put(item).await?;
    Ok(Json(LoginTokenResp {
        token_id: id,
        expires_at: unix_secs(expires_at),
    }))
}

pub async fn get_login_token(
    State(state): State<Arc<AuthState>>,
    Path(id): Path<String>,
) -> ApiResult<LoginToken> {
    let item = state.backend.get(&login_token_key(&id)).await?;
    let token: LoginToken = serde_json::from_slice(&item.value)
        .map_err(|e| ApiError(Error::internal(format!("login token decode: {e}"))))?;
    // Consume-on-read once fulfilled: delete to minimize private-key exposure.
    if token.status == "fulfilled" {
        let _ = state.backend.delete(&login_token_key(&id)).await;
    }
    Ok(Json(token))
}

pub async fn fulfill_login_token(
    State(state): State<Arc<AuthState>>,
    Path(id): Path<String>,
    Json(req): Json<FulfillReq>,
) -> Result<StatusCode, ApiError> {
    // Must still exist (not expired).
    let _ = state.backend.get(&login_token_key(&id)).await?;
    let token = LoginToken {
        id: id.clone(),
        status: "fulfilled".to_string(),
        cert_pem: Some(req.cert_pem),
        key_pem: Some(req.key_pem),
        ca_cert_pem: Some(req.ca_cert_pem),
    };
    let value = serde_json::to_vec(&token)
        .map_err(|e| ApiError(Error::internal(format!("login token: {e}"))))?;
    let expires_at = SystemTime::now() + Duration::from_secs(300);
    let item = Item::new(login_token_key(&id), value).with_expiry(expires_at);
    state.backend.put(item).await?;
    Ok(StatusCode::OK)
}

// --- admin operations (locks, CA rotation, audit search) ------------------------------------

async fn require_admin(state: &AuthState, headers: &HeaderMap) -> Result<CertIdentity, ApiError> {
    let id = authed_identity(state, headers).await?;
    if !id.identity.roles.iter().any(|r| r == "admin") {
        return Err(ApiError(Error::access_denied("admin role required")));
    }
    Ok(id)
}

pub async fn create_lock(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<LockReq>,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers).await?;
    let expires_at = if req.ttl_secs == 0 {
        None
    } else {
        Some(SystemTime::now() + Duration::from_secs(req.ttl_secs))
    };
    let lock = pw_locks::Lock {
        target: req.target.clone(),
        reason: req.reason,
        expires_at,
    };
    state.locks.create(lock).await?;
    // NOTE: when the websession Manager is wired into AuthState, also revoke_all(req.target) here so
    // active browser sessions die synchronously (Requirement 5.6).
    emit(
        &state,
        AuditEvent::new(events::LOCK_CREATED).with("target", &req.target),
    )
    .await;
    Ok(StatusCode::OK)
}

pub async fn delete_lock(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(target): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers).await?;
    state.locks.delete(&target).await?;
    emit(
        &state,
        AuditEvent::new(events::LOCK_DELETED).with("target", &target),
    )
    .await;
    Ok(StatusCode::OK)
}

pub async fn rotate_ca(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<RotateReq>,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers).await?;
    let ca_type = match req.ca_type.as_str() {
        "ssh" => CaType::Ssh,
        "jwt" => CaType::Jwt,
        "tls" => CaType::Tls,
        other => {
            return Err(ApiError(Error::bad_parameter(format!(
                "unknown ca_type: {other}"
            ))))
        }
    };
    state.ca.rotate(ca_type).await?;
    emit(
        &state,
        AuditEvent::new(events::CA_ROTATION).with("ca_type", &req.ca_type),
    )
    .await;
    Ok(StatusCode::OK)
}

pub async fn search_audit(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<AuditQuery>,
) -> ApiResult<Vec<pw_audit::AuditEvent>> {
    require_admin(&state, &headers).await?;
    let events = state
        .audit
        .search(query.kind, query.limit.unwrap_or(100))
        .await?;
    Ok(Json(events))
}

// --- WebAuthn ---------------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct StoreCredReq {
    pub username: String,
    pub credential: pw_webauthn::Credential,
}

#[derive(serde::Deserialize)]
pub struct ChallengeReq {
    pub username: String,
}

#[derive(serde::Deserialize)]
pub struct WaVerifyReq {
    pub username: String,
    pub challenge_id: String,
    pub response: pw_webauthn::AssertionResponse,
}

pub async fn wa_store_credential(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<StoreCredReq>,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers).await?;
    state
        .webauthn
        .store_credential(&req.username, req.credential)
        .await?;
    Ok(StatusCode::OK)
}

pub async fn wa_credential_ids(
    State(state): State<Arc<AuthState>>,
    Path(user): Path<String>,
) -> ApiResult<Vec<pw_webauthn::CredId>> {
    Ok(Json(state.webauthn.credential_ids(&user).await?))
}

pub async fn wa_has_credentials(
    State(state): State<Arc<AuthState>>,
    Path(user): Path<String>,
) -> ApiResult<bool> {
    Ok(Json(state.webauthn.has_credentials(&user).await?))
}

pub async fn wa_new_challenge(
    State(state): State<Arc<AuthState>>,
    Json(req): Json<ChallengeReq>,
) -> ApiResult<pw_webauthn::Challenge> {
    Ok(Json(state.webauthn.new_challenge(&req.username).await?))
}

pub async fn wa_verify(
    State(state): State<Arc<AuthState>>,
    Json(req): Json<WaVerifyReq>,
) -> Result<StatusCode, ApiError> {
    state
        .webauthn
        .verify(&req.username, &req.challenge_id, req.response)
        .await?;
    Ok(StatusCode::OK)
}

// --- SCIM user groups + users ----------------------------------------------------------------

fn usergroup_key(name: &str) -> String {
    format!("/usergroups/default/{name}")
}
fn scim_user_key(name: &str) -> String {
    format!("/scim_users/default/{name}")
}

/// Merge roles a user gains from group membership into `base_roles` (Requirement 19.3).
async fn merge_group_roles(state: &AuthState, username: &str, base_roles: Vec<String>) -> Vec<String> {
    let items = match state
        .backend
        .get_range("/usergroups/default/", "/usergroups/default0", 0)
        .await
    {
        Ok(items) => items,
        Err(_) => return base_roles,
    };
    let groups: Vec<pw_scim::UserGroup> = items
        .iter()
        .filter_map(|i| serde_json::from_slice(&i.value).ok())
        .collect();
    // Static config bindings, overlaid with any runtime bindings the admin console has persisted at
    // `/group_bindings/<group>`, so console edits take effect live (specs/admin-console-completion R10).
    let mut bindings = state.group_role_bindings.clone();
    if let Ok(binding_items) = state
        .backend
        .get_range("/group_bindings/", "/group_bindings0", 0)
        .await
    {
        for item in binding_items {
            if let Some(group) = item.key.strip_prefix("/group_bindings/") {
                if let Ok(roles) = serde_json::from_slice::<Vec<String>>(&item.value) {
                    bindings.insert(group.to_string(), roles);
                }
            }
        }
    }
    let group_roles = pw_scim::resolve_group_roles(&groups, username, &bindings);
    pw_scim::merge_roles(&base_roles, &group_roles)
}

pub async fn scim_create_user(
    State(state): State<Arc<AuthState>>,
    Json(user): Json<pw_scim::ScimUser>,
) -> ApiResult<pw_scim::ScimUser> {
    let value = serde_json::to_vec(&user)
        .map_err(|e| ApiError(Error::internal(format!("scim user: {e}"))))?;
    state
        .backend
        .put(Item::new(scim_user_key(&user.name), value))
        .await?;
    Ok(Json(user))
}

pub async fn scim_list_users(
    State(state): State<Arc<AuthState>>,
) -> ApiResult<Vec<pw_scim::ScimUser>> {
    let items = state
        .backend
        .get_range("/scim_users/default/", "/scim_users/default0", 0)
        .await?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Ok(u) = serde_json::from_slice::<pw_scim::ScimUser>(&item.value) {
            out.push(u);
        }
    }
    Ok(Json(out))
}

pub async fn scim_delete_user(
    State(state): State<Arc<AuthState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    match state.backend.delete(&scim_user_key(&name)).await {
        Ok(()) | Err(Error::NotFound(_)) => Ok(StatusCode::OK),
        Err(e) => Err(ApiError(e)),
    }
}

pub async fn scim_create_group(
    State(state): State<Arc<AuthState>>,
    Json(group): Json<pw_scim::UserGroup>,
) -> ApiResult<pw_scim::UserGroup> {
    let value = serde_json::to_vec(&group)
        .map_err(|e| ApiError(Error::internal(format!("usergroup: {e}"))))?;
    state
        .backend
        .put(Item::new(usergroup_key(&group.name), value))
        .await?;
    emit(
        &state,
        AuditEvent::new("usergroup.updated").with("name", &group.name),
    )
    .await;
    Ok(Json(group))
}

pub async fn scim_list_groups(
    State(state): State<Arc<AuthState>>,
) -> ApiResult<Vec<pw_scim::UserGroup>> {
    let items = state
        .backend
        .get_range("/usergroups/default/", "/usergroups/default0", 0)
        .await?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Ok(g) = serde_json::from_slice::<pw_scim::UserGroup>(&item.value) {
            out.push(g);
        }
    }
    Ok(Json(out))
}

pub async fn scim_get_group(
    State(state): State<Arc<AuthState>>,
    Path(name): Path<String>,
) -> ApiResult<pw_scim::UserGroup> {
    let item = state.backend.get(&usergroup_key(&name)).await?;
    let group = serde_json::from_slice(&item.value)
        .map_err(|e| ApiError(Error::internal(format!("usergroup decode: {e}"))))?;
    Ok(Json(group))
}

pub async fn scim_delete_group(
    State(state): State<Arc<AuthState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    match state.backend.delete(&usergroup_key(&name)).await {
        Ok(()) | Err(Error::NotFound(_)) => {}
        Err(e) => return Err(ApiError(e)),
    }
    emit(
        &state,
        AuditEvent::new("usergroup.deleted").with("name", &name),
    )
    .await;
    Ok(StatusCode::OK)
}

fn random_id() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        return "session".to_string();
    }
    hex::encode(bytes)
}

// --- bot record ------------------------------------------------------------------------------

pub async fn get_bot(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<BotResp> {
    let id = authed_identity(&state, &headers).await?;
    if !id.identity.roles.iter().any(|r| r == "bot") {
        return Err(ApiError(Error::access_denied("bot role required")));
    }
    // A bot may only read its own record.
    if id.bot_name.as_deref() != Some(name.as_str()) {
        return Err(ApiError(Error::access_denied("bot name mismatch")));
    }
    let item = state.backend.get(&bot_key(&name)).await?;
    let record: BotRecord = serde_json::from_slice(&item.value)
        .map_err(|e| ApiError(Error::internal(format!("bot record decode: {e}"))))?;
    Ok(Json(BotResp {
        name: record.name,
        permitted_roles: record.permitted_roles,
    }))
}

// --- resources -------------------------------------------------------------------------------

pub async fn put_resource(
    State(state): State<Arc<AuthState>>,
    Path((kind, _ns, name)): Path<(String, String, String)>,
    body: Option<Json<PutResourceReq>>,
) -> Result<StatusCode, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let ttl = if req.ttl_secs == 0 {
        Duration::from_secs(600)
    } else {
        Duration::from_secs(req.ttl_secs)
    };
    let resource = Resource {
        kind: kind.clone(),
        name,
        labels: req.labels,
        addr: req.addr,
        spec: req.spec,
    };
    state.registry.register(resource, ttl).await?;
    Ok(StatusCode::OK)
}

pub async fn list_resources(
    State(state): State<Arc<AuthState>>,
    Path((kind, _ns)): Path<(String, String)>,
) -> ApiResult<Vec<Resource>> {
    let resources = state.registry.list(&kind).await?;
    Ok(Json(resources))
}

pub async fn delete_resource(
    State(state): State<Arc<AuthState>>,
    Path((kind, _ns, name)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    state.registry.deregister(&kind, &name).await?;
    Ok(StatusCode::OK)
}

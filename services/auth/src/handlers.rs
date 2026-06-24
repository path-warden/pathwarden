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

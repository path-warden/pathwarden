//! Auth API handlers (Requirements 2, 3, 5, 6, 8, 10, 13).

use crate::dto::*;
use crate::{bot_instance_key, bot_key, token_hash, AuthState};
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use http::{HeaderMap, StatusCode};
use pw_audit::{events, AuditEvent};
use pw_backend::Item;
use pw_ca::{CaType, JwtAppReq, SshHostReq, SshUserReq, TlsCertReq};
use pw_errs::Error;
use pw_identity::{
    cap_ttl, identity_from_trusted_header, CertIdentity, RouteToApp, RouteToDatabase,
    HEADER_CLIENT_IP,
};
use pw_inventory::Resource;
use pw_join::JoinCtx;
use pw_locks::Lock;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

async fn emit(state: &AuthState, ev: AuditEvent) {
    if let Err(error) = state.audit.emit(ev).await {
        tracing::warn!(%error, "auth audit event emission failed");
    }
}

/// Audit event kind for an access denial: a per-session-MFA denial is recorded distinctly from an
/// ordinary RBAC denial so an auditor can evidence MFA enforcement (specs/per-session-mfa-and-ttl;
/// REQ-147).
fn denial_audit_kind(err: &Error) -> &'static str {
    if matches!(err, Error::MfaRequired(_)) {
        events::ACCESS_MFA_REQUIRED
    } else {
        events::ACCESS_DENIED
    }
}

#[cfg(test)]
mod denial_kind_tests {
    use super::*;

    #[test]
    fn mfa_denial_is_distinct_from_ordinary_denial() {
        assert_eq!(
            denial_audit_kind(&Error::mfa_required("x")),
            events::ACCESS_MFA_REQUIRED
        );
        assert_eq!(
            denial_audit_kind(&Error::access_denied("x")),
            events::ACCESS_DENIED
        );
        assert_eq!(
            denial_audit_kind(&Error::not_found("x")),
            events::ACCESS_DENIED
        );
    }
}

/// The caller's source IP, read ONLY from the proxy-set trusted header (Requirement 2.2). The proxy
/// strips any client-supplied copy, so this value cannot be spoofed by the caller.
fn client_ip(headers: &HeaderMap) -> String {
    match headers.get(HEADER_CLIENT_IP) {
        Some(value) => match value.to_str() {
            Ok(ip) => ip.to_string(),
            Err(error) => {
                tracing::warn!(%error, "trusted client IP header is not valid text");
                "unknown".to_string()
            }
        },
        None => "unknown".to_string(),
    }
}

/// Enforce certificate source-IP pinning against the trusted, proxy-set client IP (Requirement
/// 2.3-2.4). Fails **closed**: a pinned certificate whose observed source IP is unknown, unparseable,
/// or different from the pin is denied. A certificate without a pin is unaffected.
fn enforce_ip_pin(pinned: Option<IpAddr>, observed: &str) -> Result<(), ApiError> {
    match pinned {
        None => Ok(()),
        Some(want) => match observed.parse::<IpAddr>() {
            Ok(got) if got == want => Ok(()),
            _ => Err(ApiError(Error::access_denied("source ip not permitted"))),
        },
    }
}

#[cfg(test)]
mod ip_pin_tests {
    use super::*;
    use pw_test_support::TestResult;

    fn ip(s: &str) -> TestResult<IpAddr> {
        Ok(s.parse()?)
    }

    #[test]
    fn no_pin_allows_any_source() {
        assert!(enforce_ip_pin(None, "unknown").is_ok());
        assert!(enforce_ip_pin(None, "203.0.113.9").is_ok());
    }

    #[test]
    fn pin_allows_matching_source() -> TestResult {
        assert!(enforce_ip_pin(Some(ip("203.0.113.5")?), "203.0.113.5").is_ok());
        Ok(())
    }

    #[test]
    fn pin_denies_mismatched_source() -> TestResult {
        assert!(enforce_ip_pin(Some(ip("203.0.113.5")?), "203.0.113.6").is_err());
        Ok(())
    }

    #[test]
    fn pin_fails_closed_on_unknown_source() -> TestResult {
        // Trusted client-IP header absent → `client_ip` returns "unknown" → a pinned cert is denied.
        assert!(enforce_ip_pin(Some(ip("203.0.113.5")?), "unknown").is_err());
        assert!(enforce_ip_pin(Some(ip("203.0.113.5")?), "").is_err());
        Ok(())
    }
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve and validate the caller's identity from the proxy-injected verified-certificate header.
/// The proxy CA-verifies the client cert at TLS and strips any client-supplied copy, so this is the
/// only trusted identity source; a request body or bearer token is never consulted (Requirement
/// 1.1-1.5). Emits `auth.failure` on rejection.
async fn authed_identity(state: &AuthState, headers: &HeaderMap) -> Result<CertIdentity, ApiError> {
    match identity_from_trusted_header(headers) {
        Ok(id) => {
            if id.is_expired(SystemTime::now()) {
                emit(
                    state,
                    AuditEvent::new(events::AUTH_FAILURE).with("reason", "cert_expired"),
                )
                .await;
                return Err(ApiError(Error::access_denied("certificate expired")));
            }
            // Enforce source-IP pinning against the trusted, proxy-set client IP (fail closed).
            if let Err(e) = enforce_ip_pin(id.pinned_ip, &client_ip(headers)) {
                emit(
                    state,
                    AuditEvent::new(events::AUTH_FAILURE).with("reason", "ip_pin_mismatch"),
                )
                .await;
                return Err(e);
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

/// Resolve the effective session TTL for a caller: clamp the requested `secs` to the minimum of the
/// global cap `global` and every `session_ttl` declared on the caller's `roles`
/// (specs/per-session-mfa-and-ttl; REQ-127/128/130/131). Fails closed if the role store cannot be
/// consulted (REQ-132) — the `?` surfaces the store error as a denied request rather than issuing an
/// over-long credential on incomplete policy.
async fn effective_ttl(
    state: &AuthState,
    roles: &[String],
    secs: u64,
    global: Duration,
) -> Result<Duration, ApiError> {
    let cap = pw_rbac::effective_session_cap(roles, state.roles.as_ref(), global).await?;
    Ok(cap_ttl(Duration::from_secs(secs), cap, cap))
}

// --- join ------------------------------------------------------------------------------------

// Axum's concrete response is the handler error contract; boxing it would add an allocation to
// every rejected join solely to reduce the Result enum's stack size.
#[allow(clippy::result_large_err)]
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

    // Method routing: `"kubernetes"` verifies the SA JWT carried in `token`; anything else (absent or
    // `"token"`) is the existing secret-token path, unchanged (specs/kubernetes-serviceaccount-join;
    // REQ-161). Both lanes converge on a `Granted` and share the cert-issuance path below.
    let granted = if req.method.as_deref() == Some("kubernetes") {
        match &state.k8s_join {
            None => {
                // The method was requested but the cluster does not offer it (REQ-162).
                state.rate.record_failure(&ip);
                emit(
                    &state,
                    AuditEvent::new(events::BOT_JOIN_FAILURE)
                        .with("reason", "k8s_join_not_configured"),
                )
                .await;
                return Err(
                    ApiError(Error::access_denied("k8s_join_not_configured")).into_response()
                );
            }
            Some(k8s) => match k8s.validate(&req.token, SystemTime::now()) {
                Ok(grant) => {
                    // Success audit records the method and the verified ServiceAccount subject, never
                    // the JWT (REQ-164).
                    emit(
                        &state,
                        AuditEvent::new(events::DELEGATED_JOIN)
                            .with("method", "kubernetes")
                            .with("subject", &grant.subject),
                    )
                    .await;
                    grant.granted
                }
                Err(e) => {
                    // `e` is a fixed reason token, never the JWT (REQ-165).
                    state.rate.record_failure(&ip);
                    emit(
                        &state,
                        AuditEvent::new(events::BOT_JOIN_FAILURE).with("reason", e.to_string()),
                    )
                    .await;
                    return Err(ApiError(e).into_response());
                }
            },
        }
    } else {
        let ctx = JoinCtx {
            token: req.token.clone(),
            node_name: req.node_name.clone(),
            bot_name: req.bot_name.clone(),
        };
        match state.validator.validate(ctx).await {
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
        }
    };
    state.rate.record_success(&ip);

    let is_bot = req.bot_name.is_some();
    let username = req
        .bot_name
        .clone()
        .or_else(|| req.node_name.clone())
        .unwrap_or_else(|| "instance".to_string());

    // Persist the bot record (authority for permitted impersonation roles, Req 8.1) and establish a
    // fresh bot-instance at generation 1. The join cert is bound to that instance so every later
    // renewal can compare-and-swap the generation and detect a cloned credential
    // (teleport-parity-hardening Req 1.2). A non-bot join has no instance.
    let bot_instance = if let Some(bot_name) = &req.bot_name {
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

        // 256-bit instance id; fail closed if the RNG fails rather than reuse a constant.
        let instance_id = match pw_adminops::random_token() {
            Ok(id) => id,
            Err(e) => return Err(ApiError(e).into_response()),
        };
        let instance = BotInstance {
            bot_name: bot_name.clone(),
            instance_id: instance_id.clone(),
            generation: 1,
            created: SystemTime::now(),
            last_renewal: SystemTime::now(),
        };
        let ivalue = match serde_json::to_vec(&instance) {
            Ok(v) => v,
            Err(e) => {
                return Err(ApiError(Error::internal(format!("bot instance: {e}"))).into_response())
            }
        };
        // `create` is insert-if-absent: a fresh instance id must not already exist.
        if let Err(e) = state
            .backend
            .create(Item::new(bot_instance_key(bot_name, &instance_id), ivalue))
            .await
        {
            return Err(ApiError(e).into_response());
        }
        Some(instance_id)
    } else {
        None
    };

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
            bot_instance: bot_instance.clone(),
            generation: bot_instance.as_ref().map(|_| 1),
            mfa_verified: false,
            route_to_database: None,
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
    let requested_type = match headers.get("x-ca-type") {
        Some(value) => value.to_str().map_err(|error| {
            ApiError(Error::bad_parameter(format!("x-ca-type header: {error}")))
        })?,
        None => "tls",
    };
    let t = match requested_type {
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
        return Err(ApiError(Error::access_denied(
            "certificate is not renewable",
        )));
    }
    state.locks.check(&id.identity.username).await?;

    // A renewable (bot) certificate advances its generation counter on every re-issue; a stale
    // generation means the credential was cloned, which locks the bot (teleport-parity-hardening
    // Req 1.3-1.6). Non-renewable certs carry no generation (Req 1.7).
    let generation = if id.renewable {
        Some(advance_generation(&state, &id).await?)
    } else {
        None
    };

    let ttl = effective_ttl(&state, &id.identity.roles, req.ttl_secs, state.caps.renewal).await?;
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
            bot_instance: if id.renewable {
                id.bot_instance.clone()
            } else {
                None
            },
            generation,
            mfa_verified: false,
            route_to_database: None,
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

/// Step-up MFA issuance request: a single-use WebAuthn assertion plus the desired TTL. The username
/// is never taken from the body — it is the authenticated caller's (REQ-139-style binding).
#[derive(serde::Deserialize)]
pub struct MfaIssueReq {
    pub challenge_id: String,
    pub response: pw_webauthn::AssertionResponse,
    #[serde(default)]
    pub ttl_secs: u64,
}

/// `POST /auth/v1/issue/mfa` — per-session MFA step-up issuance (specs/per-session-mfa-and-ttl). The
/// caller, authenticated by their existing certificate, proves presence with a single-use WebAuthn
/// assertion; on success a fresh, short-lived, non-renewable TLS user certificate carrying the
/// `MFAVerified` claim is issued for the SAME identity (REQ-133). A failed / expired / reused
/// challenge denies and emits `auth.failure` without leaking assertion material (REQ-134/148); the
/// claim is never emitted on the ordinary path (REQ-137).
pub async fn issue_tls_mfa(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<MfaIssueReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    // Delegate the assertion check to the WebAuthn manager, which enforces signature, challenge match,
    // single-use consumption, and expiry (verified exhaustively in pw-webauthn).
    if let Err(e) = state
        .webauthn
        .verify(&id.identity.username, &req.challenge_id, req.response)
        .await
    {
        emit(
            &state,
            AuditEvent::new(events::AUTH_FAILURE)
                .with("reason", "mfa_step_up_failed")
                .with("user", &id.identity.username),
        )
        .await;
        return Err(ApiError(e));
    }
    let ttl = effective_ttl(&state, &id.identity.roles, req.ttl_secs, state.caps.renewal).await?;
    let pair = state
        .ca
        .issue_tls(TlsCertReq {
            username: id.identity.username.clone(),
            roles: id.identity.roles.clone(),
            traits: id.identity.traits.clone(),
            cluster: state.cluster.clone(),
            ttl,
            // A step-up cert is a fresh short-lived credential, never a renewable/bot cert.
            renewable: false,
            bot_name: None,
            pinned_ip: id.pinned_ip,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: true,
            route_to_database: None,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::MFA_VERIFIED).with("user", &id.identity.username),
    )
    .await;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
    }))
}

/// Compare-and-swap the bot-instance generation on a renewable-cert renewal, detecting a cloned
/// credential (teleport-parity-hardening Req 1.3-1.6). Returns the new generation to embed in the
/// renewed certificate. Fails closed: a missing instance binding or an unreadable record denies.
async fn advance_generation(state: &AuthState, id: &CertIdentity) -> Result<u64, Error> {
    let bot = id.identity.username.clone();
    let instance = id
        .bot_instance
        .clone()
        .ok_or_else(|| Error::access_denied("renewable certificate is missing a bot instance"))?;
    let key = bot_instance_key(&bot, &instance);

    // Fail closed: an unreadable instance record denies the renewal rather than issuing (Req 1.6).
    let item = state
        .backend
        .get(&key)
        .await
        .map_err(|e| Error::access_denied(format!("bot instance unavailable: {e}")))?;
    let stored: BotInstance = serde_json::from_slice(&item.value)
        .map_err(|e| Error::internal(format!("bot instance decode: {e}")))?;

    // A generation that does not match the stored value is a credential renewed from a stale/cloned
    // generation: lock the bot and audit the suspected theft, then deny (Req 1.3, 1.5).
    if id.generation != Some(stored.generation) {
        lock_and_audit_theft(state, &bot, &instance, stored.generation, id.generation).await;
        return Err(Error::access_denied(
            "credential generation mismatch; bot locked",
        ));
    }

    let next = stored.generation + 1;
    let updated = BotInstance {
        generation: next,
        last_renewal: SystemTime::now(),
        ..stored
    };
    let replace = Item::new(
        key.clone(),
        serde_json::to_vec(&updated)
            .map_err(|e| Error::internal(format!("bot instance encode: {e}")))?,
    );

    // Atomic CAS on the read revision: two concurrent renewals of the same generation cannot both
    // succeed (Req 1.4).
    match state.backend.compare_and_swap(item, replace).await {
        Ok(_) => Ok(next),
        Err(_) => {
            // Lost the race. If the current stored generation no longer matches this cert, a second
            // renewal of the same generation happened — a clone: lock + deny. Otherwise transient.
            let cur_item = state
                .backend
                .get(&key)
                .await
                .map_err(|e| Error::unavailable(format!("bot instance unavailable: {e}")))?;
            let cur: BotInstance = serde_json::from_slice(&cur_item.value)
                .map_err(|e| Error::internal(format!("bot instance decode: {e}")))?;
            if id.generation != Some(cur.generation) {
                lock_and_audit_theft(state, &bot, &instance, cur.generation, id.generation).await;
                Err(Error::access_denied(
                    "credential generation mismatch; bot locked",
                ))
            } else {
                Err(Error::unavailable("generation update conflict; retry"))
            }
        }
    }
}

/// Lock the bot and emit a durable `CREDENTIAL_THEFT` audit event (Req 1.5). Best-effort lock create;
/// the caller denies regardless, and the persisted lock fails all subsequent access and renewals.
async fn lock_and_audit_theft(
    state: &AuthState,
    bot: &str,
    instance: &str,
    expected: u64,
    observed: Option<u64>,
) {
    if let Err(error) = state
        .locks
        .create(Lock::new(
            bot,
            "credential theft suspected: bot certificate generation mismatch",
        ))
        .await
    {
        tracing::error!(%error, bot, instance, "failed to persist credential-theft lock");
    }
    emit(
        state,
        AuditEvent::new(events::CREDENTIAL_THEFT)
            .with("bot", bot)
            .with("instance", instance)
            .with("expected_generation", expected.to_string())
            .with(
                "observed_generation",
                observed
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "none".into()),
            ),
    )
    .await;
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
    let ttl = effective_ttl(
        &state,
        &id.identity.roles,
        req.ttl_secs,
        state.caps.ssh_user,
    )
    .await?;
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

/// Render a kubeconfig (YAML) embedding the client certificate, its key, and the cluster CA, targeting
/// the kube access listener at `server` (Requirement 12.3). Pure, so it is unit-testable.
fn render_kubeconfig(
    cluster: &str,
    server: &str,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    username: &str,
) -> String {
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    format!(
        "apiVersion: v1
kind: Config
clusters:
- name: {cluster}
  cluster:
    server: https://{server}
    certificate-authority-data: {ca}
contexts:
- name: {cluster}
  context:
    cluster: {cluster}
    user: {username}
current-context: {cluster}
users:
- name: {username}
  user:
    client-certificate-data: {cert}
    client-key-data: {key}
",
        ca = b64(ca_pem),
        cert = b64(cert_pem),
        key = b64(key_pem),
    )
}

/// `POST /kube/v1/kubeconfig` — issue a short-lived client certificate for the authenticated caller
/// and return a ready-to-use kubeconfig embedding it (Requirement 12.3). The certificate carries the
/// caller's roles, so the kube access listener's RBAC check + impersonation apply. Returns `503` when
/// the kube access service is not configured on this cluster.
pub async fn kube_kubeconfig(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    body: Option<Json<KubeconfigReq>>,
) -> ApiResult<KubeconfigResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    let server = state.kube_public_addr.clone().ok_or_else(|| {
        ApiError(Error::unavailable(
            "kube access is not configured on this cluster",
        ))
    })?;
    let ttl = req_ttl(req.ttl_secs, state.caps.renewal);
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
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
        })
        .await?;
    let ca_pem = state
        .ca
        .ca_certs(CaType::Tls)
        .await?
        .into_iter()
        .next()
        .unwrap_or_default();
    let kubeconfig = render_kubeconfig(
        &state.cluster,
        &server,
        &ca_pem,
        &pair.cert_pem,
        &pair.key_pem,
        &id.identity.username,
    );
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "kube"),
    )
    .await;
    Ok(Json(KubeconfigResp { kubeconfig }))
}

#[cfg(test)]
mod kubeconfig_tests {
    use super::*;

    #[test]
    fn render_embeds_server_context_and_b64_material() {
        let yaml = render_kubeconfig(
            "prod",
            "kube.example:3026",
            "CA-PEM",
            "CERT-PEM",
            "KEY-PEM",
            "alice",
        );
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
        assert!(yaml.contains("server: https://kube.example:3026"), "{yaml}");
        assert!(yaml.contains("current-context: prod"));
        assert!(yaml.contains("user: alice"));
        assert!(yaml.contains(&format!("client-certificate-data: {}", b64("CERT-PEM"))));
        assert!(yaml.contains(&format!("client-key-data: {}", b64("KEY-PEM"))));
        assert!(yaml.contains(&format!("certificate-authority-data: {}", b64("CA-PEM"))));
    }
}

pub async fn issue_jwt_app(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<IssueJwtReq>,
) -> ApiResult<JwtResp> {
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    let ttl = effective_ttl(&state, &id.identity.roles, req.ttl_secs, state.caps.app_jwt).await?;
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
        return Err(ApiError(Error::access_denied(
            "requested roles not permitted",
        )));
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
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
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
        if let Err(e) = state.checker.check_app_access(
            &id.identity,
            &pw_rbac::App {
                name: req.app_name.clone(),
                labels: Default::default(),
            },
        ) {
            // Distinguish an MFA-required denial from an ordinary RBAC denial in the audit log
            // (specs/per-session-mfa-and-ttl; REQ-147).
            emit(
                &state,
                AuditEvent::new(denial_audit_kind(&e))
                    .with("user", &id.identity.username)
                    .with("app", &req.app_name),
            )
            .await;
            return Err(ApiError(e));
        }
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
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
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

/// Issue a database-scoped certificate from the current reviewed resource policy.
///
/// Resource resolution, lock and RBAC checks happen before the admission record is persisted or a
/// certificate is minted. The certificate carries no mapped upstream username or credential.
pub async fn issue_database(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<IssueDatabaseReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let stored = store.get(&req.resource).await?;
    let resource = stored.resource;
    if !resource.enabled {
        return Err(ApiError(Error::access_denied(
            "database resource is disabled",
        )));
    }
    state
        .checker
        .check_access(
            &id.identity,
            pw_rbac::ResourceKind::Database,
            pw_rbac::Action::Connect,
            &pw_rbac::Labels::new(),
        )
        .map_err(ApiError)?;
    let traits: Vec<(&str, &str)> = id
        .identity
        .traits
        .iter()
        .flat_map(|(name, values)| values.iter().map(|value| (name.as_str(), value.as_str())))
        .collect();
    if resource.resolve_upstream_user(&traits).is_none() {
        return Err(ApiError(Error::access_denied(
            "database identity mapping does not authorize this user",
        )));
    }
    let session_id = if req.session_id.is_empty() {
        random_id()
    } else {
        req.session_id
    };
    let ttl = req_ttl(
        req.ttl_secs,
        Duration::from_secs(resource.session_policy.max_ttl_secs),
    );
    let protocol = match resource.protocol {
        pw_database::DatabaseProtocol::PostgreSql => "postgresql",
        pw_database::DatabaseProtocol::MySql => "mysql",
    };
    let admission = serde_json::json!({
        "user": id.identity.username,
        "resource": resource.name,
        "protocol": protocol,
    });
    state
        .backend
        .create(
            Item::new(
                format!("/database_admissions/{session_id}"),
                serde_json::to_vec(&admission)
                    .map_err(|e| Error::internal(format!("database admission encode: {e}")))?,
            )
            .with_expiry(SystemTime::now() + ttl),
        )
        .await?;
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
            route_to_app: None,
            route_to_database: Some(RouteToDatabase {
                resource: resource.name,
                protocol: protocol.into(),
                session_id,
            }),
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: id.identity.mfa_verified,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "database"),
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
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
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
    let roles = merge_group_roles(&state, &req.username, req.roles).await?;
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
        state.backend.delete(&login_token_key(&id)).await?;
    }
    Ok(Json(token))
}

pub async fn fulfill_login_token(
    State(state): State<Arc<AuthState>>,
    Path(id): Path<String>,
    Json(req): Json<FulfillReq>,
) -> Result<StatusCode, ApiError> {
    // Must still exist (not expired).
    let _existing = state.backend.get(&login_token_key(&id)).await?;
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

// --- auto-upgrade registry (Requirement 15) -------------------------------------------------

#[derive(serde::Deserialize)]
pub struct SetVersionReq {
    pub kind: String,
    pub version: String,
}

/// Advertise the approved target version for an agent kind (admin only, Requirement 15.3).
pub async fn upgrade_set_version(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<SetVersionReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_adminops::upgrades::set_target_version(&state.backend, &req.kind, &req.version).await?;
    if let Err(error) = state
        .audit
        .emit(
            pw_audit::AuditEvent::new("upgrade.version_set")
                .with("actor", &admin.identity.username)
                .with("kind", &req.kind)
                .with("version", &req.version),
        )
        .await
    {
        tracing::warn!(%error, "upgrade version audit emission failed");
    }
    Ok(StatusCode::OK)
}

#[derive(serde::Deserialize)]
pub struct RegisterArtifactReq {
    pub kind: String,
    pub version: String,
    /// The artifact bytes, base64-encoded.
    pub artifact_b64: String,
}

/// Register a cluster-signed upgrade artifact (admin only, Requirement 15.4). The bytes are signed
/// with the CA JWT key before persistence.
pub async fn upgrade_register_artifact(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterArtifactReq>,
) -> ApiResult<pw_upgrade::ArtifactMeta> {
    let admin = require_admin(&state, &headers).await?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(req.artifact_b64.as_bytes())
        .map_err(|e| ApiError(Error::bad_parameter(format!("artifact base64: {e}"))))?;
    let (jwt_priv, _) = state.ca.jwt_keys()?;
    let meta = pw_adminops::upgrades::register_artifact(
        &state.backend,
        &jwt_priv,
        &req.kind,
        &req.version,
        &bytes,
    )
    .await?;
    if let Err(error) = state
        .audit
        .emit(
            pw_audit::AuditEvent::new("upgrade.artifact_registered")
                .with("actor", &admin.identity.username)
                .with("kind", &req.kind)
                .with("version", &req.version),
        )
        .await
    {
        tracing::warn!(%error, "upgrade artifact audit emission failed");
    }
    Ok(Json(meta))
}

/// The advertised target version for a kind — any authenticated identity (an agent) may read its
/// own target so it can decide whether to upgrade.
pub async fn upgrade_get_version(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(kind): Path<String>,
) -> ApiResult<Option<pw_upgrade::TargetVersion>> {
    authed_identity(&state, &headers).await?;
    let tv = pw_adminops::upgrades::get_target_version(&state.backend, &kind).await?;
    Ok(Json(tv))
}

/// The signed metadata for a specific artifact. Any authenticated identity (not only agents of that
/// kind) may fetch it: an upgrade artifact is a cluster-signed, non-secret binary that every agent
/// must be able to retrieve, and its integrity — not its confidentiality — is what matters, guaranteed
/// by the signature the agent verifies against the pinned CA JWT key before applying.
pub async fn upgrade_get_artifact(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path((kind, version)): Path<(String, String)>,
) -> ApiResult<Option<pw_upgrade::ArtifactMeta>> {
    authed_identity(&state, &headers).await?;
    let meta = pw_adminops::upgrades::get_artifact(&state.backend, &kind, &version).await?;
    Ok(Json(meta))
}

// --- admin operations (locks, CA rotation, audit search) ------------------------------------

async fn require_admin(state: &AuthState, headers: &HeaderMap) -> Result<CertIdentity, ApiError> {
    let id = authed_identity(state, headers).await?;
    if !id.identity.roles.iter().any(|r| r == "admin") {
        return Err(ApiError(Error::access_denied("admin role required")));
    }
    Ok(id)
}

/// Authorize a SCIM provisioning caller by a shared bearer token, compared **constant-time**. SCIM
/// IdPs present `Authorization: Bearer <token>` rather than a cluster certificate; the token is a
/// configured provisioning secret. Fails **closed**: if no token is configured, or the presented one
/// is absent or does not match, the request is denied (Requirement 3.1-3.2). The proxy does not strip
/// `Authorization`, so this header reaches the auth service intact.
/// Constant-time byte-slice equality (unequal lengths return false; only the length may leak). Used
/// so SCIM token verification does not leak the secret via timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn require_scim(state: &AuthState, headers: &HeaderMap) -> Result<(), ApiError> {
    let configured = state.scim_token.as_deref().filter(|t| !t.is_empty());
    let presented = match headers.get(http::header::AUTHORIZATION) {
        Some(value) => match value.to_str() {
            Ok(text) => text.strip_prefix("Bearer ").map(str::trim),
            Err(error) => {
                tracing::warn!(%error, "SCIM authorization header is not valid text");
                None
            }
        },
        None => None,
    };
    let ok = match (configured, presented) {
        (Some(want), Some(got)) => ct_eq(want.as_bytes(), got.as_bytes()),
        _ => false,
    };
    if !ok {
        emit(
            state,
            AuditEvent::new(events::AUTH_FAILURE).with("reason", "scim_unauthorized"),
        )
        .await;
        return Err(ApiError(Error::unauthenticated(
            "scim provisioning token required",
        )));
    }
    Ok(())
}

pub async fn create_lock(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<LockReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    // NOTE: when the websession Manager is wired into AuthState, also revoke_all(req.target) here so
    // active browser sessions die synchronously (Requirement 5.6).
    pw_adminops::locks::create(
        &state.locks,
        &state.audit,
        &admin.identity.username,
        &req.target,
        &req.reason,
        req.ttl_secs,
    )
    .await?;
    Ok(StatusCode::OK)
}

pub async fn delete_lock(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(target): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_adminops::locks::delete(
        &state.locks,
        &state.audit,
        &admin.identity.username,
        &target,
    )
    .await?;
    Ok(StatusCode::OK)
}

/// `POST /auth/v1/roles` — create an editable RBAC role (admin only). Mirrors the console's
/// create-role so the same role catalog can be managed from `pathwardctl`.
pub async fn create_role(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(role): Json<pw_rbac::Role>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_adminops::roles::create(&state.roles, &state.audit, &admin.identity.username, role).await?;
    Ok(StatusCode::CREATED)
}

/// `GET /auth/v1/roles` — list every role (admin only).
pub async fn list_roles(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<pw_rbac::Role>>, ApiError> {
    require_admin(&state, &headers).await?;
    let roles = pw_adminops::roles::list(&state.roles).await?;
    Ok(Json(roles.into_iter().map(|sr| sr.role).collect()))
}

/// `DELETE /auth/v1/roles/:name` — delete an editable role (admin only). The store rejects deleting
/// an immutable (built-in/config) role.
pub async fn delete_role(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_adminops::roles::delete(&state.roles, &state.audit, &admin.identity.username, &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /auth/v1/relays` — provision a relay (the CLI door). Identical logic to the web console's
/// `POST /admin/v1/relays`: both delegate to the shared `adminops::relays::provision_relay` core
/// (Requirement 4, 9). Admin only.
pub async fn provision_relay(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<RelayProvisionReq>,
) -> ApiResult<RelayProvisionResp> {
    let admin = require_admin(&state, &headers).await?;
    let proxy = pw_adminops::relays::ProxyParams {
        proxy_addr: state.proxy_public_addr.clone(),
        proxy_sni: state.proxy_sni.clone(),
    };
    // Shared core audits (relay.created + relay.token_minted) with the `actor` field, identical to
    // the web console door.
    let out = pw_adminops::relays::provision_relay(
        &state.backend,
        &state.audit,
        &admin.identity.username,
        pw_adminops::relays::ProvisionRelayReq {
            node_name: req.node_name,
            roles: req.roles,
            apps: req.apps,
            ttl_secs: req.ttl_secs,
            multi_use: req.multi_use,
        },
        &proxy,
    )
    .await?;
    Ok(Json(RelayProvisionResp {
        token: out.token,
        yaml: out.yaml,
    }))
}

/// `GET /auth/v1/relays/defs` — list stored relay definitions (admin only).
pub async fn list_relay_defs(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<Vec<pw_adminops::relays::RelayDef>> {
    require_admin(&state, &headers).await?;
    Ok(Json(
        pw_adminops::relays::list_relay_defs(&state.backend).await?,
    ))
}

/// `POST /auth/v1/databases` — create a validated database resource. Admin only.
pub async fn create_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(resource): Json<pw_database::DatabaseResource>,
) -> ApiResult<DatabaseResourceResp> {
    let admin = require_admin(&state, &headers).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let created = pw_adminops::database_resources::create(
        &store,
        &state.audit,
        &admin.identity.username,
        resource,
    )
    .await?;
    Ok(Json(created.into()))
}

/// `GET /auth/v1/databases` — list configured database resources. Admin only.
pub async fn list_database_resources(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<Vec<DatabaseResourceResp>> {
    require_admin(&state, &headers).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let resources = pw_adminops::database_resources::list(&store).await?;
    Ok(Json(resources.into_iter().map(Into::into).collect()))
}

/// `PUT /auth/v1/databases/:name` — replace a resource if the caller's revision is current.
pub async fn update_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(request): Json<DatabaseResourceUpdateReq>,
) -> ApiResult<DatabaseResourceResp> {
    let admin = require_admin(&state, &headers).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let updated = pw_adminops::database_resources::update(
        &store,
        &state.audit,
        &admin.identity.username,
        &name,
        &request.revision,
        request.resource,
    )
    .await?;
    Ok(Json(updated.into()))
}

/// `POST /auth/v1/databases/:name/disable` — disable a resource at the reviewed revision.
pub async fn disable_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(request): Json<DatabaseResourceDeleteReq>,
) -> ApiResult<DatabaseResourceResp> {
    let admin = require_admin(&state, &headers).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let disabled = pw_adminops::database_resources::disable(
        &store,
        &state.audit,
        &admin.identity.username,
        &name,
        &request.revision,
    )
    .await?;
    Ok(Json(disabled.into()))
}

/// `DELETE /auth/v1/databases/:name` — tombstone a reviewed resource. Admin only.
pub async fn delete_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(request): Json<DatabaseResourceDeleteReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    pw_adminops::database_resources::delete(
        &store,
        &state.audit,
        &admin.identity.username,
        &name,
        &request.revision,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
    let events = pw_adminops::audit_ops::search(&state.audit, query.kind, query.limit).await?;
    Ok(Json(events))
}

/// Role a caller must bear to ship audit events over `POST /auth/v1/audit` (the REMOTE kube relay).
const KUBE_RELAY_ROLE: &str = "kube-relay";

/// Event kinds a kube relay may ship. Restricting the set stops a relay credential from forging
/// unrelated audit records (e.g. `lock.created`, `cert.issued`).
fn is_shippable_kube_kind(kind: &str) -> bool {
    matches!(
        kind,
        events::KUBE_EXEC | events::KUBE_EXEC_END | events::KUBE_PORTFORWARD
    )
}

/// `POST /auth/v1/audit` — a REMOTE kube relay ships an exec/port-forward audit event into the durable
/// cluster audit log, so remote-path access records land alongside co-located access (Requirement
/// 12.4). Authenticated by the relay's proxy-verified certificate: only a caller bearing the
/// `kube-relay` role may ingest, and only the kube exec/port-forward event kinds are accepted. The
/// event's id is cleared (the store assigns the authoritative one) and it is tagged with the
/// authenticated relay identity (`relay` field) for provenance.
pub async fn ingest_audit(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(mut event): Json<AuditEvent>,
) -> Result<StatusCode, ApiError> {
    let id = authed_identity(&state, &headers).await?;
    if !id.identity.roles.iter().any(|r| r == KUBE_RELAY_ROLE) {
        return Err(ApiError(Error::access_denied("kube-relay role required")));
    }
    if !is_shippable_kube_kind(&event.kind) {
        return Err(ApiError(Error::bad_parameter(format!(
            "audit kind not shippable by a relay: {}",
            event.kind
        ))));
    }
    event.id = None;
    event
        .fields
        .insert("relay".to_string(), id.identity.username.clone());
    emit(&state, event).await;
    Ok(StatusCode::ACCEPTED)
}

// --- trusted clusters (federation) -----------------------------------------------------------

/// `POST /auth/v1/federation/tokens` — admin mints a single-use trusted-cluster join token,
/// returned exactly once (Requirement 1.1). Refused when the CA is not persistent (Requirement 14.3).
/// Shares the `adminops::federation::mint_token` core with the web console.
pub async fn federation_mint_token(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    body: Option<Json<FederationTokenReq>>,
) -> ApiResult<FederationTokenResp> {
    let admin = require_admin(&state, &headers).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let token = pw_adminops::federation::mint_token(
        &state.fed_tokens,
        &state.audit,
        &admin.identity.username,
        state.persistent_ca,
        req.ttl_secs,
    )
    .await?;
    Ok(Json(FederationTokenResp {
        token,
        cluster_name: state.cluster.clone(),
        root_addr: state.proxy_public_addr.clone(),
        tunnel_addr: state.proxy_public_addr.clone(),
    }))
}

/// `POST /auth/v1/federation/join` — a leaf joins this root. The token is taken from the
/// `x-federation-token` header (kept out of the request body), validated single-use, then the root
/// records the remote cluster and returns its public CAs (Requirement 2.3–2.5). Fail-closed and
/// generic on token errors (Requirement 1.5).
// Axum's concrete response is the handler error contract; boxing it would add an allocation to
// every rejected join solely to reduce the Result enum's stack size.
#[allow(clippy::result_large_err)]
pub async fn federation_join(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<pw_federation::JoinRequest>,
) -> Result<Json<pw_federation::JoinAccepted>, Response> {
    let ip = client_ip(&headers);
    if !state.rate.check(&ip) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited").into_response());
    }
    if !state.persistent_ca {
        return Err(ApiError(Error::bad_parameter(
            "trusted clusters require a persistent CA",
        ))
        .into_response());
    }
    // Validate the leaf's claimed name and CA bundle *before* consuming the single-use token, so an
    // ill-formed request cannot burn a valid token without establishing trust (Requirement 2.6).
    if let Err(e) = pw_federation::validate_cluster_name(&req.leaf_name) {
        return Err(ApiError(e).into_response());
    }
    if req.leaf_host_ca_pems.is_empty()
        || req.leaf_host_ca_pems.len() > pw_federation::MAX_PEER_CA_PEMS
    {
        return Err(ApiError(Error::bad_parameter("invalid leaf host CA bundle")).into_response());
    }
    let token = match headers.get("x-federation-token") {
        Some(value) => match value.to_str() {
            Ok(token) if !token.is_empty() => Some(token),
            Ok(_) => None,
            Err(error) => {
                tracing::warn!(%error, "federation token header is not valid text");
                None
            }
        },
        None => None,
    };
    let token = match token {
        Some(t) => t,
        None => {
            state.rate.record_failure(&ip);
            emit(
                &state,
                AuditEvent::new(events::FEDERATION_JOIN_FAILURE).with("reason", "missing_token"),
            )
            .await;
            return Err(ApiError(Error::access_denied("invalid join token")).into_response());
        }
    };
    if let Err(e) = state.fed_tokens.consume(token, SystemTime::now()).await {
        state.rate.record_failure(&ip);
        emit(
            &state,
            AuditEvent::new(events::FEDERATION_JOIN_FAILURE).with("reason", "invalid_token"),
        )
        .await;
        return Err(ApiError(e).into_response());
    }
    state.rate.record_success(&ip);

    // In pathwarden the TLS CA signs both user and host certificates, so it serves as both the
    // user CA (validate routed user certs) and host CA (authenticate the root proxy) for the leaf.
    let ca_pems = match state.ca.ca_certs(CaType::Tls).await {
        Ok(c) => c,
        Err(e) => return Err(ApiError(e).into_response()),
    };
    let leaf_name = req.leaf_name.clone();
    let accepted = match pw_federation::accept_leaf(
        &state.trust,
        req,
        ca_pems.clone(),
        ca_pems,
        SystemTime::now(),
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            emit(
                &state,
                AuditEvent::new(events::FEDERATION_JOIN_FAILURE).with("leaf", &leaf_name),
            )
            .await;
            return Err(ApiError(e).into_response());
        }
    };
    emit(
        &state,
        AuditEvent::new(events::FEDERATION_JOINED).with("leaf", &leaf_name),
    )
    .await;
    Ok(Json(accepted))
}

/// `POST /auth/v1/issue/tls/cluster` — a user requests a certificate to reach a resource in a leaf
/// cluster. The root applies its cluster-access gate (Requirement 8.2) before issuing a cert that
/// carries `route_to_cluster` (and an optional `route_to_app` for the leaf resource).
pub async fn issue_tls_cluster(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<IssueClusterReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    state.locks.check(&id.identity.username).await?;
    if req.cluster.is_empty() {
        return Err(ApiError(Error::bad_parameter("cluster must not be empty")));
    }
    // Root-side gate: may this user route to the named leaf at all (Requirement 8.2)?
    pw_federation::cluster_route_allowed(&*state.checker, &id.identity, &req.cluster)?;

    let ttl = req_ttl(req.ttl_secs, state.caps.app_cert);
    let route_to_app = match req.app.as_ref() {
        Some(app) => {
            let session_id = pw_adminops::random_token()?;
            Some(RouteToApp {
                name: app.clone(),
                session_id: session_id[..16.min(session_id.len())].to_string(),
                target_port: 0,
                cluster: req.cluster.clone(),
            })
        }
        None => None,
    };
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
            pinned_ip: id.pinned_ip,
            route_to_app,
            route_to_cluster: Some(req.cluster.clone()),
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
        })
        .await?;
    emit(
        &state,
        AuditEvent::new(events::CERT_ISSUED)
            .with("user", &id.identity.username)
            .with("cert_type", "tls")
            .with("route_to_cluster", &req.cluster),
    )
    .await;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
    }))
}

/// `POST /auth/v1/federation/trusted` — leaf admin establishes trust with a root (the leaf side of
/// the handshake, Requirement 2.1-2.5): TOFU-fetch the root CA, post the leaf host CA + token to the
/// root's join endpoint, then persist the local `TrustedCluster` with the returned root CAs.
pub async fn federation_create_trusted(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<FederationTrustedReq>,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers).await?;
    if !state.persistent_ca {
        return Err(ApiError(Error::bad_parameter(
            "trusted clusters require a persistent CA: start without --dev and with a stable \
             PATHWARD_ENCRYPTION_KEY",
        )));
    }

    // 1. TOFU-fetch the root's CA bundle so subsequent traffic is verified (Requirement 2.2).
    let bootstrap =
        pw_authclient::Client::new(&req.root_proxy_addr, None, None).map_err(ApiError)?;
    let resp = bootstrap
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await
        .map_err(ApiError)?;
    let root_ca: CaCertsResp = serde_json::from_slice(&resp.into_result().map_err(ApiError)?)
        .map_err(|e| ApiError(Error::internal(format!("root ca decode: {e}"))))?;
    if root_ca.certs.is_empty() {
        return Err(ApiError(Error::unavailable(
            "root returned no CA certificates",
        )));
    }
    let root_ca_pem = root_ca.certs.join("\n");

    // 2. Post the leaf's host CA + token to the root, verifying the root against its fetched CA.
    let client =
        pw_authclient::Client::new(&req.root_proxy_addr, None, Some(root_ca_pem.as_bytes()))
            .map_err(ApiError)?;
    let leaf_host_ca_pems = state.ca.ca_certs(CaType::Tls).await.map_err(ApiError)?;
    let join_req = pw_federation::JoinRequest {
        leaf_name: state.cluster.clone(),
        leaf_host_ca_pems,
    };
    let body = serde_json::to_vec(&join_req)
        .map_err(|e| ApiError(Error::internal(format!("join req encode: {e}"))))?;
    let resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/federation/join",
            &body,
            &[
                ("x-federation-token", req.token.as_str()),
                ("content-type", "application/json"),
            ],
        )
        .await
        .map_err(ApiError)?;
    let accepted: pw_federation::JoinAccepted =
        serde_json::from_slice(&resp.into_result().map_err(ApiError)?)
            .map_err(|e| ApiError(Error::internal(format!("join accepted decode: {e}"))))?;

    // 3. Persist the trusted-cluster record locally (Requirement 2.4).
    pw_federation::complete_trusted(
        &state.trust,
        pw_federation::TrustedClusterInput {
            name: req.name.clone(),
            root_proxy_addr: req.root_proxy_addr,
            tunnel_addr: req.tunnel_addr,
            role_map: req.role_map,
        },
        accepted,
        SystemTime::now(),
    )
    .await
    .map_err(ApiError)?;
    emit(
        &state,
        AuditEvent::new(events::FEDERATION_JOINED).with("root", &req.name),
    )
    .await;
    Ok(StatusCode::OK)
}

/// `GET /auth/v1/federation/remote_clusters` — admin lists connected leaves (records only; the
/// console overlays live tunnel status from the relay pool).
pub async fn list_remote_clusters(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<RemoteClustersResp> {
    require_admin(&state, &headers).await?;
    let clusters = state
        .trust
        .list_remote()
        .await?
        .into_iter()
        .map(|rc| RemoteClusterInfo {
            name: rc.name,
            enabled: rc.enabled,
            created_at: unix_secs(rc.created_at),
        })
        .collect();
    Ok(Json(RemoteClustersResp { clusters }))
}

/// `GET /auth/v1/federation/trusted` — leaf admin lists the roots this cluster trusts.
pub async fn list_trusted_clusters(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<TrustedClustersResp> {
    require_admin(&state, &headers).await?;
    let clusters = state
        .trust
        .list_trusted()
        .await?
        .into_iter()
        .map(|tc| TrustedClusterInfo {
            name: tc.name,
            enabled: tc.enabled,
            tunnel_addr: tc.tunnel_addr,
            created_at: unix_secs(tc.created_at),
        })
        .collect();
    Ok(Json(TrustedClustersResp { clusters }))
}

/// `DELETE /auth/v1/federation/trusted/:name` — leaf admin removes trust in a root (Requirement 7.1).
pub async fn delete_trusted_cluster(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_adminops::federation::delete_trusted(
        &state.trust,
        &state.audit,
        &admin.identity.username,
        &name,
    )
    .await?;
    Ok(StatusCode::OK)
}

/// `DELETE /auth/v1/federation/remote_clusters/:name` — admin revokes a leaf (Requirement 7.2).
pub async fn delete_remote_cluster(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_adminops::federation::delete_remote(
        &state.trust,
        &state.audit,
        &admin.identity.username,
        &name,
    )
    .await?;
    Ok(StatusCode::OK)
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
    headers: HeaderMap,
    Path(user): Path<String>,
) -> ApiResult<Vec<pw_webauthn::CredId>> {
    // Authorized only — never an unauthenticated oracle for whether a user has a second factor (Req 3.4).
    require_admin(&state, &headers).await?;
    Ok(Json(state.webauthn.credential_ids(&user).await?))
}

pub async fn wa_has_credentials(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(user): Path<String>,
) -> ApiResult<bool> {
    require_admin(&state, &headers).await?;
    Ok(Json(state.webauthn.has_credentials(&user).await?))
}

pub async fn wa_new_challenge(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<ChallengeReq>,
) -> ApiResult<pw_webauthn::Challenge> {
    require_admin(&state, &headers).await?;
    Ok(Json(state.webauthn.new_challenge(&req.username).await?))
}

pub async fn wa_verify(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(req): Json<WaVerifyReq>,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers).await?;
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
async fn merge_group_roles(
    state: &AuthState,
    username: &str,
    base_roles: Vec<String>,
) -> Result<Vec<String>, ApiError> {
    let items = state
        .backend
        .get_range("/usergroups/default/", "/usergroups/default0", 0)
        .await
        .map_err(ApiError)?;
    let groups: Vec<pw_scim::UserGroup> = items
        .iter()
        .map(|item| {
            serde_json::from_slice(&item.value)
                .map_err(|error| ApiError(Error::internal(format!("usergroup decode: {error}"))))
        })
        .collect::<Result<_, _>>()?;
    // Static config bindings, overlaid with any runtime bindings the admin console has persisted at
    // `/group_bindings/<group>`, so console edits take effect live (specs/admin-console-completion R10).
    let mut bindings = state.group_role_bindings.clone();
    let binding_items = state
        .backend
        .get_range("/group_bindings/", "/group_bindings0", 0)
        .await
        .map_err(ApiError)?;
    for item in binding_items {
        if let Some(group) = item.key.strip_prefix("/group_bindings/") {
            let roles = serde_json::from_slice::<Vec<String>>(&item.value).map_err(|error| {
                ApiError(Error::internal(format!("group binding decode: {error}")))
            })?;
            bindings.insert(group.to_string(), roles);
        }
    }
    let group_roles = pw_scim::resolve_group_roles(&groups, username, &bindings);
    Ok(pw_scim::merge_roles(&base_roles, &group_roles))
}

pub async fn scim_create_user(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(user): Json<pw_scim::ScimUser>,
) -> ApiResult<pw_scim::ScimUser> {
    require_scim(&state, &headers).await?;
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
    headers: HeaderMap,
) -> ApiResult<Vec<pw_scim::ScimUser>> {
    require_scim(&state, &headers).await?;
    let items = state
        .backend
        .get_range("/scim_users/default/", "/scim_users/default0", 0)
        .await?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let user = serde_json::from_slice::<pw_scim::ScimUser>(&item.value)
            .map_err(|error| ApiError(Error::internal(format!("scim user decode: {error}"))))?;
        out.push(user);
    }
    Ok(Json(out))
}

pub async fn scim_delete_user(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_scim(&state, &headers).await?;
    match state.backend.delete(&scim_user_key(&name)).await {
        Ok(()) | Err(Error::NotFound(_)) => Ok(StatusCode::OK),
        Err(e) => Err(ApiError(e)),
    }
}

pub async fn scim_create_group(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(group): Json<pw_scim::UserGroup>,
) -> ApiResult<pw_scim::UserGroup> {
    require_scim(&state, &headers).await?;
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
    headers: HeaderMap,
) -> ApiResult<Vec<pw_scim::UserGroup>> {
    require_scim(&state, &headers).await?;
    let items = state
        .backend
        .get_range("/usergroups/default/", "/usergroups/default0", 0)
        .await?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let group = serde_json::from_slice::<pw_scim::UserGroup>(&item.value)
            .map_err(|error| ApiError(Error::internal(format!("usergroup decode: {error}"))))?;
        out.push(group);
    }
    Ok(Json(out))
}

pub async fn scim_get_group(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<pw_scim::UserGroup> {
    require_scim(&state, &headers).await?;
    let item = state.backend.get(&usergroup_key(&name)).await?;
    let group = serde_json::from_slice(&item.value)
        .map_err(|e| ApiError(Error::internal(format!("usergroup decode: {e}"))))?;
    Ok(Json(group))
}

pub async fn scim_delete_group(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_scim(&state, &headers).await?;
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

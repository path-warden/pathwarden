//! Auth API handlers (Requirements 2, 3, 5, 6, 8, 10, 13).

pub(super) mod candidate;
pub(super) mod workload_control;
use crate::dto::*;
use crate::{token_hash, AuthState};
use axum::extract::{FromRequestParts, Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use http::{HeaderMap, StatusCode};
use pw_adminops::accounts::{AccountDeactivation, AccountLifecycle};
use pw_adminops::okta;
use pw_adminops::relays::{RelayDef, RELAY_DEF_PREFIX};
use pw_audit::{events, AuditEvent, AuditIntent};
use pw_backend::{authority::AdmissionChecks, Batch, Condition, Item, Mutation};
use pw_ca::{
    CaOperationState, CaType, CertPair, Issuer, JwtAppReq, SshHostReq, SshUserReq, TlsCertReq,
};
use pw_credentials::{bot_instance_key, bot_key, BotInstance, BotRecord, Purpose};
use pw_errs::Error;
use pw_identity::{
    cap_ttl, AuthContext, CertIdentity, RouteToApp, RouteToDatabase, TransportContext,
};
use pw_inventory::Resource;
use pw_join::{
    JoinCtx, JoinMethod, JoinOperation, JoinOperationState, JoinOperationStore, JoinPublicOutcome,
    JoinTarget,
};
use pw_locks::Lock;
use sha2::Digest;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[path = "aws_assignment_admin.rs"]
pub(crate) mod aws_assignment_admin;
#[path = "workforce_handlers.rs"]
pub(crate) mod workforce;
#[path = "workforce_admin.rs"]
pub(crate) mod workforce_admin;

/// Request headers carry protocol inputs only. Identity and source binding come exclusively from
/// the TLS adapter's in-process extension; neither reserved headers nor JSON can construct it.
pub(crate) struct AuthRequest {
    pub(crate) headers: HeaderMap,
    pub(crate) transport: Option<TransportContext>,
}

impl AuthRequest {
    pub(crate) fn context(&self) -> Result<&AuthContext, Error> {
        self.transport
            .as_ref()
            .and_then(TransportContext::auth_context)
            .ok_or_else(|| Error::unauthenticated("verified client certificate required"))
    }
}

impl std::ops::Deref for AuthRequest {
    type Target = HeaderMap;

    fn deref(&self) -> &Self::Target {
        &self.headers
    }
}

#[axum::async_trait]
impl<S: Send + Sync> FromRequestParts<S> for AuthRequest {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            headers: parts.headers.clone(),
            transport: parts.extensions.get::<TransportContext>().cloned(),
        })
    }
}

async fn emit(state: &AuthState, ev: AuditEvent) {
    if let Err(error) = state.audit.emit(ev).await {
        tracing::warn!(%error, "auth audit event emission failed");
    }
}


fn app_action_target_digest(
    name: &str,
    target_port: u16,
    session_id: &str,
    cluster: &str,
    ttl_secs: u64,
) -> Result<String, Error> {
    let bytes = serde_json::to_vec(&(name, target_port, session_id, cluster, ttl_secs))
        .map_err(|_| Error::internal("application target encoding"))?;
    Ok(hex::encode(sha2::Sha256::digest(bytes)))
}
/// Scope retries to the authenticated actor and operation kind. The client key is hashed rather
/// than persisted: even a mistakenly supplied credential cannot become audit metadata.
pub(crate) fn audit_operation_id(
    headers: &HeaderMap,
    actor: &str,
    action: &str,
) -> Result<String, Error> {
    use sha2::{Digest, Sha256};
    let key = match headers.get("idempotency-key") {
        Some(value) => {
            let value = value
                .to_str()
                .map_err(|_| Error::bad_parameter("invalid idempotency key"))?;
            if value.is_empty() || value.len() > 128 {
                return Err(Error::bad_parameter("invalid idempotency key"));
            }
            std::borrow::Cow::Borrowed(value)
        }
        None => std::borrow::Cow::Owned(pw_adminops::random_token()?),
    };
    let mut digest = Sha256::new();
    for part in ["auth-operation-v1", actor, action, key.as_ref()] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    Ok(format!("auth:{:x}", digest.finalize()))
}

fn required_operation_id(headers: &HeaderMap, actor: &str, action: &str) -> Result<String, Error> {
    if !headers.contains_key("idempotency-key") {
        return Err(Error::bad_parameter(
            "Idempotency-Key is required for this operation",
        ));
    }
    audit_operation_id(headers, actor, action)
}

/// Issuance recovery belongs to the possessed source, not merely its claimed username.
fn issuance_operation_id(
    request: &AuthRequest,
    actor: &str,
    action: &str,
) -> Result<String, Error> {
    use sha2::{Digest, Sha256};
    let operation = required_operation_id(request, actor, action)?;
    let context = request
        .transport
        .as_ref()
        .and_then(TransportContext::auth_context)
        .ok_or_else(|| Error::unauthenticated("verified client certificate required"))?;
    if context.identity().username != actor {
        return Err(Error::access_denied(
            "issuance actor differs from verified source",
        ));
    }
    let mut digest = Sha256::new();
    for part in [
        "auth-credential-operation-v1",
        context.source_binding(),
        &operation,
    ] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    Ok(format!("auth:{:x}", digest.finalize()))
}

fn join_context(ctx: JoinCtx) -> Result<JoinCtx, Error> {
    ctx.validate()?;
    if matches!(&ctx.target, JoinTarget::TrustedCluster(_)) {
        return Err(Error::access_denied(
            "trusted-cluster enrollment requires the federation endpoint",
        ));
    }
    Ok(ctx)
}

/// Observed transport source for rate limiting and audit; never a caller-supplied header.
fn client_ip(request: &AuthRequest) -> String {
    match request
        .transport
        .as_ref()
        .and_then(TransportContext::source_ip)
    {
        Some(ip) => ip.to_string(),
        None => "unknown".to_owned(),
    }
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Borrow possession-verified certificate facts from the immutable transport context. A long-lived
/// connection must not retain authority after its certificate expires.
pub(crate) async fn authed_identity<'a>(
    state: &AuthState,
    request: &'a AuthRequest,
) -> Result<&'a CertIdentity, ApiError> {
    let context = request
        .transport
        .as_ref()
        .and_then(TransportContext::auth_context);
    let Some(context) = context else {
        emit(
            state,
            AuditEvent::new(events::AUTH_FAILURE).with("reason", "no_client_cert"),
        )
        .await;
        return Err(ApiError(Error::unauthenticated(
            "verified client certificate required",
        )));
    };
    if context.expires_at() <= SystemTime::now() {
        emit(
            state,
            AuditEvent::new(events::AUTH_FAILURE).with("reason", "cert_expired"),
        )
        .await;
        return Err(ApiError(Error::access_denied("certificate expired")));
    }
    let certificate = context.certificate().ok_or_else(|| {
        ApiError(Error::unauthenticated(
            "verified client certificate required",
        ))
    })?;
    if certificate.is_workload_issuer() {
        return Err(ApiError(Error::access_denied(
            "issuer credentials cannot access cluster APIs",
        )));
    }
    if certificate.cluster != state.cluster {
        return Err(ApiError(Error::access_denied(
            "certificate is not a local Auth authority",
        )));
    }
    state
        .backend
        .watermark(certificate.account_authority()?)
        .await
        .map_err(|error| match error {
            Error::AlreadyExists(_) | Error::NotFound(_) => {
                Error::access_denied("certificate account authority changed")
            }
            error => error,
        })?;
    Ok(certificate)
}

async fn delegated_parent(
    state: &AuthState,
    context: &AuthContext,
    username: &str,
) -> Result<(String, String, Vec<Condition>, String, Option<u64>), Error> {
    if context.identity().username != username || context.expires_at() <= SystemTime::now()
        || context.source_expires_at() <= SystemTime::now()
    {
        return Err(Error::access_denied(
            "delegated approval requires a live parent credential",
        ));
    }
    if let Some(fingerprint) = context.certificate_fingerprint() {
        let native = pw_identity::grants::resolve_native_origin(
            &state.backend,
            &state.audit,
            context,
        )
        .await
        .map_err(|_| Error::access_denied("native certificate origin unavailable"))?;
        if state.providers.snapshot().revision(&native.connector_id)
            != native.connector_revision
        {
            return Err(Error::access_denied("native approval provider revision is stale"));
        }
        let origin = pw_ca::credential_origin(
            state.backend.as_ref(),
            state.audit.as_ref(),
            fingerprint,
        )
        .await?;
        if origin.expires <= SystemTime::now() {
            return Err(Error::access_denied("parent credential expired"));
        }
        let mut native_checks = native.fences;
        native_checks.extend(origin.authority_conditions());
        Ok((
            native.provider_subject,
            native.session_id,
            native_checks,
            native.connector_id,
            native.connector_revision,
        ))
    } else {
        let subject = context
            .federated_subject_binding()
            .ok_or_else(|| Error::access_denied("delegated approval requires a verified SSO subject"))?
            .to_owned();
        let origin = state.web_sessions.credential_origin(context).await?;
        Ok((
            subject,
            origin.session_id.clone(),
            origin.checks.conditions().to_vec(),
            context.connector_id().to_owned(),
            context.connector_revision(),
        ))
    }
}
pub(crate) async fn certificate_checks(
    state: &AuthState,
    certificate: &CertIdentity,
) -> Result<AdmissionChecks, Error> {
    let authority = certificate.account_authority()?;
    let mut checks = state
        .locks
        .check_guarded(&certificate.identity.username)
        .await?;
    checks.add_conditions(authority.to_vec());
    Ok(checks)
}

/// Session operations accept a possession-verified caller or a currently valid, source-bound
/// browser session. The manager rechecks policy and subject/admin scope for the requested action.
fn session_source_binding(request: &AuthRequest) -> Result<std::borrow::Cow<'_, str>, ApiError> {
    let transport = request
        .transport
        .as_ref()
        .ok_or_else(|| ApiError(Error::unauthenticated("verified transport required")))?;
    let mut nonce = None;
    for header in request.get_all(http::header::COOKIE) {
        let header = header
            .to_str()
            .map_err(|_| ApiError(Error::unauthenticated("invalid browser binding cookie")))?;
        for pair in header.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                if name == pw_identity::BROWSER_BINDING_COOKIE && nonce.replace(value).is_some() {
                    return Err(ApiError(Error::unauthenticated(
                        "ambiguous browser binding cookie",
                    )));
                }
            }
        }
    }
    match nonce {
        Some(nonce) => transport
            .browser_binding(nonce)
            .map(std::borrow::Cow::Owned)
            .map_err(ApiError),
        None if transport.auth_context().is_some() => {
            Ok(std::borrow::Cow::Borrowed(transport.source_binding()))
        }
        None => Err(ApiError(Error::unauthenticated(
            "initiating browser binding required",
        ))),
    }
}

async fn session_context(
    state: &AuthState,
    request: &AuthRequest,
) -> Result<AuthContext, ApiError> {
    let transport = request
        .transport
        .as_ref()
        .ok_or_else(|| ApiError(Error::unauthenticated("verified transport required")))?;
    if let Some(context) = transport.auth_context() {
        return Ok(context.clone());
    }
    let token = request
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError(Error::unauthenticated("session credential required")))?;
    let validated = state.web_sessions.validate(token).await?;
    if validated.context.source_binding() != session_source_binding(request)?.as_ref() {
        return Err(ApiError(Error::access_denied(
            "session source binding mismatch",
        )));
    }
    Ok(validated.context)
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
) -> Result<(Duration, AdmissionChecks), ApiError> {
    let (cap, checks) = pw_rbac::effective_session_cap(roles, state.roles.as_ref(), global).await?;
    let cap = cap.unwrap_or(global);
    Ok((cap_ttl(Duration::from_secs(secs), cap, cap), checks))
}

// --- join ------------------------------------------------------------------------------------

/// Bootstrap host enrollment, authenticated by a single-use host token.
pub async fn enroll_host(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<HostEnrollReq>,
) -> Result<Json<JoinResp>, JoinRejection> {
    let ip = client_ip(&headers);
    if !state.rate.check(&ip) {
        emit(
            &state,
            AuditEvent::new(events::BOT_JOIN_FAILURE).with("reason", "rate_limited"),
        )
        .await;
        return Err(JoinRejection::RateLimited);
    }
    if req.host_id.is_empty() || req.backend.is_empty() {
        return Err(JoinRejection::Api(Box::new(ApiError(Error::bad_parameter(
            "invalid host enrollment",
        )))));
    }
    let binding = pw_identity::HostBinding {
        host_id: req.host_id.clone(),
        backend: req.backend,
        labels: req.labels,
        profile_sha256: req.profile_sha256,
        generation: 1,
        lease_id: pw_adminops::random_token().map_err(|e| JoinRejection::Api(Box::new(ApiError(e))))?,
    };
    binding
        .validate(&req.host_id)
        .map_err(|e| JoinRejection::Api(Box::new(ApiError(e))))?;
    let ctx = join_context(JoinCtx {
        token: req.token,
        method: JoinMethod::Token,
        target: JoinTarget::Node(req.host_id.clone()),
    })
    .map_err(|e| JoinRejection::Api(Box::new(ApiError(e))))?;
    let operation_id = required_operation_id(&headers, &req.host_id, "host-enroll")
        .map_err(|e| JoinRejection::Api(Box::new(ApiError(e))))?;
    join_with_operation(&state, &ctx, &operation_id, &ip, Some(binding))
        .await
        .map(Json)
        .map_err(|e| JoinRejection::Api(Box::new(ApiError(e))))
}


async fn current_host(
    state: &AuthState,
    certificate: &CertIdentity,
) -> Result<(pw_identity::HostBinding, Item, pw_identity::HostLease, Item), Error> {
    let binding = certificate.validate_host_identity()?;
    let binding_item = state
        .backend
        .get(&pw_identity::host_binding_key(&binding.host_id))
        .await?;
    let current: pw_identity::HostBinding = serde_json::from_slice(&binding_item.value)
        .map_err(|_| Error::access_denied("invalid current host binding"))?;
    let lease_item = state
        .backend
        .get(&pw_identity::host_lease_key(&binding.host_id))
        .await?;
    let lease: pw_identity::HostLease = serde_json::from_slice(&lease_item.value)
        .map_err(|_| Error::access_denied("invalid current host lease"))?;
    if &current != binding || lease.binding != current {
        return Err(Error::access_denied("host generation is no longer current"));
    }
    Ok((current, binding_item, lease, lease_item))
}
pub async fn renew_host(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<HostRenewReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    let (mut binding, binding_item, previous, lease_item) = current_host(&state, id).await?;
    let now = SystemTime::now();
    if !req.advance_generation && now >= previous.expires_at {
        return Err(ApiError(Error::access_denied(
            "expired host lease cannot be revived",
        )));
    }
    if req.advance_generation {
        binding.generation = binding
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::access_denied("host generation exhausted"))?;
        binding.lease_id = pw_adminops::random_token()?;
    }
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "host-renew")?;
    let ttl = state.credentials.caps().renewal.min(state.join_cert_ttl);
    let expires = now
        .checked_add(ttl)
        .ok_or_else(|| Error::internal("host certificate clock range"))?;
    let mut checks = certificate_checks(&state, id).await?;
    checks.add_conditions(vec![
        Condition::Revision { key: binding_item.key.clone(), revision: binding_item.revision },
        Condition::Revision { key: lease_item.key.clone(), revision: lease_item.revision },
    ]);
    let pair = checks.commit(|conditions| async {
        let pair = state.ca.issue_tls(TlsCertReq {
            operation_id: operation_id.clone(),
            actor: id.identity.username.clone(),
            username: id.identity.username.clone(),
            roles: vec!["pathways-host".to_string()],
            traits: id.identity.traits.clone(),
            cluster: state.cluster.clone(),
            ttl,
            expires: Some(expires),
            renewable: true,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: Some(binding.generation),
            mfa_verified: false,
            host_binding: Some(binding.clone()),
            route_to_database: None,
            checks: conditions.clone(),
        }).await?;
        state.audit.check_release(&pair.release_ref).await?;
        let lease = pw_identity::HostLease {
            binding: binding.clone(),
            expires_at: (SystemTime::now() + Duration::from_secs(15)).min(expires),
        };
        let mut writes = vec![
            Mutation::Put(
                Item::new(
                    pw_identity::host_lease_live_key(&lease.binding.host_id, &lease.binding.lease_id),
                    Vec::new(),
                ).with_expiry(lease.expires_at),
            ),
            Mutation::Put(Item::new(
                lease_item.key,
                serde_json::to_vec(&lease).map_err(|_| Error::internal("host lease encode"))?,
            )),
        ];
        if req.advance_generation {
            writes.push(Mutation::Put(Item::new(
                binding_item.key,
                serde_json::to_vec(&binding).map_err(|_| Error::internal("host binding encode"))?,
            )));
        }
        let event = AuditEvent::new("pathways.host.renew")
            .for_operation(&operation_id, "host-commit")
            .with("host", &id.identity.username)
            .with("generation", binding.generation.to_string());
        state.audit.commit(
            AuditIntent::new(
                event,
                conditions,
                Some(if req.advance_generation { id.not_after } else { id.not_after.min(previous.expires_at) }),
            ),
            Batch {
                operation_id: format!("{operation_id}:host-commit"),
                checks: Vec::new(),
                writes,
            },
        ).await?;
        Ok::<_, Error>(pair)
    }).await?;
    certificate_response(&state, pair).await
}

pub async fn renew_host_lease(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<pw_authclient::HostLeaseResponse> {
    let id = authed_identity(&state, &headers).await?;
    let (binding, binding_item, previous, lease_item) = current_host(&state, id).await?;
    let now = SystemTime::now();
    if now >= previous.expires_at || previous.expires_at > id.not_after {
        return Err(ApiError(Error::access_denied(
            "expired host lease requires a new management generation",
        )));
    }
    let lease = pw_identity::HostLease {
        binding,
        expires_at: (now + Duration::from_secs(15)).min(id.not_after),
    };
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "host-lease")?;
    let mut checks = certificate_checks(&state, id).await?;
    checks.add_conditions(vec![
        Condition::Revision {
            key: binding_item.key,
            revision: binding_item.revision,
        },
        Condition::Revision {
            key: lease_item.key.clone(),
            revision: lease_item.revision,
        },
    ]);
    let encoded = serde_json::to_vec(&lease).map_err(|_| Error::internal("host lease encode"))?;
    let event = AuditEvent::new("pathways.host.lease")
        .for_operation(&operation_id, "commit")
        .with("host", &id.identity.username)
        .with("generation", lease.binding.generation.to_string());
    checks
        .commit(|conditions| async {
            state
                .audit
                .commit(
                    AuditIntent::new(
                        event,
                        conditions,
                        Some(previous.expires_at.min(id.not_after)),
                    ),
                    Batch {
                        operation_id,
                        checks: Vec::new(),
                        writes: vec![
                            Mutation::Put(
                                Item::new(
                                    pw_identity::host_lease_live_key(
                                        &lease.binding.host_id,
                                        &lease.binding.lease_id,
                                    ),
                                    Vec::new(),
                                )
                                .with_expiry(lease.expires_at),
                            ),
                            Mutation::Put(Item::new(lease_item.key, encoded)),
                        ],
                    },
                )
                .await
        })
        .await?;
    Ok(Json(pw_authclient::HostLeaseResponse { lease }))
}

pub(super) enum JoinRejection {
    RateLimited,
    Api(Box<ApiError>),
}

impl IntoResponse for JoinRejection {
    fn into_response(self) -> Response {
        match self {
            Self::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited").into_response(),
            Self::Api(error) => error.into_response(),
        }
    }
}

pub async fn join(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<JoinCtx>,
) -> Result<Json<JoinResp>, JoinRejection> {
    let ip = client_ip(&headers);
    if !state.rate.check(&ip) {
        emit(
            &state,
            AuditEvent::new(events::BOT_JOIN_FAILURE).with("reason", "rate_limited"),
        )
        .await;
        return Err(JoinRejection::RateLimited);
    }

    let ctx = join_context(req)
        .map_err(|error| JoinRejection::Api(Box::new(ApiError(error))))?;
    let actor = ctx.actor();
    let operation_id = required_operation_id(&headers, &actor, "join")
        .map_err(|error| JoinRejection::Api(Box::new(ApiError(error))))?;
    join_with_operation(&state, &ctx, &operation_id, &ip, None)
        .await
        .map(Json)
        .map_err(|error| JoinRejection::Api(Box::new(ApiError(error))))
}
async fn join_with_operation(
    state: &AuthState,
    ctx: &JoinCtx,
    operation_id: &str,
    ip: &str,
    host_binding: Option<pw_identity::HostBinding>,
) -> Result<JoinResp, Error> {
    let operations = JoinOperationStore::new(state.backend.clone(), state.audit.clone())?;
    let operation = match operations.lookup(operation_id, ctx).await? {
        Some(operation) => {
            authorize_join_recovery(state, ctx, &operation).await?;
            operation
        }
        None => {
            let prepared = match ctx.method {
                JoinMethod::Token => state.validator.prepare(ctx).await,
                JoinMethod::Kubernetes => match &state.k8s_join {
                    Some(k8s) => k8s
                        .validate(&ctx.token, SystemTime::now())
                        .and_then(|grant| grant.into_prepared(ctx)),
                    None => Err(Error::access_denied("k8s_join_not_configured")),
                },
            };
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(error) => {
                    state.rate.record_failure(ip);
                    emit(
                        state,
                        AuditEvent::new(events::BOT_JOIN_FAILURE).with("reason", error.to_string()),
                    )
                    .await;
                    return Err(error);
                }
            };
            let authority = join_account_authority(state, ctx, prepared.delegated_subject(), prepared.granted()).await?;
            authority
                .commit(|checks| {
                    operations.begin(
                        operation_id,
                        ctx,
                        prepared.with_authority(checks),
                        state.join_cert_ttl,
                    )
                })
                .await?
        }
    };
    state.rate.record_success(ip);
    match operation.state() {
        JoinOperationState::Committed | JoinOperationState::Indeterminate => {
            return Err(Error::indeterminate(operation_id));
        }
        JoinOperationState::Failed => return Err(Error::access_denied("join operation failed")),
        JoinOperationState::Pending | JoinOperationState::EffectStarted => {}
    }
    let operation = operations.consume(&operation).await?;
    let is_host = host_binding.is_some();
    if is_host && operation.granted().roles.as_slice() != ["pathways-host"] {
        return Err(Error::access_denied(
            "host enrollment requires pathways-host authorization",
        ));
    }
    let username = ctx.target.name();
    let pair = match state
        .ca
        .issue_tls(TlsCertReq {
            operation_id: operation_id.to_string(),
            actor: operation.actor().to_string(),
            username: username.to_string(),
            roles: if is_host {
                vec!["pathways-host".to_owned()]
            } else {
                operation.granted().roles.clone()
            },
            traits: Default::default(),
            cluster: state.cluster.clone(),
            ttl: operation.ttl(),
            expires: Some(operation.expires()),
            renewable: true,
            bot_name: if is_host {
                None
            } else {
                Some(username.to_string())
            },
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: if is_host {
                None
            } else {
                operation.instance_id().map(str::to_string)
            },
            generation: if is_host {
                host_binding.as_ref().map(|binding| binding.generation)
            } else {
                operation.instance_id().map(|_| 1)
            },
            mfa_verified: false,
            host_binding: host_binding.clone(),
            route_to_database: None,
            checks: operation.authority_checks().to_vec(),
        })
        .await
    {
        Ok(pair) => Some(pair),
        Err(Error::Indeterminate(_)) => None,
        Err(error) => {
            if let Ok(status) = state
                .ca
                .operation_status(operation_id, operation.actor())
                .await
            {
                if matches!(status.state, CaOperationState::Failed) {
                    operations.mark_failed(&operation).await?;
                }
            }
            return Err(error);
        }
    };
    let status = state
        .ca
        .operation_status(operation_id, operation.actor())
        .await?;
    match status.state {
        CaOperationState::Committed => {}
        CaOperationState::Failed => {
            operations.mark_failed(&operation).await?;
            return Err(Error::access_denied("join signing operation failed"));
        }
        CaOperationState::Indeterminate => {
            operations.mark_indeterminate(&operation).await?;
            return Err(Error::indeterminate(operation_id));
        }
        CaOperationState::Pending | CaOperationState::EffectStarted => {
            return Err(Error::indeterminate(operation_id));
        }
    }
    let cert_pem = status
        .public_certificate
        .ok_or_else(|| Error::access_denied("join signing outcome has no public certificate"))?;
    let signing_release = status
        .release_ref
        .ok_or_else(|| Error::access_denied("join signing outcome has no accepted release"))?;
    if let Some(pair) = &pair {
        if pair.cert_pem != cert_pem
            || pair.release_ref != signing_release
            || pair.key_pem.is_empty()
        {
            return Err(Error::access_denied(
                "join signing result does not match its receipt",
            ));
        }
    }
    use sha2::{Digest, Sha256};
    if status.result_hash.as_deref()
        != Some(format!("{:x}", Sha256::digest(cert_pem.as_bytes())).as_str())
    {
        return Err(Error::access_denied(
            "join public certificate fingerprint mismatch",
        ));
    }
    let recovery = state
        .ca
        .issue_recovery_tls(pw_ca::RecoveryTlsReq {
            operation_id: format!("recovery:{operation_id}"),
            actor: operation.actor().to_owned(),
            name: username.to_owned(),
            dns_names: Vec::new(),
            // Independently enrolled phase-recovery transport, not a renewable user grant.
            ttl: Duration::from_secs(365 * 24 * 3600),
            checks: operation.authority_checks().to_vec(),
        })
        .await?;
    let view = state.ca.trust_view(CaType::Tls).await?;
    let ca_cert_pem = view.public_keys().concat();
    let trust = pw_authclient::TrustEnrollment::new(
        view,
        state.ca.recovery_anchor().await?,
        recovery.cert_pem,
        recovery.key_pem,
    )?;
    if ca_cert_pem.is_empty() {
        return Err(Error::unavailable("join trust bundle is unavailable"));
    }
    let outcome = JoinPublicOutcome {
        cert_pem,
        ca_cert_pem,
        credential_id: status
            .credential_id
            .ok_or_else(|| Error::access_denied("join signing credential identity is missing"))?,
        expires: status
            .expires
            .ok_or_else(|| Error::access_denied("join signing expiration is missing"))?,
        signing_release,
        release_checks: status.release_checks,
    };
    let batch = join_identity_batch(&operation, username, host_binding.as_ref())?;
    let committed = operations.commit(&operation, outcome, batch).await?;
    let outcome = committed
        .outcome()
        .ok_or_else(|| Error::access_denied("committed join outcome is missing"))?;
    let pair = pair.ok_or_else(|| Error::indeterminate(operation_id))?;
    Ok(JoinResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
        token_hash: token_hash(&ctx.token),
        roles: committed.granted().roles.clone(),
        operation_id: operation_id.to_string(),
        credential_id: outcome.credential_id.clone(),
        trust,
    })
}

fn join_identity_batch(
    operation: &JoinOperation,
    name: &str,
    host_binding: Option<&pw_identity::HostBinding>,
) -> Result<Batch, Error> {
    if let Some(binding) = host_binding {
        let binding_key = pw_identity::host_binding_key(name);
        let lease_key = pw_identity::host_lease_key(name);
        let lease = pw_identity::HostLease {
            binding: binding.clone(),
            expires_at: (SystemTime::now() + Duration::from_secs(15)).min(operation.expires()),
        };
        return Ok(Batch {
            operation_id: operation.operation_id().to_string(),
            checks: vec![
                Condition::Absent {
                    key: binding_key.clone(),
                },
                Condition::Absent {
                    key: lease_key.clone(),
                },
            ],
            writes: vec![
                Mutation::Put(
                    Item::new(
                        pw_identity::host_lease_live_key(&binding.host_id, &binding.lease_id),
                        Vec::new(),
                    )
                    .with_expiry(lease.expires_at),
                ),
                Mutation::Put(Item::new(
                    binding_key,
                    serde_json::to_vec(binding)
                        .map_err(|_| Error::internal("host binding encode"))?,
                )),
                Mutation::Put(Item::new(
                    lease_key,
                    serde_json::to_vec(&lease).map_err(|_| Error::internal("host lease encode"))?,
                )),
            ],
        });
    }
    let instance_id = operation
        .instance_id()
        .ok_or_else(|| Error::access_denied("join instance identity is missing"))?;
    let record = BotRecord {
        name: name.to_string(),
        permitted_roles: operation.granted().impersonate_roles.clone(),
        last_join_time: operation.created(),
    };
    let instance = BotInstance {
        bot_name: name.to_string(),
        instance_id: instance_id.to_string(),
        generation: 1,
        created: operation.created(),
        last_renewal: operation.created(),
        last_operation_id: None,
    };
    let bot = bot_key(name);
    let instance_key = bot_instance_key(name, instance_id);
    let batch = Batch {
        operation_id: operation.operation_id().to_string(),
        checks: vec![
            Condition::Absent { key: bot.clone() },
            Condition::Absent {
                key: instance_key.clone(),
            },
        ],
        writes: vec![
            Mutation::Put(Item::new(
                bot,
                serde_json::to_vec(&record)
                    .map_err(|_| Error::internal("join bot record encode"))?,
            )),
            Mutation::Put(Item::new(
                instance_key,
                serde_json::to_vec(&instance)
                    .map_err(|_| Error::internal("join instance record encode"))?,
            )),
        ],
    };
    Ok(batch)
}

async fn join_account_authority(
    state: &AuthState,
    ctx: &JoinCtx,
    delegated_subject: Option<&str>,
    grant: &pw_join::Granted,
) -> Result<AdmissionChecks, Error> {
    let scim = scim_store(state)?;
    let target = ctx.target.name();
    let mut checks = state.locks.check_guarded(target).await?;
    checks.add_conditions(scim.check_active(target).await?);
    if delegated_subject.is_some_and(|s| state.k8s_join.as_ref().is_some_and(|k| k.is_relay_bound_subject(s))) {
        if !grant.is_safe_relay_grant() {
            return Err(Error::access_denied("Kubernetes relay grant is not approved"));
        }
        let key = format!("{RELAY_DEF_PREFIX}{target}");
        let item = match state.backend.get(&key).await {
            Err(Error::NotFound(_)) => return Err(Error::access_denied("Kubernetes relay is not registered")),
            other => other?,
        };
        let def: RelayDef = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Kubernetes relay definition"))?;
        if def.node_name != target
            || def.roles.iter().any(|role| role != "node" && role != "app")
            || grant.roles.iter().any(|role| !def.roles.contains(role))
        {
            return Err(Error::access_denied("Kubernetes relay definition is not approved"));
        }
        checks.add_conditions(vec![Condition::Revision {
            key,
            revision: item.revision,
        }]);
    }
    if let Some(subject) = delegated_subject {
        if subject != target {
            checks.extend(state.locks.check_guarded(subject).await?);
            checks.add_conditions(scim.check_active(subject).await?);
        }
    }
    Ok(checks)
}

async fn authorize_join_recovery(
    state: &AuthState,
    ctx: &JoinCtx,
    operation: &pw_join::JoinOperation,
) -> Result<(), Error> {
    match ctx.method {
        JoinMethod::Token => state.validator.authorize_recovery(ctx, operation).await,
        JoinMethod::Kubernetes => {
            state
                .k8s_join
                .as_ref()
                .ok_or_else(|| Error::access_denied("k8s_join_not_configured"))?
                .authorize_recovery(ctx, operation)
                .await
        }
    }?;
    join_account_authority(
        state,
        ctx,
        operation.delegated_subject(),
        operation.granted(),
    )
    .await?
        .commit(|conditions| async move { state.backend.watermark(&conditions).await.map(|_| ()) })
        .await
}

pub async fn join_status(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<JoinCtx>,
) -> ApiResult<JoinStatusResp> {
    let ctx = join_context(req)?;
    let operation_id = required_operation_id(&headers, &ctx.actor(), "join")?;
    let operations = JoinOperationStore::new(state.backend.clone(), state.audit.clone())?;
    let operation = operations
        .lookup(&operation_id, &ctx)
        .await?
        .ok_or_else(|| Error::not_found("join operation"))?;
    authorize_join_recovery(&state, &ctx, &operation).await?;
    let outcome = operation.outcome();
    Ok(Json(JoinStatusResp {
        operation_id,
        state: operation.state(),
        credential_id: outcome.map(|outcome| outcome.credential_id.clone()),
        cert_pem: outcome.map(|outcome| outcome.cert_pem.clone()),
        expires: operation.expires(),
    }))
}

pub async fn native_action_start(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<NativeActionStartReq>,
) -> ApiResult<NativeActionStartResp> {
    let id = authed_identity(&state, &headers).await?;
    if req.requester_key.is_empty() {
        return Err(ApiError(Error::bad_parameter("native requester key is required")));
    }
    let context = headers.context()?;
    let origin =
        pw_identity::grants::resolve_native_origin(&state.backend, &state.audit, context).await?;
    let subject = origin.provider_subject;
    let session_id = origin.session_id;
    let connector = origin.connector_id;
    let revision = origin
        .connector_revision
        .ok_or_else(|| Error::access_denied("native provider revision unavailable"))?;
    if state.providers.snapshot().revision(&connector) != Some(revision) {
        return Err(ApiError(Error::access_denied(
            "native approval provider revision is stale",
        )));
    }
    let policy_revision = hex::encode(
        state.roles.authority(&id.identity.roles).await?.policy_digest()?,
    );
    let challenge = pw_adminops::actions::start(
        &state.backend,
        pw_adminops::actions::Request {
            principal: id.identity.username.clone(),
            subject_binding: subject.clone(),
            session_id: session_id.clone(),
            operation_id: req.operation_id,
            target_digest: req.target_digest,
            action_digest: req.action_digest,
            policy_revision,
            connector,
            connector_revision: revision.to_string(),
            algorithm: "ed25519".into(),
            context: req.context,
            requester_key: req.requester_key,
            kind: req.kind,
            ttl_secs: req.ttl_secs,
        },
    )
    .await?;
    Ok(Json(NativeActionStartResp {
        id: challenge.id,
        challenge: challenge.challenge,
        expires_at_unix: challenge.expires_at_unix,
        signing_payload: challenge.signing_payload,
        subject_binding: subject,
        session_id,
    }))
}

pub async fn native_action_status(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
) -> ApiResult<NativeActionStatusResp> {
    let identity = authed_identity(&state, &headers).await?;
    let pending = pw_adminops::actions::pending(&state.backend, &id).await?;
    let context = headers.context()?;
    let origin =
        pw_identity::grants::resolve_native_origin(&state.backend, &state.audit, context).await?;
    if pending.principal != identity.identity.username
        || pending.subject_binding != origin.provider_subject
        || pending.session_id != origin.session_id
        || pending.connector != origin.connector_id
        || pending.connector_revision.parse::<u64>().ok() != origin.connector_revision
    {
        return Err(ApiError(Error::not_found("action challenge")));
    }
    Ok(Json(NativeActionStatusResp {
        id: pending.id,
        status: pending.status,
        expires_at_unix: pending.expires_at_unix,
    }))
}

pub async fn native_action_cancel(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<NativeActionCancelReq>,
) -> ApiResult<()> {
    let identity = authed_identity(&state, &headers).await?;
    let context = headers.context()?;
    let origin =
        pw_identity::grants::resolve_native_origin(&state.backend, &state.audit, context).await?;
    let subject = origin.provider_subject;
    let session_id = origin.session_id;
    pw_adminops::actions::reject(
        &state.backend,
        &req.id,
        pw_adminops::actions::Status::Cancelled,
        &identity.identity.username,
        &subject,
        &session_id,
    )
    .await?;
    Ok(Json(()))
}

pub async fn operation_status(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<OperationStatusReq>,
) -> ApiResult<OperationStatusResp> {
    let id = authed_identity(&state, &headers).await?;
    let _ = certificate_checks(&state, id).await?;
    match req.action.as_str() {
        "issue_tls" | "issue_tls_mfa" | "issue_ssh" | "issue_ssh_host" | "kubeconfig"
        | "issue_jwt_app" | "impersonate" | "issue_app" | "issue_database" | "delegated"
        | "issue_cluster" => {}
        _ => {
            return Err(ApiError(Error::bad_parameter(
                "unsupported issuance action",
            )))
        }
    }
    let operation_id = issuance_operation_id(&headers, &id.identity.username, &req.action)?;
    let status = state
        .ca
        .operation_status(&operation_id, &id.identity.username)
        .await?;
    Ok(Json(OperationStatusResp {
        operation_id,
        state: status.state,
        credential_id: status.credential_id,
        expires: status.expires,
        result_hash: status.result_hash,
        public_certificate: status.public_certificate,
    }))
}

// --- ca certs --------------------------------------------------------------------------------

pub async fn ca_certs(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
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

async fn certificate_response(state: &AuthState, pair: pw_ca::CertPair) -> ApiResult<CertResp> {
    let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
        state.ca.as_ref(),
        &pair.cert_pem,
        &format!("recovery:{}", pair.release_ref.operation_id),
    )
    .await?;
    Ok(Json(CertResp {
        cert_pem: pair.cert_pem,
        key_pem: pair.key_pem,
        trust,
    }))
}

pub async fn issue_tls(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    body: Option<Json<IssueTlsReq>>,
) -> ApiResult<CertResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    if id.host_binding.is_some() {
        return Err(ApiError(Error::access_denied(
            "enrolled host requires dedicated host renewal",
        )));
    }
    if req.renew && !id.renewable {
        return Err(ApiError(Error::access_denied(
            "non-renewable credential cannot renew",
        )));
    }
    let mut checks = certificate_checks(&state, id).await?;

    // A renewable (bot) certificate advances its generation counter on every re-issue; a stale
    // generation means the credential was cloned, which locks the bot (teleport-parity-hardening
    // Req 1.3-1.6). Non-renewable certs carry no generation (Req 1.7).
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_tls")?;
    let (ttl, role_checks) = effective_ttl(
        &state,
        &id.identity.roles,
        req.ttl_secs,
        state.credentials.caps().renewal,
    )
    .await?;
    checks.extend(role_checks);
    let (generation, expires) = if id.renewable {
        let renewal = advance_generation(&state, &headers, id, &req, ttl, &operation_id).await?;
        (Some(renewal.generation), renewal.expires)
    } else {
        (None, id.not_after)
    };
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_tls(
                    Purpose::Tls,
                    TlsCertReq {
                        operation_id: operation_id.clone(),
                        actor: id.identity.username.clone(),
                        expires: Some(expires),
                        username: id.identity.username.clone(),
                        roles: id.identity.roles.clone(),
                        traits: id.identity.traits.clone(),
                        cluster: state.cluster.clone(),
                        ttl,
                        renewable: id.renewable,
                        bot_name: id.bot_name.clone(),
                        pinned_ip: id.pinned_ip,
                        route_to_app: id.route_to_app.clone(),
                        route_to_cluster: id.route_to_cluster.clone(),
                        bot_instance: if id.renewable {
                            id.bot_instance.clone()
                        } else {
                            None
                        },
                        generation,
                        mfa_verified: false,
                        host_binding: id.host_binding.clone(),
                        route_to_database: id.route_to_database.clone(),
                        checks: conditions,
                    },
                )
                .await
        })
        .await?;
    certificate_response(state, pair).await
}

/// Step-up MFA issuance request: a single-use WebAuthn assertion plus the desired TTL.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfaIssueReq {
    pub challenge_id: String,
    pub response: pw_webauthn::AssertionResponse,
    #[serde(default)]
    pub ttl_secs: u64,
}

fn ceremony_binding(
    source: &str,
    actor: &str,
    ttl: Duration,
    requested_ttl_secs: u64,
    purpose: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for part in [
        "auth-mfa-ceremony-binding-v1",
        source,
        actor,
        purpose,
        &ttl.as_secs().to_string(),
        &requested_ttl_secs.to_string(),
    ] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    format!("mfa:{:x}", digest.finalize())
}

/// `POST /auth/v1/issue/mfa` — per-session MFA step-up issuance.
pub async fn issue_tls_mfa(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<MfaIssueReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    let mut checks = certificate_checks(&state, id).await?;
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_tls_mfa")?;
    let (ttl, role_checks) = effective_ttl(
        &state,
        &id.identity.roles,
        req.ttl_secs,
        state.credentials.caps().renewal,
    )
    .await?;
    checks.extend(role_checks);
    let now = SystemTime::now();
    let expires_at = (now + ttl).min(id.not_after);
    let source = headers
        .transport
        .as_ref()
        .and_then(TransportContext::auth_context)
        .map(|context| context.source_binding())
        .ok_or_else(|| {
            ApiError(Error::unauthenticated(
                "verified client certificate required",
            ))
        })?;
    let ceremony = pw_webauthn::Ceremony {
        operation_id: operation_id.clone(),
        request_binding: ceremony_binding(source, &id.identity.username, ttl, req.ttl_secs, "mfa"),
        expires_at,
        checks: checks.conditions().to_vec(),
    };
    let receipt = match state
        .webauthn
        .verify_and_consume(
            &id.identity.username,
            &req.challenge_id,
            req.response,
            ceremony,
        )
        .await
    {
        Ok(receipt) => receipt,
        Err(error) => {
            emit(
                &state,
                AuditEvent::new(events::AUTH_FAILURE)
                    .with("reason", "mfa_step_up_failed")
                    .with("user", &id.identity.username),
            )
            .await;
            return Err(ApiError(error));
        }
    };
    let state = state.as_ref();
    let signing_id = operation_id.clone();
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_tls(
                    Purpose::Mfa,
                    TlsCertReq {
                        operation_id: signing_id,
                        actor: id.identity.username.clone(),
                        expires: Some(receipt.expires_at),
                        username: id.identity.username.clone(),
                        roles: id.identity.roles.clone(),
                        traits: id.identity.traits.clone(),
                        cluster: state.cluster.clone(),
                        ttl,
                        renewable: false,
                        bot_name: None,
                        pinned_ip: id.pinned_ip,
                        route_to_app: id.route_to_app.clone(),
                        route_to_cluster: id.route_to_cluster.clone(),
                        bot_instance: None,
                        generation: None,
                        mfa_verified: true,
                        host_binding: None,
                        route_to_database: id.route_to_database.clone(),
                        checks: conditions,
                    },
                )
                .await
        })
        .await?;
    emit(
        state,
        AuditEvent::new(events::MFA_VERIFIED)
            .for_operation(&operation_id, "verified")
            .with("user", &id.identity.username),
    )
    .await;
    certificate_response(state, pair).await
}

/// Immutable renewal authorization, retained so a response-loss retry cannot advance twice or
/// reinterpret an already accepted generation change as credential theft.
#[derive(serde::Serialize, serde::Deserialize)]
struct RenewalIntent {
    operation_id: String,
    actor: String,
    request_hash: String,
    instance_id: String,
    predecessor_revision: String,
    generation: u64,
    created: SystemTime,
    expires: SystemTime,
}

async fn advance_generation(
    state: &AuthState,
    headers: &AuthRequest,
    id: &CertIdentity,
    req: &IssueTlsReq,
    ttl: Duration,
    operation_id: &str,
) -> Result<RenewalIntent, Error> {
    use sha2::{Digest, Sha256};
    let bot = &id.identity.username;
    let instance = id
        .bot_instance
        .as_deref()
        .ok_or_else(|| Error::access_denied("renewable certificate is missing a bot instance"))?;
    let generation = id
        .generation
        .and_then(|generation| generation.checked_add(1))
        .ok_or_else(|| Error::access_denied("renewable certificate generation is invalid"))?;
    let source = headers
        .transport
        .as_ref()
        .ok_or_else(|| Error::unauthenticated("verified transport required"))?
        .source_binding();
    let mut hash = Sha256::new();
    hash.update(b"auth-renewal-request-v1\0");
    hash.update(source.len().to_be_bytes());
    hash.update(source.as_bytes());
    hash.update([u8::from(req.renew)]);
    hash.update(req.ttl_secs.to_be_bytes());
    hash.update(ttl.as_nanos().to_be_bytes());
    let request_hash = format!("{:x}", hash.finalize());
    let ca_state = match state.ca.operation_status(operation_id, bot).await {
        Ok(status) => Some(status.state),
        Err(Error::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    let key = bot_instance_key(bot, instance);
    let intent_key = format!("/auth/renewals/{operation_id}");
    let mut predecessor = None;
    let intent_item = match state.backend.get(&intent_key).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => {
            if ca_state.is_some() {
                return Err(Error::indeterminate(operation_id));
            }
            let item = state.backend.get(&key).await?;
            let stored: BotInstance = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid bot instance record"))?;
            if stored.bot_name != *bot || stored.instance_id != instance {
                return Err(Error::access_denied("bot instance binding changed"));
            }
            if id.generation != Some(stored.generation) {
                lock_and_audit_theft(
                    state,
                    bot,
                    instance,
                    stored.generation,
                    id.generation,
                    operation_id,
                )
                .await;
                return Err(Error::access_denied(
                    "credential generation mismatch; bot locked",
                ));
            }
            let created = SystemTime::now();
            let expires = created
                .checked_add(ttl)
                .filter(|expires| *expires > created)
                .ok_or_else(|| Error::access_denied("renewal authorization expired"))?;
            let intent = RenewalIntent {
                operation_id: operation_id.to_string(),
                actor: bot.clone(),
                request_hash: request_hash.clone(),
                instance_id: instance.to_string(),
                predecessor_revision: item.revision.clone(),
                generation,
                created,
                expires,
            };
            predecessor = Some(item);
            let bytes = serde_json::to_vec(&intent)
                .map_err(|_| Error::internal("renewal intent encode"))?;
            match state.backend.create(Item::new(&intent_key, bytes)).await {
                Ok(item) => item,
                Err(Error::AlreadyExists(_)) => state.backend.get(&intent_key).await?,
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    let intent: RenewalIntent = serde_json::from_slice(&intent_item.value)
        .map_err(|_| Error::access_denied("invalid renewal intent"))?;
    if intent.actor != *bot || intent.instance_id != instance || intent.operation_id != operation_id
    {
        return Err(Error::access_denied("renewal operation is not authorized"));
    }
    if intent.request_hash != request_hash || intent.generation != generation {
        return Err(Error::already_exists("renewal operation request changed"));
    }
    if intent.expires <= SystemTime::now() {
        return Err(Error::access_denied("renewal operation expired"));
    }
    // The signer already owns the effect. Re-enter it with the original request; do not touch a
    // newer generation or lock the bot merely because the original response was lost.
    if matches!(
        ca_state,
        Some(
            CaOperationState::EffectStarted
                | CaOperationState::Committed
                | CaOperationState::Failed
                | CaOperationState::Indeterminate
        )
    ) {
        return Ok(intent);
    }
    let item = match predecessor {
        Some(item) => item,
        None => state.backend.get(&key).await?,
    };
    let stored: BotInstance = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid bot instance record"))?;
    let event = AuditEvent::new("bot.generation_advanced")
        .for_operation(operation_id, "generation")
        .with("bot", bot)
        .with("instance", instance)
        .with("generation", generation.to_string())
        .with("scope_hash", &request_hash);
    if stored.last_operation_id.as_deref() == Some(operation_id) && stored.generation == generation
    {
        let receipt = state.audit.check_release(&event.release_ref()).await?;
        if receipt.committed_revision != item.revision
            || receipt.scope_hash.as_deref() != Some(&request_hash)
        {
            return Err(Error::access_denied("renewal generation receipt changed"));
        }
        return Ok(intent);
    }
    if item.revision != intent.predecessor_revision || id.generation != Some(stored.generation) {
        return Err(Error::access_denied("renewal predecessor changed"));
    }
    let updated = BotInstance {
        generation,
        last_renewal: intent.created,
        last_operation_id: Some(operation_id.to_string()),
        ..stored
    };
    let value = serde_json::to_vec(&updated).map_err(|_| Error::internal("bot instance encode"))?;
    state
        .audit
        .commit(
            AuditIntent::new(
                event,
                vec![Condition::Revision {
                    key: intent_key,
                    revision: intent_item.revision,
                }],
                Some(intent.expires),
            ),
            Batch {
                operation_id: format!("{operation_id}:generation"),
                checks: vec![Condition::Revision {
                    key: key.clone(),
                    revision: item.revision,
                }],
                writes: vec![Mutation::Put(Item::new(key, value))],
            },
        )
        .await?;
    Ok(intent)
}

/// Lock the bot and emit a durable `CREDENTIAL_THEFT` audit event (Req 1.5). Best-effort lock create;
/// the caller denies regardless, and the persisted lock fails all subsequent access and renewals.
async fn lock_and_audit_theft(
    state: &AuthState,
    bot: &str,
    instance: &str,
    expected: u64,
    observed: Option<u64>,
    operation_id: &str,
) {
    if let Err(error) = state
        .locks
        .create_audited(
            Lock::new(
                bot,
                "credential theft suspected: bot certificate generation mismatch",
            ),
            state.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("lock.created")
                    .for_operation(operation_id, "commit")
                    .with("target", bot)
                    .with("reason", "credential theft suspected"),
                vec![],
                None,
            ),
        )
        .await
    {
        tracing::error!(%error, bot, instance, "failed to persist credential-theft lock");
    }
    emit(
        state,
        AuditEvent::new(events::CREDENTIAL_THEFT)
            .for_operation(operation_id, "denied")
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
    headers: AuthRequest,
    body: Option<Json<IssueSshReq>>,
) -> ApiResult<SshResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    let mut checks = certificate_checks(&state, id).await?;
    let (ttl, role_checks) = effective_ttl(
        &state,
        &id.identity.roles,
        req.ttl_secs,
        state.credentials.caps().ssh_user,
    )
    .await?;
    checks.extend(role_checks);
    let principals = if req.principals.is_empty() {
        vec![id.identity.username.clone()]
    } else {
        req.principals
    };
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_ssh")?;
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_ssh_user(SshUserReq {
                    operation_id,
                    actor: id.identity.username.clone(),
                    expires: Some(id.not_after),
                    username: id.identity.username.clone(),
                    principals,
                    ttl,
                    checks: conditions,
                })
                .await
        })
        .await?;
    Ok(Json(SshResp {
        cert: pair.cert_pem,
        key: pair.key_pem,
    }))
}

pub async fn issue_ssh_host(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    body: Option<Json<IssueSshReq>>,
) -> ApiResult<SshResp> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, id).await?;
    let principals = if req.principals.is_empty() {
        vec![id.identity.username.clone()]
    } else {
        req.principals
    };
    let ttl = req_ttl(req.ttl_secs, state.credentials.caps().ssh_host);
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_ssh_host")?;
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_ssh_host(SshHostReq {
                    operation_id,
                    actor: id.identity.username.clone(),
                    expires: Some(id.not_after),
                    node_name: id.identity.username.clone(),
                    principals,
                    ttl,
                    checks: conditions,
                })
                .await
        })
        .await?;
    Ok(Json(SshResp {
        cert: pair.cert_pem,
        key: pair.key_pem,
    }))
}

/// Issue a short-lived Kubernetes identity and finite enrollment for the CLI's
/// loopback adapter. Never export an unbounded verifier to kubectl.
pub async fn kube_kubeconfig(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    body: Option<Json<KubeconfigReq>>,
) -> ApiResult<KubeconfigResp> {
    let state = state.as_ref();
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id = authed_identity(state, &headers).await?;
    let endpoint = state.kube_endpoint.as_ref().ok_or_else(|| {
        ApiError(Error::unavailable(
            "kube access is not configured on this cluster",
        ))
    })?;
    let mut checks = certificate_checks(state, id).await?;
    let (ttl, role_checks) = effective_ttl(
        state,
        &id.identity.roles,
        req.ttl_secs,
        state.credentials.caps().renewal,
    )
    .await?;
    checks.extend(role_checks);
    let mut kube_labels = pw_rbac::Labels::new();
    kube_labels.insert("name".into(), endpoint.cluster.clone());
    let authority = state.roles.authority(&id.identity.roles).await?;
    let role_admission = if authority.defines_action(pw_rbac::ResourceKind::KubeCluster, pw_rbac::Action::Connect) {
        authority.check_action(&id.identity, pw_rbac::ResourceKind::KubeCluster, pw_rbac::Action::Connect, &kube_labels)?
    } else {
        // Legacy kube roles authorize Read at the actual target; there is no Connect grant to spend.
        pw_rbac::ActionAdmission::Ordinary(authority.checks)
    };
    let delegated = match (req.challenge_id.as_deref(), role_admission) {
        (None, pw_rbac::ActionAdmission::Ordinary(role_checks)) => {
            checks.extend(role_checks);
            None
        }
        (Some(challenge), pw_rbac::ActionAdmission::Delegated { checks: role_checks, policy_digest }) => {
            checks.extend(role_checks);
            Some((challenge, policy_digest))
        }
        (None, pw_rbac::ActionAdmission::Delegated { .. }) => {
            return Err(ApiError(Error::mfa_required("delegated approval required")));
        }
        (Some(_), pw_rbac::ActionAdmission::Ordinary(_)) => {
            return Err(ApiError(Error::access_denied(
                "delegated approval is not required for this operation",
            )));
        }
    };
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "kubeconfig")?;
    let spend = if let Some((challenge, policy_digest)) = delegated {
        let context = headers.context()?;
        let (subject, parent_session, parent_checks, connector, revision) =
            delegated_parent(state, context, &id.identity.username).await?;
        checks.add_conditions(parent_checks);
        let target_digest = pw_ca::canonical_digest(&endpoint.cluster)?;
        let action_digest = pw_ca::canonical_digest(&("kubernetes.connect", req.ttl_secs))?;
        let revision = revision
            .or_else(|| state.providers.snapshot().revision(&connector))
            .ok_or_else(|| Error::access_denied("delegated approval provider is not active"))?;
        let provider = state.providers.provider_authority(&connector, revision).await?;
        checks.extend(provider.checks);
        let policy_revision = hex::encode(policy_digest);
        let expected = pw_adminops::actions::Operation {
            operation_id: Some(&operation_id),
            principal: &id.identity.username,
            subject_binding: &subject,
            session_id: &parent_session,
            target_digest: &target_digest,
            action_digest: &action_digest,
            policy_revision: &policy_revision,
            context: "kubernetes",
            connector: &connector,
            connector_revision: revision,
            kind: pw_adminops::actions::Kind::Kubernetes,
        };
        let spend = pw_adminops::actions::admit(
            &state.backend,
            challenge,
            &expected,
            &req.requester_signature,
        )
        .await?;
        checks.add_conditions(vec![spend.fence().clone()]);
        Some(spend)
    } else if !req.requester_signature.is_empty() {
        return Err(ApiError(Error::bad_parameter(
            "requester signature requires a delegated challenge",
        )));
    } else {
        None
    };
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            let request = TlsCertReq {
                        operation_id,
                        actor: id.identity.username.clone(),
                        expires: Some(id.not_after),
                        username: id.identity.username.clone(),
                        roles: id.identity.roles.clone(),
                        traits: id.identity.traits.clone(),
                        cluster: state.cluster.clone(),
                        ttl,
                        renewable: false,
                        bot_name: None,
                        pinned_ip: id.pinned_ip,
                        route_to_app: None,
                        route_to_cluster: None,
                        bot_instance: None,
                        generation: None,
                        mfa_verified: false,
                        host_binding: None,
                        route_to_database: None,
                        checks: conditions,
            };
            match spend {
                Some(spend) => authority.derive_tls_admitted(Purpose::Kubernetes, request, spend).await,
                None => authority.derive_tls(Purpose::Kubernetes, request).await,
            }
        })
        .await?;
    let credentials = certificate_response(state, pair).await?.0;
    Ok(Json(KubeconfigResp {
        server_addr: endpoint.public_addr.clone(),
        credentials,
    }))
}

pub async fn issue_jwt_app(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<IssueJwtReq>,
) -> ApiResult<JwtResp> {
    let id = authed_identity(&state, &headers).await?;
    let mut checks = certificate_checks(&state, id).await?;
    let (ttl, role_checks) = effective_ttl(
        &state,
        &id.identity.roles,
        req.ttl_secs,
        state.credentials.caps().app_jwt,
    )
    .await?;
    checks.extend(role_checks);
    let audience = if req.audience.is_empty() {
        req.app_name.clone()
    } else {
        req.audience.clone()
    };
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_jwt_app")?;
    let session_id = if req.session_id.is_empty() {
        id.route_to_app
            .as_ref()
            .ok_or_else(|| Error::access_denied("application JWT requires an app-scoped source"))?
            .session_id
            .clone()
    } else {
        req.session_id
    };
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let (token, exp) = checks
        .commit(|conditions| async move {
            authority
                .derive_app_jwt(JwtAppReq {
                    operation_id,
                    actor: id.identity.username.clone(),
                    expires: Some(id.not_after),
                    username: id.identity.username.clone(),
                    roles: id.identity.roles.clone(),
                    traits: id.identity.traits.clone(),
                    app_name: req.app_name,
                    session_id,
                    audience,
                    ttl,
                    checks: conditions,
                })
                .await
        })
        .await?;
    Ok(Json(JwtResp {
        token,
        expires_at: unix_secs(exp),
    }))
}

/// Issue an app JWT from a possession-verified proxy attestation. The proxy certificate is pinned
/// by fingerprint in AuthState; all user authority is reconstructed from independently decoded
/// certificate facts, never from request identity fields.
pub async fn issue_jwt_app_proxy(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<IssueJwtAppProxyReq>,
) -> ApiResult<JwtResp> {
    let proxy = authed_identity(&state, &headers).await?;
    let expected = state
        .app_proxy_peers
        .as_deref()
        .ok_or_else(|| ApiError(Error::access_denied("proxy assertion authority disabled")))?;
    let actual = headers
        .transport
        .as_ref()
        .and_then(TransportContext::auth_context)
        .and_then(AuthContext::certificate_fingerprint)
        .ok_or_else(|| ApiError(Error::unauthenticated("proxy certificate required")))?;
    if !expected.allows(actual)?
        || proxy.cluster != state.cluster
        || !proxy.identity.roles.iter().any(|role| role == "proxy")
        || proxy.renewable
        || proxy.bot_name.is_some()
        || proxy.route_to_app.is_some()
        || proxy.route_to_database.is_some()
        || proxy.route_to_cluster.is_some()
    {
        return Err(ApiError(Error::access_denied(
            "unauthorized proxy assertion peer",
        )));
    }
    let view = state.ca.trust_view(CaType::Tls).await?;
    view.check(SystemTime::now())?;
    let transport = TransportContext::from_verified_der(
        &req.user_der,
        &[view.public_keys().concat()],
        req.source_ip,
    )
    .and_then(|transport| transport.shorten_trust_cutoff(view.valid_until()))
    .map_err(ApiError)?;
    let context = transport
        .auth_context()
        .ok_or_else(|| ApiError(Error::unauthenticated("attested user context unavailable")))?;
    let user = context
        .certificate()
        .ok_or_else(|| ApiError(Error::unauthenticated("attested certificate unavailable")))?;
    if user.cluster != state.cluster
        || user.route_to_app.as_ref() != Some(&req.route_to_app)
        || user.route_to_app.is_none()
    {
        return Err(ApiError(Error::access_denied("attested route mismatch")));
    }
    let now = SystemTime::now();
    let requested_expiry = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(req.expires_at))
        .ok_or_else(|| ApiError(Error::bad_parameter("attested expiry exceeds clock range")))?;
    let expiry = user.not_after.min(proxy.not_after).min(requested_expiry);
    if expiry <= now {
        return Err(ApiError(Error::access_denied("attested authority expired")));
    }
    let ttl_secs = expiry
        .duration_since(now)
        .map_err(|_| ApiError(Error::access_denied("attested authority expired")))?
        .as_secs()
        .max(1);
    let mut checks = certificate_checks(&state, user).await?;
    checks.add_conditions(view.authority_checks());
    let operation_id =
        issuance_operation_id(&headers, &proxy.identity.username, "issue_jwt_app_proxy")?;
    let authority = state.credentials.bind(context)?;
    let (token, exp) = checks
        .commit(|conditions| async move {
            authority
                .derive_app_jwt(JwtAppReq {
                    operation_id,
                    actor: user.identity.username.clone(),
                    expires: Some(expiry),
                    username: user.identity.username.clone(),
                    roles: user.identity.roles.clone(),
                    traits: user.identity.traits.clone(),
                    app_name: req.route_to_app.name.clone(),
                    session_id: req.route_to_app.session_id.clone(),
                    audience: req.route_to_app.name.clone(),
                    ttl: Duration::from_secs(ttl_secs),
                    checks: conditions,
                })
                .await
        })
        .await?;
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
    headers: AuthRequest,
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
    let mut checks = state.locks.check_guarded(&bot_name).await?;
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

    let ttl = req_ttl(0, state.credentials.caps().impersonated);
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "impersonate")?;
    checks.add_conditions(vec![Condition::Revision {
        key: item.key.clone(),
        revision: item.revision.clone(),
    }]);
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_tls(
                    Purpose::Impersonate,
                    TlsCertReq {
                        operation_id,
                        actor: id.identity.username.clone(),
                        expires: Some(id.not_after),
                        username: bot_name.clone(),
                        roles: req.roles,
                        traits: id.identity.traits.clone(),
                        cluster: state.cluster.clone(),
                        ttl,
                        renewable: false,
                        bot_name: None,
                        pinned_ip: id.pinned_ip,
                        route_to_app: None,
                        route_to_cluster: None,
                        bot_instance: None,
                        generation: None,
                        mfa_verified: false,
                        host_binding: None,
                        route_to_database: None,
                        checks: conditions,
                    },
                )
                .await
        })
        .await?;
    certificate_response(state, pair).await
}

/// Issue one ephemeral, app-scoped credential for a trusted egress connector.
///
/// This is intentionally not an HTTP handler: the source [`AuthContext`] is retained in-process
/// by the pathway authority and cannot be reconstructed from owner text. Callers must have already
/// performed pathway/generation/policy admission; this function still repeats account locks and
/// certificate authority checks before the audited signing gate.
pub async fn issue_app_for_egress(
    state: &AuthState,
    source: &AuthContext,
    route: RouteToApp,
    expires_at: SystemTime,
    route_checks: AdmissionChecks,
    connection: &tokio::net::TcpStream,
) -> Result<CertPair, Error> {
    if route.name.is_empty()
        || route.target_port == 0
        || route.session_id.is_empty()
        || route.cluster != state.cluster
    {
        return Err(Error::bad_parameter(
            "invalid trusted app egress issuance request",
        ));
    }
    let identity = source
        .certificate()
        .ok_or_else(|| Error::unauthenticated("trusted egress source certificate required"))?;
    if identity.cluster != state.cluster
        || source.expires_at() <= SystemTime::now()
        || source.source_expires_at() <= SystemTime::now()
        || expires_at <= SystemTime::now()
    {
        return Err(Error::access_denied(
            "trusted app egress source expired or foreign",
        ));
    }
    if identity.identity.roles.iter().any(|role| role == "bot") || identity.renewable {
        return Err(Error::access_denied(
            "trusted app egress requires a non-renewable impersonated source",
        ));
    }
    let mut checks = certificate_checks(state, identity).await?;
    checks.extend(route_checks);
    let ttl = expires_at
        .duration_since(SystemTime::now())
        .map_err(|_| Error::access_denied("trusted app egress expiry elapsed"))?
        .min(state.credentials.caps().app_cert);
    let authority = state.credentials.bind(source)?;
    checks
        .commit(|conditions| async move {
            authority
                .derive_app_for_connection(
                    TlsCertReq {
                        operation_id: route.session_id.clone(),
                        actor: identity.identity.username.clone(),
                        username: identity.identity.username.clone(),
                        roles: identity.identity.roles.clone(),
                        traits: identity.identity.traits.clone(),
                        cluster: state.cluster.clone(),
                        ttl,
                        expires: Some(
                            expires_at
                                .min(source.expires_at())
                                .min(source.source_expires_at()),
                        ),
                        renewable: false,
                        bot_name: None,
                        pinned_ip: None,
                        route_to_app: Some(route),
                        route_to_cluster: None,
                        bot_instance: None,
                        generation: None,
                        host_binding: None,
                        mfa_verified: identity.identity.mfa_verified,
                        route_to_database: None,
                        checks: conditions,
                    },
                    connection,
                )
                .await
        })
        .await
}

/// Issue an app-scoped certificate. Requires an **impersonated** certificate (not a bot cert and not
/// renewable), preventing a bot cert from being used directly for app access.
pub async fn issue_tls_app(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<IssueAppReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    if id.identity.roles.iter().any(|r| r == "bot") || id.renewable {
        return Err(ApiError(Error::access_denied(
            "impersonated cert required for app access",
        )));
    }
    let mut checks = certificate_checks(&state, id).await?;
    let parent = headers.context()?;
    let role_admission = if req.app_name.starts_with("pathway/") {
        // This namespace resolves through the owner's accepted Pathway grant at the signer,
        // not a relay catalog entry. SSH step-up applies at each shell/exec channel.
        pw_rbac::ActionAdmission::Ordinary(state.roles.authority(&id.identity.roles).await?.checks)
    } else {
        state.credentials.app_connect_admission(parent, &req.app_name, req.target_port).await?
    };
    let delegated = match (req.challenge_id.as_deref(), role_admission) {
        (None, pw_rbac::ActionAdmission::Ordinary(role_checks)) => {
            checks.extend(role_checks);
            None
        }
        (
            Some(challenge),
            pw_rbac::ActionAdmission::Delegated {
                checks: role_checks,
                policy_digest,
            },
        ) => {
            checks.extend(role_checks);
            Some((challenge, policy_digest))
        }
        (None, pw_rbac::ActionAdmission::Delegated { .. }) => {
            return Err(ApiError(Error::mfa_required("delegated approval required")));
        }
        (Some(_), pw_rbac::ActionAdmission::Ordinary(_)) => {
            return Err(ApiError(Error::access_denied(
                "delegated approval is not required for this operation",
            )));
        }
    };
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_app")?;
    let delegated_session = if delegated.is_some() && req.session_id.is_empty() {
        let context = headers.context()?;
        Some(delegated_parent(&state, context, &id.identity.username).await?.1)
    } else {
        None
    };
    let session_id = if req.session_id.is_empty() {
        delegated_session
            .or_else(|| id.route_to_app.as_ref().map(|route| route.session_id.clone()))
            .unwrap_or_else(|| operation_id.clone())
    } else {
        req.session_id
    };
    let route = pw_identity::RouteToApp {
        name: req.app_name,
        session_id,
        target_port: req.target_port,
        cluster: state.cluster.clone(),
    };
    let ttl = req_ttl(req.ttl_secs, state.credentials.caps().app_cert);
    let state = state.as_ref();
    let spend = if let Some((challenge, policy_digest)) = delegated {
        let context = headers.context()?;
        let (subject, parent_session, parent_checks, connector, revision) =
            delegated_parent(state, context, &id.identity.username).await?;
        if route.session_id != parent_session {
            return Err(ApiError(Error::access_denied(
                "delegated session is not bound to the parent credential",
            )));
        }
        checks.add_conditions(parent_checks);
        let target_digest = app_action_target_digest(
            &route.name,
            route.target_port,
            &route.session_id,
            &route.cluster,
            ttl.as_secs(),
        )?;
        let action_digest = hex::encode(sha2::Sha256::digest(b"app.connect"));
        let revision = revision
            .or_else(|| state.providers.snapshot().revision(&connector))
            .ok_or_else(|| Error::access_denied("delegated approval provider is not active"))?;
        let provider = state.providers.provider_authority(&connector, revision).await?;
        checks.extend(provider.checks);
        let policy_revision = hex::encode(policy_digest);
        let expected = pw_adminops::actions::Operation {
            operation_id: Some(&operation_id),
            principal: &id.identity.username,
            subject_binding: &subject,
            session_id: &parent_session,
            target_digest: &target_digest,
            action_digest: &action_digest,
            policy_revision: &policy_revision,
            context: "app",
            connector: &connector,
            connector_revision: revision,
            kind: pw_adminops::actions::Kind::App,
        };
        let spend = pw_adminops::actions::admit(
            &state.backend,
            challenge,
            &expected,
            &req.requester_signature,
        )
        .await?;
        checks.add_conditions(vec![spend.fence().clone()]);
        Some(spend)
    } else if !req.requester_signature.is_empty() {
        return Err(ApiError(Error::bad_parameter(
            "requester signature requires a delegated challenge",
        )));
    } else {
        None
    };
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            let request = TlsCertReq {
                        operation_id,
                        actor: id.identity.username.clone(),
                        expires: Some(id.not_after),
                        username: id.identity.username.clone(),
                        roles: id.identity.roles.clone(),
                        traits: id.identity.traits.clone(),
                        cluster: state.cluster.clone(),
                        ttl,
                        renewable: false,
                        bot_name: None,
                        pinned_ip: id.pinned_ip,
                        route_to_app: Some(route),
                        route_to_cluster: None,
                        bot_instance: None,
                        generation: None,
                        mfa_verified: id.identity.mfa_verified,
                        host_binding: None,
                        route_to_database: None,
                        checks: conditions,
            };
            match spend {
                Some(spend) => authority.derive_tls_admitted(Purpose::App, request, spend).await,
                None => authority.derive_tls(Purpose::App, request).await,
            }
        })
        .await?;
    certificate_response(state, pair).await
}

/// Issue a database-scoped certificate from the current reviewed resource policy.
///
/// Resource resolution, locks, and RBAC precede durable admission and the shared signing gate.
pub async fn issue_database(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<IssueDatabaseReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let stored = store.get(&req.resource).await?;
    let resource = stored.resource.clone();
    if !resource.enabled {
        return Err(ApiError(Error::access_denied(
            "database resource is disabled",
        )));
    }
    let mut database_labels = pw_rbac::Labels::new();
    database_labels.insert("name".into(), resource.name.clone());
    let role_authority = state.roles.authority(&id.identity.roles).await?;
    let action_admission = role_authority.check_action(
        &id.identity,
        pw_rbac::ResourceKind::Database,
        pw_rbac::Action::Connect,
        &database_labels,
    )?;
    let mut checks = certificate_checks(&state, id).await?;
    let delegated = match action_admission {
        pw_rbac::ActionAdmission::Ordinary(role_checks) => {
            if req.challenge_id.is_some() || !req.requester_signature.is_empty() {
                return Err(ApiError(Error::access_denied(
                    "delegated approval is not required for this operation",
                )));
            }
            checks.extend(role_checks);
            None
        }
        pw_rbac::ActionAdmission::Delegated {
            checks: role_checks,
            policy_digest,
        } => {
            checks.extend(role_checks);
            let challenge = req
                .challenge_id
                .as_deref()
                .ok_or_else(|| Error::mfa_required("delegated approval required"))?;
            let context = headers.context()?;
            let (subject, parent_session, parent_checks, connector, connector_revision) =
                delegated_parent(&state, context, &id.identity.username).await?;
            checks.add_conditions(parent_checks);
            Some((
                challenge.to_owned(),
                policy_digest,
                subject,
                parent_session,
                connector,
                connector_revision,
            ))
        }
    };
    checks.add_conditions(vec![stored.authority_condition()]);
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
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_database")?;
    let session_id = if let Some((_, _, _, parent_session, _, _)) = delegated.as_ref() {
        if req.session_id.is_empty() {
            parent_session.clone()
        } else {
            req.session_id
        }
    } else if req.session_id.is_empty() {
        operation_id.clone()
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
    let admission_key = format!("/database_admissions/{session_id}");
    use sha2::{Digest, Sha256};
    let source = headers
        .transport
        .as_ref()
        .ok_or_else(|| Error::unauthenticated("verified transport required"))?
        .source_binding();
    let admission = serde_json::json!({
        "user": id.identity.username,
        "resource": resource.name,
        "protocol": protocol,
        "operation_id": operation_id,
        "phase": "admission",
        "release_authorized": true,
        "source_hash": format!("{:x}", Sha256::digest(source.as_bytes())),
        "policy_revision": stored.revision,
        "ttl_secs": ttl.as_secs(),
    });
    let admission_value = serde_json::to_vec(&admission)
        .map_err(|e| Error::internal(format!("database admission encode: {e}")))?;
    let event = AuditEvent::new("database.admission")
        .for_operation(&operation_id, "admission")
        .with("user", &id.identity.username)
        .with("resource", &resource.name)
        .with("session_id", &session_id);
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let delegated_spend = if let Some((
        challenge,
        policy_digest,
        subject_binding,
        parent_session,
        connector,
        connector_revision,
    )) = delegated
    {
        let target_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&(resource.name.as_str(), protocol, session_id.as_str(), &stored.revision, ttl.as_secs()))
                .map_err(|_| Error::internal("database target encoding"))?,
        ));
        let action_digest = hex::encode(Sha256::digest(b"database.connect"));
        let policy_revision = hex::encode(policy_digest);
        let connector_revision = connector_revision
            .or_else(|| state.providers.snapshot().revision(&connector))
            .ok_or_else(|| Error::access_denied("delegated approval provider is not active"))?;
        let provider_authority = state
            .providers
            .provider_authority(&connector, connector_revision)
            .await?;
        checks.extend(provider_authority.checks);
        let expected = pw_adminops::actions::Operation {
            operation_id: Some(&operation_id),
            principal: &id.identity.username,
            subject_binding: &subject_binding,
            session_id: &parent_session,
            target_digest: &target_digest,
            action_digest: &action_digest,
            policy_revision: &policy_revision,
            context: "database",
            connector: &connector,
            connector_revision,
            kind: pw_adminops::actions::Kind::Database,
        };
        let spend = pw_adminops::actions::admit(
            &state.backend,
            &challenge,
            &expected,
            &req.requester_signature,
        )
        .await?;
        checks.add_conditions(vec![spend.fence().clone()]);
        Some(spend)
    } else {
        None
    };
    let pair = checks
        .commit(|conditions| async move {
            state
                .audit
                .commit(
                    AuditIntent::new(event, conditions.clone(), Some(id.not_after)),
                    Batch {
                        operation_id: format!("{operation_id}:admission"),
                        checks: vec![pw_backend::Condition::Absent {
                            key: admission_key.clone(),
                        }],
                        writes: vec![Mutation::Put(
                            Item::new(admission_key, admission_value).with_expiry(id.not_after),
                        )],
                    },
                )
                .await?;
            let request = TlsCertReq {
                operation_id: operation_id.clone(),
                actor: id.identity.username.clone(),
                expires: Some(id.not_after),
                username: id.identity.username.clone(),
                roles: id.identity.roles.clone(),
                traits: id.identity.traits.clone(),
                cluster: state.cluster.clone(),
                ttl,
                renewable: false,
                bot_name: None,
                pinned_ip: id.pinned_ip,
                route_to_app: None,
                route_to_database: Some(RouteToDatabase {
                    resource: resource.name.clone(),
                    protocol: protocol.into(),
                    session_id: session_id.clone(),
                }),
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: id.identity.mfa_verified,
                host_binding: None,
                checks: conditions,
            };
            match delegated_spend {
                Some(spend) => authority.derive_tls_admitted(Purpose::Database, request, spend).await,
                None => authority.derive_tls(Purpose::Database, request).await,
            }
        })
        .await?;
    certificate_response(state, pair).await
}

/// Issue only the identity captured by an accepted, still-live Pathway delegation grant.
pub async fn issue_tls_delegated(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<DelegatedReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, id).await?;
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "delegated")?;
    let ttl = req_ttl(req.ttl_secs, state.credentials.caps().pathway);
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_delegated(&req.pathway_id, ttl, &operation_id, conditions)
                .await
        })
        .await?;
    certificate_response(&state, pair).await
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
    headers: AuthRequest,
    Json(req): Json<pw_pathways_svc::CreateReq>,
) -> ApiResult<pw_pathways_svc::Pathway> {
    let id = authed_identity(&state, &headers).await?;
    let operation_id = required_operation_id(&headers, &id.identity.username, "pathway.create")?;
    let checks = certificate_checks(&state, id).await?;
    let context = headers.context()?;
    let orch = orchestrator(&state)?;
    let pathway = checks
        .commit(|conditions| orch.create(context, &operation_id, req, conditions))
        .await?;
    Ok(Json(pathway))
}

/// `GET /auth/v1/pathways` — list the caller's Pathways (admin sees all).
pub async fn list_pathways(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<Vec<pw_pathways_svc::Pathway>> {
    let id = authed_identity(&state, &headers).await?;
    let orch = orchestrator(&state)?;
    Ok(Json(orch.list(id).await?))
}

/// `GET /auth/v1/pathways/:id` — fetch one Pathway (generic denial for non-owners, Requirement 1.6).
pub async fn get_pathway(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
) -> ApiResult<pw_pathways_svc::Pathway> {
    let caller = authed_identity(&state, &headers).await?;
    let orch = orchestrator(&state)?;
    let (challenge, signature) = match (
        headers.get("pathwarden-action-id"), headers.get("pathwarden-action-signature"),
    ) {
        (None, None) => return Ok(Json(orch.get(caller, &id).await?)),
        (Some(id), Some(proof)) => (id.to_str().ok(), proof.to_str().ok()),
        _ => return Err(Error::bad_parameter("incomplete single-read proof").into()),
    };
    let challenge = challenge.filter(|id| id.strip_prefix("a1.").is_some_and(|value|
        value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    )).ok_or_else(|| Error::bad_parameter("invalid action ID"))?;
    let mut signature_bytes = [0u8; 64];
    hex::decode_to_slice(signature.unwrap_or_default(), &mut signature_bytes)
        .map_err(|_| Error::bad_parameter("invalid requester signature"))?;
    let context = headers.context()?;
    let (target, action) = pw_authclient::pathway_read_digests(&state.cluster, &id)?;
    let username = &caller.identity.username;
    let state = state.as_ref();
    let pathway = orch.get_approved(caller, &id, |mut checks, policy_digest| async move {
        let (subject, session, source, connector, revision) = delegated_parent(state, context, username).await?;
        let revision = revision.ok_or_else(|| Error::access_denied("missing provider revision"))?;
        checks.add_conditions(source);
        checks.extend(state.providers.provider_authority(&connector, revision).await?.checks);
        let policy = hex::encode(policy_digest);
        let expected = pw_adminops::actions::Operation {
            operation_id: None, principal: username, subject_binding: &subject, session_id: &session,
            target_digest: &target, action_digest: &action, policy_revision: &policy,
            context: "pathway.read", connector: &connector, connector_revision: revision,
            kind: pw_adminops::actions::Kind::Cli,
        };
        let spend = pw_adminops::actions::admit(&state.backend, challenge, &expected, &signature_bytes).await?;
        checks.add_conditions(vec![spend.fence().clone()]);
        checks.commit(|conditions| async move {
            // Distinct attempts must never share an idempotent audit receipt. Only the
            // conditional delete winner may release the snapshot, even on concurrent GETs.
            let event = AuditEvent::new("pathway.read.approved")
                .with("challenge", challenge).with("user", username).with("target_digest", target);
            let batch = Batch {
                operation_id: event.operation_id.clone(), checks: vec![],
                writes: vec![spend.into_mutation()],
            };
            state.audit.commit(AuditIntent::new(event, conditions, Some(context.expires_at())), batch).await?;
            Ok(())
        }).await
    }).await?;
    Ok(Json(pathway))
}

/// Read the accepted policy; readiness requires the update operation's joined host ACK.
pub async fn get_pathway_egress(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
) -> ApiResult<pw_pathways_svc::EgressPolicyView> {
    let caller = authed_identity(&state, &headers).await?;
    Ok(Json(
        orchestrator(&state)?.get_egress_policy(caller, &id).await?,
    ))
}

pub async fn update_pathway_egress(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
    Json(req): Json<pw_pathways_svc::UpdateEgressReq>,
) -> ApiResult<pw_pathways::EgressStatus> {
    let caller = authed_identity(&state, &headers).await?;
    let operation_id =
        required_operation_id(&headers, &caller.identity.username, "pathway.egress.update")?;
    let checks = certificate_checks(&state, caller).await?;
    let orch = orchestrator(&state)?;
    let status = checks
        .commit(|conditions| {
            orch.update_egress_policy(
                caller,
                &id,
                &operation_id,
                &req.expected_revision,
                req.policy,
                conditions,
            )
        })
        .await?;
    Ok(Json(status))
}

/// `DELETE /auth/v1/pathways/:id` — tear down and remove a Pathway (Requirement 1.4).
pub async fn delete_pathway(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = authed_identity(&state, &headers).await?;
    let operation_id =
        required_operation_id(&headers, &caller.identity.username, "pathway.delete")?;
    let orch = orchestrator(&state)?;
    orch.delete(caller, &id, &operation_id).await?;
    Ok(StatusCode::OK)
}

// --- web sessions (browser auth) -------------------------------------------------------------

pub async fn create_web_session(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<WebSessionReq>,
) -> ApiResult<WebSessionResp> {
    let source_binding = session_source_binding(&headers)?;
    let context = state
        .web_sessions
        .redeem_grant(&req.grant, source_binding.as_ref())
        .await?;
    let (token, session) = state
        .web_sessions
        .issue(context.flow_id(), &context)
        .await?;
    Ok(Json(WebSessionResp {
        token,
        session_id: session.id,
    }))
}

pub async fn get_web_session(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
) -> ApiResult<pw_websession::Session> {
    let context = session_context(&state, &headers).await?;
    let session = state.web_sessions.get_by_id(&context, &id).await?;
    Ok(Json(session))
}

pub async fn revoke_web_session(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let context = session_context(&state, &headers).await?;
    state.web_sessions.revoke(&context, &id).await?;
    Ok(StatusCode::OK)
}

pub async fn revoke_web_sessions(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    axum::extract::Query(q): axum::extract::Query<RevokeQuery>,
) -> Result<StatusCode, ApiError> {
    let username = q
        .username
        .ok_or_else(|| ApiError(Error::bad_parameter("username query param required")))?;
    let context = session_context(&state, &headers).await?;
    state.web_sessions.revoke_all(&context, &username).await?;
    Ok(StatusCode::OK)
}

// --- login tokens (CLI browser login) --------------------------------------------------------

fn device_logins(
    state: &AuthState,
) -> Result<pw_websession::device_login::DeviceLoginStore, ApiError> {
    Ok(pw_websession::device_login::DeviceLoginStore::new(
        state.backend.clone(),
        state.audit.clone(),
    )?)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSelection {
    #[serde(default)]
    connector: Option<String>,
    /// Non-authoritative identifier hint; routing resolves it before connector binding.
    #[serde(default)]
    identifier: Option<String>,
    /// Exact HTTPS CLI return destination registered on the selected connector.
    #[serde(default, alias = "return_uri")]
    cli_return_uri: Option<String>,
    /// PKCS#10 CSR for the client-held key. The corresponding private key never leaves the CLI.
    #[serde(default)]
    client_csr_pem: Option<String>,
}

pub async fn create_login_token(
    State(state): State<Arc<AuthState>>,
    Json(selection): Json<DeviceSelection>,
) -> ApiResult<pw_websession::device_login::PendingLogin> {
    let identifier = selection.identifier;
    let requested_return = selection.cli_return_uri;
    let client_csr_pem = selection.client_csr_pem;
    let route = identifier.as_deref().and_then(|value| state.sso_routing.route(value));
    if selection.connector.as_deref() == Some("local") {
        if requested_return.is_some() { return Err(ApiError(Error::bad_parameter("local login has no registered CLI return"))); }
        return Ok(Json(device_logins(&state)?.create_for_with_return_and_csr(
            Some("local".to_owned()), None, None, client_csr_pem,
        ).await?));
    }
    let selected = match (selection.connector, route) {
        (Some(name), _) => {
            let revision = state
                .providers
                .snapshot()
                .revision(&name)
                .ok_or_else(|| Error::access_denied("selected SSO connector unavailable"))?;
            Some((name, revision))
        }
        (None, Some(rule)) => state.providers.snapshot().revision(&rule.connector)
            .map(|revision| (rule.connector.clone(), revision)),
        (None, None) => {
            if !matches!(
                state.sso_routing.preference,
                pw_config::SsoPreference::NamedDefault
            ) {
                None
            } else {
                pw_adminops::okta::login_default(
                    &state.backend,
                    &state.audit,
                    &state.cluster,
                )
                .await?
            }
        }
    };
    let (connector, connector_revision, authority) = match selected {
        Some((name, revision)) => {
            let authority = state.providers.provider_authority(&name, revision).await?;
            (Some(name), Some(revision), Some(authority))
        }
        None => (None, None, None),
    };
    let cli_return_uri = match (authority.as_ref(), requested_return.as_deref()) {
        (None, Some(_)) => {
            return Err(ApiError(Error::access_denied(
                "CLI return requires SSO connector",
            )))
        }
        (Some(authority), requested) => {
            if !authority.provider.validate_cli_return_uri(requested) {
                return Err(ApiError(Error::access_denied("unregistered CLI return URI")));
            }
            authority
                .provider
                .select_cli_return_uri(requested)
                .map_err(|error| Error::access_denied(error.message))?
        }
        (None, None) => None,
    };
    Ok(Json(
        device_logins(&state)?
            .create_for_with_return_and_csr(connector, connector_revision, cli_return_uri, client_csr_pem)
            .await?,
    ))
}

pub async fn get_login_token(
    State(state): State<Arc<AuthState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<pw_websession::device_login::LoginToken> {
    let proof = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| Error::unauthenticated("device polling proof required"))?;
    Ok(Json(device_logins(&state)?.poll(&id, proof).await?))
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
    headers: AuthRequest,
    Json(req): Json<SetVersionReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Node,
        pw_rbac::Action::Write,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "upgrade_version")?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::upgrades::set_target_version(
                &state.backend,
                &state.audit,
                &admin.identity.username,
                &req.kind,
                &req.version,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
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
    headers: AuthRequest,
    Json(req): Json<RegisterArtifactReq>,
) -> ApiResult<pw_upgrade::ArtifactMeta> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Node,
        pw_rbac::Action::Create,
    )
    .await?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(req.artifact_b64.as_bytes())
        .map_err(|e| ApiError(Error::bad_parameter(format!("artifact base64: {e}"))))?;
    let signer = state.ca.jwt_signer().await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "upgrade_artifact")?;
    let meta = admin
        .checks
        .commit(|checks| async move {
            pw_adminops::upgrades::register_artifact(
                pw_adminops::upgrades::ArtifactRegistration {
                    backend: &state.backend,
                    audit: &state.audit,
                    actor: &admin.identity.username,
                    signer: &signer,
                    kind: &req.kind,
                    version: &req.version,
                    artifact: &bytes,
                    context: pw_adminops::OperationContext {
                        operation_id: operation_id.clone(),
                        checks,
                    },
                },
            )
            .await
        })
        .await?;
    Ok(Json(meta))
}
/// The advertised target version for a kind — any authenticated identity (an agent) may read its
/// own target so it can decide whether to upgrade.
pub async fn upgrade_get_version(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(kind): Path<String>,
) -> ApiResult<Option<pw_upgrade::TargetVersion>> {
    let caller = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, caller).await?;
    admitted_response(
        &state,
        checks,
        pw_adminops::upgrades::get_target_version(&state.backend, &state.audit, &kind),
    )
    .await
}

/// The release reference is data only; authentication supplies the caller identity.
pub async fn audit_release_check(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(release): Json<pw_audit::ReleaseRef>,
) -> ApiResult<pw_audit::AuditReceipt> {
    let caller = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, caller).await?;
    admitted_response(&state, checks, state.audit.check_release(&release)).await
}

/// The signed metadata for a specific artifact. Any authenticated identity (not only agents of that
/// kind) may fetch it: an upgrade artifact is a cluster-signed, non-secret binary that every agent
/// must be able to retrieve, and its integrity — not its confidentiality — is what matters, guaranteed
/// by the signature the agent verifies against the pinned CA JWT key before applying.
pub async fn upgrade_get_artifact(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((kind, version)): Path<(String, String)>,
) -> ApiResult<Option<pw_upgrade::ArtifactMeta>> {
    let caller = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, caller).await?;
    admitted_response(
        &state,
        checks,
        pw_adminops::upgrades::get_artifact(&state.backend, &state.audit, &kind, &version),
    )
    .await
}

async fn okta_operator(state: &AuthState, request: &AuthRequest) -> Result<okta::OktaAuthority, ApiError> {
    let cert = authed_identity(state, request).await?;
    let checks = certificate_checks(state, cert).await?;
    Ok(okta::OktaAuthority::from_request(
        state.backend.clone(), cert.identity.clone(), state.roles.clone(), checks,
    )?)
}

pub async fn okta_status(
    State(s): State<Arc<AuthState>>, headers: AuthRequest, Path((tenant, id)): Path<(String, String)>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    Ok(Json(okta::status(&s.backend, &s.audit, &operator, &s.cluster, &tenant, &id).await?))
}

pub async fn okta_enroll(
    State(s): State<Arc<AuthState>>, headers: AuthRequest, Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<okta::NewEnrollment>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(&headers, &headers.context()?.identity().username, "okta.enroll")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: 0 };
    Ok(Json(okta::enroll(&s.backend, &s.audit, &operator, target, input, &op).await?))
}

pub async fn okta_draft(
    State(s): State<Arc<AuthState>>, headers: AuthRequest, Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<okta::DraftUpdate>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(&headers, &headers.context()?.identity().username, "okta.draft")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    Ok(Json(okta::candidate::save(&s.backend, &s.audit, &operator, target, input.resource, &op).await?))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestHandoff {
    pub expected_revision: u64,
    pub candidate_revision: u64,
}

pub async fn okta_test_handoff(
    State(s): State<Arc<AuthState>>, headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<TestHandoff>,
) -> ApiResult<serde_json::Value> {
    let operator = okta_operator(&s, &headers).await?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    let ticket = okta::handoff::issue(&s.backend, &s.audit, &operator, target, input.candidate_revision).await?;
    Ok(Json(serde_json::json!({"ticket": ticket})))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateActivation {
    pub expected_revision: u64,
    pub candidate_revision: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultSelection {
    #[serde(default)]
    pub clear: bool,
    pub expected_revision: u64,
    pub expected_pointer_revision: Option<String>,
}

pub async fn okta_publish(
    State(s): State<Arc<AuthState>>, headers: AuthRequest, Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<CandidateActivation>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(&headers, &headers.context()?.identity().username, "okta.publish")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    Ok(Json(okta::candidate::activate(&s.backend, &s.audit, &operator, &s.providers, okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision }, false, &op).await?))
}

pub async fn okta_rollback(
    State(s): State<Arc<AuthState>>, headers: AuthRequest, Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<CandidateActivation>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(&headers, &headers.context()?.identity().username, "okta.rollback")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    Ok(Json(okta::candidate::activate(&s.backend, &s.audit, &operator, &s.providers, okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision }, true, &op).await?))
}

pub async fn okta_default(
    State(s): State<Arc<AuthState>>, headers: AuthRequest, Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<DefaultSelection>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(&headers, &headers.context()?.identity().username, "okta.default")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    let integration = if input.clear {
        okta::clear_default_verified(&s.backend, &s.audit, target, input.expected_pointer_revision.as_deref().unwrap_or(""), &operator, &op).await?
    } else {
        okta::set_default_verified(&s.backend, &s.audit, target, input.expected_pointer_revision.as_deref(), &operator, &op).await?
    };
    Ok(Json(integration.projection()))
}

// --- admin operations (locks, CA rotation, audit search) ------------------------------------

struct AdminProof<'a> {
    identity: &'a pw_identity::Identity,
    checks: AdmissionChecks,
}

async fn require_admin<'a>(
    state: &AuthState,
    headers: &'a AuthRequest,
) -> Result<AdminProof<'a>, ApiError> {
    require_admin_for(
        state,
        headers,
        pw_rbac::ResourceKind::Role,
        pw_rbac::Action::Read,
    )
    .await
}

async fn require_admin_for<'a>(
    state: &AuthState,
    headers: &'a AuthRequest,
    kind: pw_rbac::ResourceKind,
    action: pw_rbac::Action,
) -> Result<AdminProof<'a>, ApiError> {
    let id = authed_identity(state, headers).await?;
    if !id.identity.roles.iter().any(|r| r == "admin") {
        return Err(ApiError(Error::access_denied("admin role required")));
    }
    let mut checks = state
        .checker
        .check_access(&id.identity, kind, action, &pw_rbac::Labels::new())
        .await?;
    checks.extend(certificate_checks(state, id).await?);
    Ok(AdminProof {
        identity: &id.identity,
        checks,
    })
}

/// Hold continuity through response preparation and recheck before disclosure.
/// Authority writers must also pass predicates into their conditional publication.
async fn admitted_response<T>(
    state: &AuthState,
    checks: AdmissionChecks,
    response: impl std::future::Future<Output = pw_errs::Result<T>>,
) -> ApiResult<T> {
    let value = checks
        .commit(|conditions| async move {
            let value = response.await?;
            state.backend.watermark(&conditions).await?;
            Ok(value)
        })
        .await?;
    Ok(Json(value))
}

/// Authorize a SCIM provisioning caller by a shared bearer token, compared **constant-time**. SCIM
/// IdPs present `Authorization: Bearer <token>` rather than a cluster certificate; the token is a
/// configured provisioning secret. Fails **closed**: if no token is configured, or the presented one
/// is absent or does not match, the request is denied (Requirement 3.1-3.2). The proxy does not strip
/// `Authorization`, so this header reaches the auth service intact.
/// Constant-time byte-slice equality (unequal lengths return false; only the length may leak). Used
/// so SCIM token verification does not leak the secret via timing.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn require_scim(state: &AuthState, headers: &HeaderMap) -> Result<AdmissionChecks, ApiError> {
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
    Ok(state.locks.check_guarded("scim:provisioner").await?)
}

pub async fn create_lock(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<LockReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Lock,
        pw_rbac::Action::Create,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "lock_create")?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::locks::create(
                &state.locks,
                &state.audit,
                &admin.identity.username,
                &req.target,
                &req.reason,
                req.ttl_secs,
                pw_adminops::OperationContext {
                    operation_id: operation_id.clone(),
                    checks,
                },
            )
            .await
        })
        .await?;
    Ok(StatusCode::OK)
}

pub async fn delete_lock(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(target): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Lock,
        pw_rbac::Action::Delete,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "lock_delete")?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::locks::delete(
                &state.locks,
                &state.audit,
                &admin.identity.username,
                &target,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(StatusCode::OK)
}

pub async fn create_role(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(role): Json<pw_rbac::Role>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Role,
        pw_rbac::Action::Create,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "role_create")?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::roles::create(
                &state.roles,
                &state.audit,
                &admin.identity.username,
                role,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(StatusCode::CREATED)
}

pub async fn list_roles(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> Result<Json<Vec<pw_rbac::Role>>, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Role,
        pw_rbac::Action::List,
    )
    .await?;
    admitted_response(&state, admin.checks, async {
        Ok(pw_adminops::roles::list(&state.roles)
            .await?
            .into_iter()
            .map(|stored| stored.role)
            .collect())
    })
    .await
}

pub async fn delete_role(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Role,
        pw_rbac::Action::Delete,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "role_delete")?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::roles::delete(
                &state.roles,
                &state.audit,
                &admin.identity.username,
                &name,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn provision_relay(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<RelayProvisionReq>,
) -> ApiResult<RelayProvisionResp> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Node,
        pw_rbac::Action::Create,
    )
    .await?;
    let proxy = pw_adminops::relays::ProxyParams {
        proxy_addr: state.proxy_public_addr.clone(),
        proxy_sni: state.proxy_sni.clone(),
    };
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "relay_provision")?;
    let out = admin
        .checks
        .commit(|checks| async move {
            pw_adminops::relays::provision_relay(
                &state.backend,
                &state.audit,
                &admin.identity.username,
                pw_adminops::relays::ProvisionRelayReq {
                    node_name: req.node_name,
                    roles: req.roles,
                    apps: req.apps,
                    ttl_secs: req.ttl_secs,
                },
                &proxy,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(Json(RelayProvisionResp {
        token: out.token,
        yaml: out.yaml,
    }))
}
/// `GET /auth/v1/relays/defs` — list stored relay definitions (admin only).
pub async fn list_relay_defs(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<Vec<pw_adminops::relays::RelayDef>> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Node,
        pw_rbac::Action::List,
    )
    .await?;
    admitted_response(
        &state,
        admin.checks,
        pw_adminops::relays::list_relay_defs(&state.backend),
    )
    .await
}

/// `POST /auth/v1/databases` — create a validated database resource. Admin only.
pub async fn create_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(resource): Json<pw_database::DatabaseResource>,
) -> ApiResult<DatabaseResourceResp> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Database,
        pw_rbac::Action::Create,
    )
    .await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "database_create")?;
    let created = admin
        .checks
        .commit(|checks| async move {
            pw_adminops::database_resources::create(
                &store,
                &state.audit,
                &admin.identity.username,
                resource,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(Json(created.into()))
}
pub async fn list_database_resources(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<Vec<DatabaseResourceResp>> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Database,
        pw_rbac::Action::List,
    )
    .await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    admitted_response(&state, admin.checks, async {
        Ok(pw_adminops::database_resources::list(&store)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    })
    .await
}
pub async fn update_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
    Json(request): Json<DatabaseResourceUpdateReq>,
) -> ApiResult<DatabaseResourceResp> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Database,
        pw_rbac::Action::Write,
    )
    .await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "database_update")?;
    let updated = admin
        .checks
        .commit(|checks| async move {
            pw_adminops::database_resources::update(
                &store,
                &state.audit,
                &admin.identity.username,
                &name,
                &request.revision,
                request.resource,
                pw_adminops::OperationContext {
                    operation_id: operation_id.clone(),
                    checks,
                },
            )
            .await
        })
        .await?;
    Ok(Json(updated.into()))
}

pub async fn disable_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
    Json(request): Json<DatabaseResourceDeleteReq>,
) -> ApiResult<DatabaseResourceResp> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Database,
        pw_rbac::Action::Write,
    )
    .await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "database_disable")?;
    let disabled = admin
        .checks
        .commit(|checks| async move {
            pw_adminops::database_resources::disable(
                &store,
                &state.audit,
                &admin.identity.username,
                &name,
                &request.revision,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(Json(disabled.into()))
}

pub async fn delete_database_resource(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
    Json(request): Json<DatabaseResourceDeleteReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Database,
        pw_rbac::Action::Delete,
    )
    .await?;
    let store = pw_database::DatabaseResourceStore::new(state.backend.clone());
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "database_delete")?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::database_resources::delete(
                &store,
                &state.audit,
                &admin.identity.username,
                &name,
                &request.revision,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn ca_status(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    axum::extract::Query(query): axum::extract::Query<CaStatusQuery>,
) -> ApiResult<pw_ca::RotationStatus> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::CertAuthority,
        pw_rbac::Action::Read,
    )
    .await?;
    admitted_response(
        &state,
        admin.checks,
        state.ca.rotation_status(query.ca_type),
    )
    .await
}

pub async fn rotate_ca(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<RotateReq>,
) -> ApiResult<pw_ca::RotationStatus> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::CertAuthority,
        pw_rbac::Action::Write,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "ca_rotate")?;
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
    let status = admin
        .checks
        .commit(|checks| async move {
            state
                .ca
                .rotate(ca_type, &operation_id, &admin.identity.username, checks)
                .await?;
            state.ca.rotation_status(ca_type).await
        })
        .await?;
    Ok(Json(status))
}

pub async fn search_audit(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    axum::extract::Query(query): axum::extract::Query<AuditQuery>,
) -> ApiResult<Vec<pw_audit::AuditEvent>> {
    let admin = require_admin(&state, &headers).await?;
    admitted_response(
        &state,
        admin.checks,
        pw_adminops::audit_ops::search(&state.audit, query.kind, query.limit),
    )
    .await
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
/// `kube-relay` role may ingest, and only the kube exec/port-forward event kinds are accepted.
/// Stable event/operation identity is preserved; authenticated relay provenance is bound before
/// persistence. A response contains a durable receipt, never an enqueue acknowledgement.
pub async fn ingest_audit(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(mut event): Json<AuditEvent>,
) -> ApiResult<pw_audit::AuditReceipt> {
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
    event
        .fields
        .insert("relay".to_string(), id.identity.username.clone());
    let checks = certificate_checks(&state, id).await?;
    let operation_id = event.operation_id.clone();
    let receipt = checks
        .commit(|conditions| async move {
            state
                .audit
                .commit(
                    AuditIntent::new(event, conditions, Some(id.not_after)),
                    Batch {
                        operation_id,
                        checks: Vec::new(),
                        writes: Vec::new(),
                    },
                )
                .await
        })
        .await?;
    Ok(Json(receipt))
}

// --- trusted clusters (federation) -----------------------------------------------------------

/// `POST /auth/v1/federation/tokens` — admin mints a single-use trusted-cluster join token,
/// returned exactly once (Requirement 1.1). Refused when the CA is not persistent (Requirement 14.3).
/// Shares the `adminops::federation::mint_token` core with the web console.
pub async fn federation_mint_token(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    body: Option<Json<FederationTokenReq>>,
) -> ApiResult<FederationTokenResp> {
    let state = state.as_ref();
    let admin = require_admin_for(
        state,
        &headers,
        pw_rbac::ResourceKind::Cluster,
        pw_rbac::Action::Create,
    )
    .await?;
    let req = body.map(|Json(req)| req).unwrap_or_default();
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "federation_mint")?;
    let token = admin
        .checks
        .commit(|checks| async move {
            pw_adminops::federation::mint_token(
                &state.fed_tokens,
                &state.audit,
                &admin.identity.username,
                state.persistent_ca,
                req.ttl_secs,
                &operation_id,
                checks,
            )
            .await
        })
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
/// records the remote cluster and returns its signed finite trust view plus recovery anchor.
// Axum's concrete response is the handler error contract; boxing it would add an allocation to
// every rejected join solely to reduce the Result enum's stack size.
#[allow(clippy::result_large_err)]
pub async fn federation_join(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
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
    if let Err(e) = pw_federation::validate_cluster_name(&req.leaf_name) {
        return Err(ApiError(e).into_response());
    }
    let token = match headers.get("x-federation-token") {
        Some(value) => match value.to_str() {
            Ok(token) if !token.is_empty() => token,
            _ => {
                state.rate.record_failure(&ip);
                return Err(ApiError(Error::access_denied("invalid join token")).into_response());
            }
        },
        None => {
            state.rate.record_failure(&ip);
            return Err(ApiError(Error::access_denied("invalid join token")).into_response());
        }
    };
    state.rate.record_success(&ip);
    let root_trust = state
        .ca
        .trust_view(CaType::Tls)
        .await
        .map_err(|e| ApiError(e).into_response())?;
    let root_recovery_ca_pem = state
        .ca
        .recovery_anchor()
        .await
        .map_err(|e| ApiError(e).into_response())?;
    let leaf_name = req.leaf_name.clone();
    let listener = state.recovery_peers.as_ref().map(|peers| (peers, req.leaf_recovery_ca_pem.clone()));
    let accepted = match state
        .fed_tokens
        .consume_and_accept_leaf(
            &state.trust,
            token,
            pw_federation::JoinAcceptanceRequest {
                request: req,
                root_trust: root_trust.into_signed(),
                root_recovery_ca_pem,
            },
            SystemTime::now(),
            state.audit.clone(),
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
    if let Some((peers, pin)) = listener {
        peers.publish_joined(&leaf_name, &pin).await.map_err(|e| ApiError(e).into_response())?;
    }
    Ok(Json(accepted))
}

/// `POST /auth/v1/issue/tls/cluster` — a user requests a certificate to reach a resource in a leaf
/// cluster. The root applies its cluster-access gate (Requirement 8.2) before issuing a cert that
/// carries both `route_to_cluster` and the exact leaf application route.
pub async fn issue_tls_cluster(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<IssueClusterReq>,
) -> ApiResult<CertResp> {
    let id = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, id).await?;

    let ttl = req_ttl(req.ttl_secs, state.credentials.caps().app_cert);
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "issue_cluster")?;
    let route_to_app = Some(RouteToApp {
        name: req.app,
        session_id: operation_id.clone(),
        target_port: req.target_port,
        cluster: req.cluster.clone(),
    });
    let state = state.as_ref();
    let authority = state.credentials.bind(headers.context()?)?;
    let pair = checks
        .commit(|conditions| async move {
            authority
                .derive_tls(
                    Purpose::Cluster,
                    TlsCertReq {
                        operation_id,
                        actor: id.identity.username.clone(),
                        expires: Some(id.not_after),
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
                        mfa_verified: id.identity.mfa_verified,
                        host_binding: None,
                        route_to_database: None,
                        checks: conditions,
                    },
                )
                .await
        })
        .await?;
    certificate_response(state, pair).await
}

/// `POST /auth/v1/federation/trusted` — leaf admin establishes trust with a root (the leaf side of
/// the handshake): authenticate the configured root anchor, post the leaf host CA + scoped token,
/// then persist the accepted `TrustedCluster` with its root public CAs.
pub async fn federation_create_trusted(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<FederationTrustedReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    pw_federation::validate_role_map(&req.role_map)?;
    if req.root_recovery_ca_pem.trim().is_empty() {
        return Err(ApiError(Error::bad_parameter("independent root recovery CA is required")));
    }
    if !state.persistent_ca {
        return Err(ApiError(Error::bad_parameter(
            "trusted clusters require a persistent CA: start without --dev and with a stable \
             PATHWARD_ENCRYPTION_KEY",
        )));
    }
    let operation_id = audit_operation_id(
        &headers,
        &admin.identity.username,
        "federation_create_trusted",
    )
    .map_err(ApiError)?;
    let actor = admin.identity.username.clone();
    admin
        .checks
        .commit(|conditions| async move {
            // The configured anchor authenticates the root before the scoped join secret is sent.
            // Admin conditions remain live through the outbound handshake and local publication.
            let client =
                pw_authclient::Client::new(&req.root_proxy_addr, None, req.root_ca_pem.as_bytes())?;
            let leaf_trust = state.ca.trust_view(CaType::Tls).await?;
            let leaf_recovery_ca_pem = state.ca.recovery_anchor().await?;
            let join_req = pw_federation::JoinRequest {
                leaf_name: state.cluster.clone(),
                leaf_trust: leaf_trust.into_signed(),
                leaf_recovery_ca_pem,
            };
            let body = serde_json::to_vec(&join_req)
                .map_err(|e| Error::internal(format!("join req encode: {e}")))?;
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
                .map_err(|e| Error::internal(e.to_string()))?;
            let accepted: pw_federation::JoinAccepted = serde_json::from_slice(
                &resp
                    .into_result()
                    .map_err(|e| Error::internal(e.to_string()))?,
            )
            .map_err(|e| Error::internal(format!("join accepted decode: {e}")))?;

            let event = AuditEvent::new(events::FEDERATION_JOINED)
                .for_operation(&operation_id, "commit")
                .with("root", &req.name)
                .with("actor", &actor);
            pw_federation::complete_trusted(
                &state.trust,
                pw_federation::TrustedClusterInput {
                    name: req.name,
                    root_proxy_addr: req.root_proxy_addr,
                    tunnel_addr: req.tunnel_addr,
                    role_map: req.role_map,
                    root_recovery_ca_pem: req.root_recovery_ca_pem,
                },
                accepted,
                SystemTime::now(),
                state.audit.clone(),
                AuditIntent::new(event, conditions, None),
            )
            .await
            .map(|_| StatusCode::OK)
        })
        .await
        .map_err(ApiError)
}

/// `GET /auth/v1/federation/remote_clusters` — admin lists connected leaves (records only; the
/// console overlays live tunnel status from the relay pool).
pub async fn list_remote_clusters(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<RemoteClustersResp> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Cluster,
        pw_rbac::Action::List,
    )
    .await?;
    admitted_response(&state, admin.checks, async {
        let clusters = state
            .trust
            .list_remote()
            .await?
            .into_iter()
            .map(|cluster| RemoteClusterInfo {
                name: cluster.name,
                enabled: cluster.enabled,
                created_at: unix_secs(cluster.created_at),
                leaf_trust: cluster.leaf_trust,
                leaf_recovery_ca_pem: cluster.leaf_recovery_ca_pem,
            })
            .collect();
        Ok(RemoteClustersResp { clusters })
    })
    .await
}

/// `GET /auth/v1/federation/trusted` — leaf admin lists the roots this cluster trusts.
pub async fn list_trusted_clusters(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<TrustedClustersResp> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Cluster,
        pw_rbac::Action::List,
    )
    .await?;
    admitted_response(&state, admin.checks, async {
        let clusters = state
            .trust
            .list_trusted()
            .await?
            .into_iter()
            .map(|cluster| TrustedClusterInfo {
                name: cluster.name,
                enabled: cluster.enabled,
                created_at: unix_secs(cluster.created_at),
                tunnel_addr: cluster.tunnel_addr,
                root_trust: cluster.root_trust,
                root_recovery_ca_pem: cluster.root_recovery_ca_pem,
            })
            .collect();
        Ok(TrustedClustersResp { clusters })
    })
    .await
}

/// `DELETE /auth/v1/federation/trusted/:name` — leaf admin removes trust in a root.
pub async fn delete_trusted_cluster(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Cluster,
        pw_rbac::Action::Delete,
    )
    .await?;
    let operation_id = audit_operation_id(
        &headers,
        &admin.identity.username,
        "federation_delete_trusted",
    )?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::federation::delete_trusted(
                &state.trust,
                &state.audit,
                &admin.identity.username,
                &name,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(StatusCode::OK)
}

pub async fn delete_remote_cluster(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::Cluster,
        pw_rbac::Action::Delete,
    )
    .await?;
    let operation_id = audit_operation_id(
        &headers,
        &admin.identity.username,
        "federation_delete_remote",
    )?;
    admin
        .checks
        .commit(|checks| async move {
            pw_adminops::federation::delete_remote(
                &state.trust,
                &state.audit,
                &admin.identity.username,
                &name,
                &operation_id,
                checks,
            )
            .await
        })
        .await?;
    Ok(StatusCode::OK)
}

// --- WebAuthn credentials and authenticated ceremonies ---------------------------------------

#[derive(serde::Deserialize)]
pub struct StoreCredReq {
    pub username: String,
    pub credential: pw_webauthn::Credential,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeReq {}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaVerifyReq {
    pub challenge_id: String,
    pub response: pw_webauthn::AssertionResponse,
}

pub async fn wa_store_credential(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<StoreCredReq>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::User,
        pw_rbac::Action::Write,
    )
    .await?;
    let operation_id = audit_operation_id(&headers, &admin.identity.username, "webauthn_register")?;
    admin
        .checks
        .commit(|checks| async move {
            state
                .webauthn
                .store_credential_audited(
                    &req.username,
                    req.credential,
                    state.audit.clone(),
                    &operation_id,
                    checks,
                )
                .await
        })
        .await?;
    Ok(StatusCode::OK)
}
pub async fn wa_credential_ids(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(user): Path<String>,
) -> ApiResult<Vec<pw_webauthn::CredId>> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::User,
        pw_rbac::Action::Read,
    )
    .await?;
    admitted_response(&state, admin.checks, state.webauthn.credential_ids(&user)).await
}
pub async fn wa_has_credentials(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(user): Path<String>,
) -> ApiResult<bool> {
    let admin = require_admin_for(
        &state,
        &headers,
        pw_rbac::ResourceKind::User,
        pw_rbac::Action::Read,
    )
    .await?;
    admitted_response(&state, admin.checks, state.webauthn.has_credentials(&user)).await
}
pub async fn wa_new_challenge(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(_req): Json<ChallengeReq>,
) -> ApiResult<pw_webauthn::Challenge> {
    let id = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, id).await?;
    admitted_response(
        &state,
        checks,
        state.webauthn.new_challenge(&id.identity.username),
    )
    .await
}

pub async fn wa_verify(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<WaVerifyReq>,
) -> Result<StatusCode, ApiError> {
    let id = authed_identity(&state, &headers).await?;
    let checks = certificate_checks(&state, id).await?;
    let operation_id = issuance_operation_id(&headers, &id.identity.username, "webauthn_verify")?;
    let source = headers
        .transport
        .as_ref()
        .and_then(TransportContext::auth_context)
        .map(|context| context.source_binding())
        .ok_or_else(|| {
            ApiError(Error::unauthenticated(
                "verified client certificate required",
            ))
        })?;
    let ceremony = pw_webauthn::Ceremony {
        operation_id,
        request_binding: ceremony_binding(
            source,
            &id.identity.username,
            Duration::from_secs(120),
            120,
            "webauthn_verify",
        ),
        expires_at: (SystemTime::now() + Duration::from_secs(120)).min(id.not_after),
        checks: checks.conditions().to_vec(),
    };
    state
        .webauthn
        .verify_and_consume(
            &id.identity.username,
            &req.challenge_id,
            req.response,
            ceremony,
        )
        .await
        .map_err(ApiError)?;
    Ok(StatusCode::OK)
}

// --- SCIM user groups + users ----------------------------------------------------------------

fn scim_store(state: &AuthState) -> Result<pw_scim::ScimStore, Error> {
    pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())
}

pub async fn scim_create_user(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(user): Json<pw_scim::ScimUser>,
) -> ApiResult<pw_scim::ScimUser> {
    let admission = require_scim(&state, &headers).await?;
    let operation = audit_operation_id(&headers, "scim:provisioner", "scim.user.put")?;
    let accounts = AccountLifecycle::new(state.backend.clone(), state.audit.clone(), None)?;
    let user = admission
        .commit(|checks| async move {
            accounts
                .put_scim(user, "scim:provisioner", &operation, checks)
                .await
        })
        .await?;
    Ok(Json(user))
}

pub async fn scim_list_users(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<Vec<pw_scim::ScimUser>> {
    let admission = require_scim(&state, &headers).await?;
    let store = scim_store(&state)?;
    admitted_response(&state, admission, store.users()).await
}

pub async fn scim_delete_user(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admission = require_scim(&state, &headers).await?;
    let operation = audit_operation_id(&headers, "scim:provisioner", "scim.user.delete")?;
    let accounts = AccountLifecycle::new(state.backend.clone(), state.audit.clone(), None)?;
    admission
        .commit(|checks| async move {
            accounts
                .deactivate(
                    AccountDeactivation::DeleteScim(&name),
                    "scim:provisioner",
                    &operation,
                    checks,
                )
                .await
        })
        .await?;
    Ok(StatusCode::OK)
}

pub async fn scim_create_group(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(group): Json<pw_scim::UserGroup>,
) -> ApiResult<pw_scim::UserGroup> {
    let admission = require_scim(&state, &headers).await?;
    let operation = audit_operation_id(&headers, "scim:provisioner", "scim.group.put")?;
    let store = scim_store(&state)?;
    let group = admission
        .commit(|checks| async move {
            store
                .put_group(group, "scim:provisioner", &operation, checks)
                .await
        })
        .await?;
    Ok(Json(group))
}

pub async fn scim_list_groups(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
) -> ApiResult<Vec<pw_scim::UserGroup>> {
    let admission = require_scim(&state, &headers).await?;
    let store = scim_store(&state)?;
    admitted_response(&state, admission, async {
        Ok(store
            .groups()
            .await?
            .into_iter()
            .map(|authority| authority.group)
            .collect())
    })
    .await
}

pub async fn scim_get_group(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> ApiResult<pw_scim::UserGroup> {
    let admission = require_scim(&state, &headers).await?;
    let store = scim_store(&state)?;
    admitted_response(&state, admission, async {
        Ok(store
            .group(&name)
            .await?
            .ok_or_else(|| Error::not_found("SCIM group not found"))?
            .group)
    })
    .await
}

pub async fn scim_delete_group(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let admission = require_scim(&state, &headers).await?;
    let operation = audit_operation_id(&headers, "scim:provisioner", "scim.group.delete")?;
    let store = scim_store(&state)?;
    admission
        .commit(|checks| async move {
            store
                .delete_group(&name, "scim:provisioner", &operation, checks)
                .await
        })
        .await?;
    Ok(StatusCode::OK)
}

// --- bot record ------------------------------------------------------------------------------

pub async fn get_bot(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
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
    let checks = certificate_checks(&state, id).await?;
    admitted_response(&state, checks, async {
        let item = state.backend.get(&bot_key(&name)).await?;
        let record: BotRecord = serde_json::from_slice(&item.value)
            .map_err(|error| Error::internal(format!("bot record decode: {error}")))?;
        Ok(BotResp {
            name: record.name,
            permitted_roles: record.permitted_roles,
        })
    })
    .await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminBotProvision {
    pub name: String,
    pub roles: Vec<String>,
    pub binding: String,
}

/// Provision the one configured native workload bot profile. The profile is the authority;
/// callers cannot create arbitrary bindings or role ceilings.
pub async fn provision_workload_bot(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(req): Json<AdminBotProvision>,
) -> ApiResult<BotResp> {
    let mut admin = require_admin(&state, &headers).await?;
    let profile = Arc::clone(
        state
            .workload_bot_profiles
            .get(&req.binding)
            .filter(|profile| profile.name == req.binding)
            .ok_or_else(|| ApiError(Error::not_found("workload issuer is disabled")))?,
    );
    if req.name != profile.bot_name()
        || req.binding != profile.name
        || req.roles.len() != 1
        || req.roles[0] != profile.role()
    {
        return Err(ApiError(Error::bad_parameter(
            "name, binding and role must match the configured workload profile",
        )));
    }
    let operation_id =
        audit_operation_id(&headers, &admin.identity.username, "workload_bot_provision")?;
    let key = bot_key(&req.name);
    let now = SystemTime::now();
    let record = BotRecord {
        name: req.name.clone(),
        permitted_roles: req.roles.clone(),
        last_join_time: now,
    };
    admin
        .checks
        .add_conditions(vec![profile.authority_condition().await?]);
    match state.backend.get(&key).await {
        Ok(item) => {
            let current: BotRecord = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid workload bot record"))?;
            if current.name != record.name || current.permitted_roles != record.permitted_roles {
                return Err(ApiError(Error::access_denied(
                    "workload bot already provisioned with different authority",
                )));
            }
            admin.checks.add_conditions(vec![Condition::Revision {
                key: item.key,
                revision: item.revision,
            }]);
            return admitted_response(&state, admin.checks, async move {
                Ok(BotResp {
                    name: current.name,
                    permitted_roles: current.permitted_roles,
                })
            })
            .await;
        }
        Err(Error::NotFound(_)) => {}
        Err(error) => return Err(ApiError(error)),
    }
    let body = admin
        .checks
        .commit(|checks| async move {
            let encoded = serde_json::to_vec(&record)
                .map_err(|e| Error::internal(format!("encode workload bot: {e}")))?;
            let event = AuditEvent::new("workload.bot.provisioned")
                .for_operation(&operation_id, "commit")
                .with("bot", record.name.clone())
                .with("profile", profile.name.clone());
            state
                .audit
                .commit(
                    AuditIntent::new(event, checks, None),
                    Batch {
                        operation_id,
                        checks: vec![
                            Condition::Absent { key: key.clone() },
                            Condition::Absent {
                                key: format!(
                                    "/workload_identity/k8s_profiles/{}/bot-bootstrap",
                                    profile.name
                                ),
                            },
                        ],
                        writes: vec![Mutation::Put(Item::new(key, encoded))],
                    },
                )
                .await?;
            Ok(BotResp {
                name: record.name,
                permitted_roles: record.permitted_roles,
            })
        })
        .await?;
    Ok(Json(body))
}

pub async fn inspect_workload_bot(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
) -> ApiResult<serde_json::Value> {
    let mut admin = require_admin(&state, &headers).await?;
    let profile = state
        .workload_bot_profiles
        .values()
        .find(|profile| profile.bot_name() == name)
        .ok_or_else(|| Error::not_found("workload issuer is disabled"))?;
    if name != profile.bot_name() {
        return Err(ApiError(Error::not_found("unknown workload bot")));
    }
    admin
        .checks
        .add_conditions(vec![profile.authority_condition().await?]);
    admitted_response(&state, admin.checks, async {
        let item = state.backend.get(&bot_key(&name)).await?;
        let record: BotRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("bot record decode: {e}")))?;
        let prefix = format!("/bot_instances/{name}/");
        let mut instances = Vec::new();
        for row in state.backend.get_range(&prefix, &format!("{prefix}\u{10ffff}"), 0).await? {
            let instance: BotInstance = serde_json::from_slice(&row.value)
                .map_err(|_| Error::unavailable("invalid workload instance record"))?;
            if instance.bot_name != name || row.key != bot_instance_key(&name, &instance.instance_id) {
                return Err(Error::unavailable("workload instance key mismatch"));
            }
            let retired = match state.backend.get(&crate::workload_enrollment::revocation_key(&name,&instance.instance_id)).await {
                Ok(_) => true, Err(Error::NotFound(_)) => false, Err(error) => return Err(error),
            };
            instances.push(serde_json::json!({"instance_id": instance.instance_id, "generation":instance.generation,
                "created":instance.created,"last_renewal":instance.last_renewal,"last_operation_id":instance.last_operation_id,
                "retired":retired}));
        }
        let locks = state
            .locks
            .list()
            .await?
            .into_iter()
            .filter(|lock| lock.target == name)
            .map(|lock| serde_json::json!({
                "target": lock.target,
                "reason": lock.reason,
                "expires_at": lock.expires_at,
            }))
            .collect::<Vec<_>>();
        Ok(serde_json::json!({
            "name": record.name,
            "permitted_roles": record.permitted_roles,
            "instances": instances,
            "locks": locks,
        }))
    }).await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminBotReenroll {
    pub binding: String,
    pub instance_id: String,
}

/// Fence one enrolled instance before a replacement pod is allowed to join. The bot record,
/// generation and claims are never edited; a new pod derives a fresh instance identity.
pub async fn reenroll_workload_bot(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
    Json(req): Json<AdminBotReenroll>,
) -> ApiResult<serde_json::Value> {
    let admin = require_admin(&state, &headers).await?;
    let profile = Arc::clone(
        state
            .workload_bot_profiles
            .get(&req.binding)
            .filter(|profile| profile.name == req.binding)
            .ok_or_else(|| ApiError(Error::not_found("workload issuer is disabled")))?,
    );
    if !req
        .instance_id
        .strip_prefix("wi-")
        .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        || name != profile.bot_name()
        || req.binding != profile.name
    {
        return Err(ApiError(Error::bad_parameter(
            "bot, binding or instance is invalid",
        )));
    }
    let bot_item = state.backend.get(&bot_key(&name)).await?;
    let instance_item = state
        .backend
        .get(&bot_instance_key(&name, &req.instance_id))
        .await?;
    let tombstone = crate::workload_enrollment::revocation_key(&name, &req.instance_id);
    let operation_id =
        audit_operation_id(&headers, &admin.identity.username, "workload_bot_reenroll")?;
    let body = admin.checks.commit(|mut checks| async move {
        checks.push(profile.authority_condition().await?);
        checks.push(Condition::Revision { key: bot_item.key.clone(), revision: bot_item.revision.clone() });
        checks.push(Condition::Revision { key: instance_item.key.clone(), revision: instance_item.revision.clone() });
        checks.push(Condition::Absent { key: tombstone.clone() });
        let event = AuditEvent::new("workload.bot.reenroll_authorized")
            .for_operation(&operation_id, "commit")
            .with("bot", name.clone())
            .with("instance_id", req.instance_id.clone());
        state.audit.commit(
            AuditIntent::new(event, checks, None),
            Batch {
                operation_id: operation_id.clone(),
                checks: vec![],
                writes: vec![Mutation::Put(Item::new(
                    tombstone.clone(),
                    serde_json::to_vec(&serde_json::json!({"bot": name, "instance_id": req.instance_id}))
                        .map_err(|e| Error::internal(format!("encode reenroll tombstone: {e}")))?,
                ))],
            },
        ).await?;
        Ok(serde_json::json!({"bot": name, "revoked_instance": req.instance_id, "replacement": "fresh pod required"}))
    }).await?;
    Ok(Json(body))
}

// --- resources -------------------------------------------------------------------------------

fn require_inventory_namespace(namespace: &str) -> Result<(), ApiError> {
    if namespace != "default" {
        return Err(ApiError(Error::bad_parameter(
            "unsupported inventory namespace",
        )));
    }
    Ok(())
}

fn inventory_kind(kind: &str) -> Result<pw_rbac::ResourceKind, ApiError> {
    <pw_rbac::ResourceKind as serde::Deserialize>::deserialize(serde::de::value::StrDeserializer::<
        serde::de::value::Error,
    >::new(kind))
    .map_err(|_| ApiError(Error::bad_parameter("unsupported inventory resource kind")))
}

pub async fn put_resource(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((kind, namespace, name)): Path<(String, String, String)>,
    body: Option<Json<PutResourceReq>>,
) -> Result<StatusCode, ApiError> {
    let caller = authed_identity(&state, &headers).await?;
    require_inventory_namespace(&namespace)?;
    let admin = caller.identity.roles.iter().any(|role| role == "admin");
    let relay = caller.identity.roles.iter().any(|role| role == "node")
        && caller.renewable
        && caller.bot_instance.is_some()
        && caller.generation.is_some()
        && matches!(kind.as_str(), "app" | "kube_cluster");
    if !admin && !relay {
        emit(
            &state,
            AuditEvent::new(events::ACCESS_DENIED)
                .with("user", &caller.identity.username)
                .with("reason", "inventory_registration_requires_relay_or_admin"),
        )
        .await;
        return Err(ApiError(Error::access_denied(
            "inventory registration requires relay or admin authority",
        )));
    }
    let mut checks = certificate_checks(&state, caller).await?;
    if admin {
        checks.extend(
            state
                .checker
                .check_access(
                    &caller.identity,
                    inventory_kind(&kind)?,
                    pw_rbac::Action::Write,
                    &pw_rbac::Labels::new(),
                )
                .await?,
        );
    } else {
        checks.extend(state.roles.authority(&caller.identity.roles).await?.checks);
        let instance = caller
            .bot_instance
            .as_deref()
            .ok_or_else(|| ApiError(Error::access_denied("relay instance missing")))?;
        let key = bot_instance_key(&caller.identity.username, instance);
        let item = state.backend.get(&key).await?;
        let stored: BotInstance = serde_json::from_slice(&item.value)
            .map_err(|_| ApiError(Error::access_denied("invalid relay instance")))?;
        if stored.bot_name != caller.identity.username
            || stored.instance_id != instance
            || caller.generation != Some(stored.generation)
        {
            return Err(ApiError(Error::access_denied(
                "relay instance authority changed",
            )));
        }
        checks.add_conditions(vec![Condition::Revision {
            key,
            revision: item.revision,
        }]);
    }
    let req = body.map(|Json(body)| body).unwrap_or_default();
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
    checks
        .commit(
            |conditions| async move { state.registry.register(resource, ttl, conditions).await },
        )
        .await?;
    Ok(StatusCode::OK)
}

pub async fn list_resources(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((kind, namespace)): Path<(String, String)>,
) -> ApiResult<Vec<Resource>> {
    let admin = require_admin_for(
        &state,
        &headers,
        inventory_kind(&kind)?,
        pw_rbac::Action::List,
    )
    .await?;
    require_inventory_namespace(&namespace)?;
    admitted_response(&state, admin.checks, state.registry.list(&kind)).await
}

pub async fn delete_resource(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((kind, namespace, name)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let admin = require_admin_for(
        &state,
        &headers,
        inventory_kind(&kind)?,
        pw_rbac::Action::Delete,
    )
    .await?;
    require_inventory_namespace(&namespace)?;
    admin
        .checks
        .commit(|checks| async move { state.registry.deregister(&kind, &name, checks).await })
        .await?;
    Ok(StatusCode::OK)
}
/// Authenticated, redacted SSO connector health for operators and automation.
pub async fn sso_health(
    State(state): State<Arc<AuthState>>,
    request: AuthRequest,
) -> ApiResult<pw_sso::registry::RegistryHealth> {
    let auth = require_admin_for(
        &state,
        &request,
        pw_rbac::ResourceKind::Cluster,
        pw_rbac::Action::Read,
    )
    .await?;
    auth.checks.check()?;
    Ok(Json(state.providers.health()))
}

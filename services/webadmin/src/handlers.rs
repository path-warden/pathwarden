//! Admin API handlers. Each is a plain axum function over [`AdminState`], returning
//! `Result<Json<T>, AdminError>`. Reads are secret-free projections; mutations validate, are audited,
//! and never partially apply (Requirements 2–14, 16).

use crate::audit;
use crate::auth::Caller;
use crate::error::{AdminError, AdminResult};
use crate::state::AdminState;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use http::HeaderMap;
use pw_adminops::accounts::{AccountDeactivation, AccountLifecycle};
use pw_adminops::okta;
use pw_audit::{events, AuditEvent};
use pw_backend::authority::AdmissionChecks;
use pw_config::ConfigPatch;
use pw_errs::Error;
use pw_metrics::{HostUtil, MetricsSnapshot};
use pw_pathways::{ComputeStatus, EgressPolicy, ImageSource, NetworkMode, PathwaySpec};
use pw_pathways_svc::CreateReq;
use pw_rbac::{Action, Labels, ResourceKind, Role};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::sync::Arc;
use std::time::SystemTime;
use uuid::Uuid;

pub(super) mod candidate;
pub(super) mod telemetry;

// --- helpers ---------------------------------------------------------------------------------

fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reject missing or malformed keys before any mutation admission/effect.
pub(crate) fn required_operation_id_for(
    headers: &HeaderMap,
    actor: &str,
    action: &str,
) -> AdminResult<String> {
    let value = headers
        .get("idempotency-key")
        .ok_or_else(|| AdminError(Error::bad_parameter("Idempotency-Key is required")))?;
    let value = value
        .to_str()
        .map_err(|_| AdminError(Error::bad_parameter("invalid idempotency key")))?;
    if value.is_empty() || value.len() > 128 {
        return Err(AdminError(Error::bad_parameter("invalid idempotency key")));
    }
    Ok(operation_id_for(headers, actor, action))
}

/// Allocate a request identity scoped to the authenticated actor and mutation action.
/// The caller-provided key is only an idempotency handle; secret request fields are never hashed.
pub(crate) fn operation_id_for(headers: &HeaderMap, actor: &str, action: &str) -> String {
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("pathwarden:webadmin:idempotency:v1\0{actor}\0{action}\0{key}").as_bytes(),
    );
    hex::encode(digest.as_ref())
}



/// Merge the request's fresh session-policy proof with a fresh monitored RBAC decision.
async fn admin_proof(
    state: &AdminState,
    caller: &Caller,
    resource: ResourceKind,
    action: Action,
) -> AdminResult<AdmissionChecks> {
    let mut checks = caller.admission.clone();
    let labels = Labels::new();
    checks.extend(
        state
            .checker
            .check_access(&caller.identity, resource, action, &labels)
            .await?,
    );
    checks.check()?;
    Ok(checks)
}

/// Authorize a read and keep every authority lease live until the response data has been fully
/// materialized and a final backend watermark covers the proof predicates.
async fn admin_read<T, F>(
    state: &AdminState,
    caller: &Caller,
    resource: ResourceKind,
    action: Action,
    operation: F,
) -> AdminResult<T>
where
    F: Future<Output = AdminResult<T>>,
{
    let checks = admin_proof(state, caller, resource, action).await?;
    admitted_read(state, checks, operation).await
}

async fn admitted_read<T, F>(
    state: &AdminState,
    checks: AdmissionChecks,
    operation: F,
) -> AdminResult<T>
where
    F: Future<Output = AdminResult<T>>,
{
    checks
        .commit(|conditions| async move {
            let value = operation.await.map_err(|error| error.0)?;
            state.backend.watermark(&conditions).await?;
            Ok(value)
        })
        .await
        .map_err(AdminError)
}

fn status_str(s: ComputeStatus) -> &'static str {
    match s {
        ComputeStatus::Pending => "pending",
        ComputeStatus::Provisioning => "provisioning",
        ComputeStatus::Ready => "ready",
        ComputeStatus::Terminating => "terminating",
        ComputeStatus::Terminated => "terminated",
        ComputeStatus::Failed => "failed",
    }
}

fn okta_operator(state: &AdminState, caller: &Caller) -> AdminResult<okta::OktaAuthority> {
    Ok(okta::OktaAuthority::from_request(
        state.backend.clone(), caller.identity.clone(), state.roles.clone(), caller.admission.clone(),
    )?)
}

pub async fn okta_policy(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>,
    Path((tenant,id)): Path<(String,String)>, Json(input): Json<okta::governance::Command>,
) -> AdminResult<Json<Value>> {
    let authority = okta_operator(&s, &caller)?;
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
    Ok(Json(okta::governance::command(&ctx,"policy",input.command).await?))
}

/// Apply one explicit Okta lifecycle command through the same authenticated governance context as
/// assignment writes. The lifecycle core owns command validation, revision fencing, and auditing.
pub async fn okta_lifecycle(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<okta::governance::Command>,
) -> AdminResult<Json<Value>> {
    let authority = okta_operator(&s, &caller)?;
    let target = okta::RevisionTarget {
        cluster: &s.cluster,
        tenant: &tenant,
        integration_id: &id,
        expected_revision: input.expected_revision,
    };
    let ctx = okta::governance::Governance::new(&s.backend, &s.audit, &authority, target);
    Ok(Json(
        okta::lifecycle::command(&ctx, &s.assignment_writers, input.command).await?,
    ))
}

/// Preview, confirm, or reconcile one exact provider assignment edge. Authorization and enrollment
/// binding are checked before resolving the registered writer; this route never accepts provider
/// credentials or request-supplied connection details.
pub async fn okta_governance_writes(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<okta::governance::Command>,
) -> AdminResult<Json<Value>> {
    let authority = okta_operator(&s, &caller)?;
    let target = okta::RevisionTarget {
        cluster: &s.cluster,
        tenant: &tenant,
        integration_id: &id,
        expected_revision: input.expected_revision,
    };
    let ctx = okta::governance::Governance::new(&s.backend, &s.audit, &authority, target);
    Ok(Json(okta::governance::writes::command(
        &ctx,
        &s.assignment_writers,
        input.command,
    ).await?))
}

pub async fn okta_status(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>,
) -> AdminResult<Json<okta::Projection>> {
    let operator = okta_operator(&s, &caller)?;
    Ok(Json(okta::status(&s.backend, &s.audit, &operator, &s.cluster, &tenant, &id).await?))
}

pub async fn okta_enroll(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>, headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<okta::NewEnrollment>,
) -> AdminResult<Json<okta::Projection>> {
    let operator = okta_operator(&s, &caller)?;
    let op = required_operation_id_for(&headers, &caller.identity.username, "okta.enroll")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: 0 };
    Ok(Json(okta::enroll(&s.backend, &s.audit, &operator, target, input, &op).await?))
}

pub async fn okta_draft(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>, headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<okta::DraftUpdate>,
) -> AdminResult<Json<okta::Projection>> {
    let operator = okta_operator(&s, &caller)?;
    let op = required_operation_id_for(&headers, &caller.identity.username, "okta.draft")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    Ok(Json(okta::candidate::save(&s.backend, &s.audit, &operator, target, input.resource, &op).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateActivation {
    pub expected_revision: u64,
    pub candidate_revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultSelection {
    #[serde(default)]
    pub clear: bool,
    pub expected_revision: u64,
    pub expected_pointer_revision: Option<String>,
}

pub async fn okta_publish(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>, headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<CandidateActivation>,
) -> AdminResult<Json<okta::Projection>> {
    let operator = okta_operator(&s, &caller)?;
    let op = required_operation_id_for(&headers, &caller.identity.username, "okta.publish")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    Ok(Json(okta::candidate::activate(&s.backend, &s.audit, &operator, &s.providers, okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision }, false, &op).await?))
}

fn publish_subject(caller: &Caller) -> AdminResult<&str> {
    caller.context.oidc_subject_binding().ok_or_else(||
        pw_errs::Error::access_denied("sign in through the designated OIDC connector first").into())
}

pub async fn okta_publish_begin(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<CandidateActivation>,
) -> AdminResult<impl axum::response::IntoResponse> {
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    let started = okta::publish_step_up::begin(
        &s.backend, &s.audit, &okta_operator(&s, &caller)?, &s.providers,
        okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision },
        okta::publish_step_up::SessionBinding {
            session_id: &caller.session_id,
            session_connector: caller.context.connector_id(),
            subject_binding: publish_subject(&caller)?,
        },
    ).await?;
    Ok(([("cache-control", "no-store")], Json(serde_json::json!({
        "state": started.state, "redirect": started.redirect.as_str(),
    }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishCallback {
    expected_revision: u64,
    candidate_revision: u64,
    state: String,
    code: String,
    connector: String,
}

pub async fn okta_publish_finish(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>, headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<PublishCallback>,
) -> AdminResult<impl axum::response::IntoResponse> {
    let op = required_operation_id_for(&headers, &caller.identity.username, "okta.publish")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    let published = okta::publish_step_up::finish(
        &s.backend, &s.audit, &okta_operator(&s, &caller)?, &s.providers,
        okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision },
        okta::publish_step_up::SessionBinding {
            session_id: &caller.session_id,
            session_connector: caller.context.connector_id(),
            subject_binding: publish_subject(&caller)?,
        },
        okta::publish_step_up::Callback {
            state: &input.state, code: &input.code, operation_id: &op, connector: &input.connector,
        },
    ).await?;
    Ok(([("cache-control", "no-store")], Json(published)))
}

pub async fn okta_rollback(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>, headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<CandidateActivation>,
) -> AdminResult<Json<okta::Projection>> {
    let operator = okta_operator(&s, &caller)?;
    let op = required_operation_id_for(&headers, &caller.identity.username, "okta.rollback")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    Ok(Json(okta::candidate::activate(&s.backend, &s.audit, &operator, &s.providers, okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision }, true, &op).await?))
}

pub async fn okta_default(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>, headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<DefaultSelection>,
) -> AdminResult<Json<okta::Projection>> {
    let operator = okta_operator(&s, &caller)?;
    let op = required_operation_id_for(&headers, &caller.identity.username, "okta.default")?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    let integration = if input.clear {
        okta::clear_default_verified(&s.backend, &s.audit, target, input.expected_pointer_revision.as_deref().unwrap_or(""), &operator, &op).await?
    } else {
        okta::set_default_verified(&s.backend, &s.audit, target, input.expected_pointer_revision.as_deref(), &operator, &op).await?
    };
    Ok(Json(integration.projection()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestRevisions {
    expected_revision: u64,
    candidate_revision: u64,
}

pub async fn okta_test_begin(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>,
    Extension(store): Extension<Arc<pw_sso::transaction::LoginTransactionStore>>,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<TestRevisions>,
) -> AdminResult<impl axum::response::IntoResponse> {
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    // The middleware already proved this exact session's transport/browser binding.
    let test = okta::candidate::begin_verified_test(
        &s.backend, &s.audit, &okta_operator(&s, &caller)?, &s.providers, &store,
        okta::candidate::CandidateTarget { target, candidate_revision: input.candidate_revision }, &caller.session_id,
    ).await?;
    Ok(([("cache-control", "no-store")], Json(serde_json::json!({
        "redirect": test.redirect.as_str(), "state": test.state,
    }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCallback {
    expected_revision: u64,
    candidate_revision: u64,
    state: String,
    code: Option<String>,
    error: Option<String>,
}

pub async fn okta_test_finish(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>,
    Extension(store): Extension<Arc<pw_sso::transaction::LoginTransactionStore>>,
    Path((tenant, id)): Path<(String, String)>, Json(input): Json<TestCallback>,
) -> AdminResult<impl axum::response::IntoResponse> {
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &tenant, integration_id: &id, expected_revision: input.expected_revision };
    let callback = pw_sso::registry::CallbackInput {
        state: input.state.clone(), code: input.code, error: input.error,
        pkce_verifier: None, expected_nonce: None, redirect_uri: None, saml_request: None,
    };
    let result = okta::candidate::consume_verified_test(
        &s.backend, &s.audit, &okta_operator(&s, &caller)?, &s.providers, &store,
        okta::candidate::TestCallback {
            target, candidate_revision: input.candidate_revision, browser_binding: &caller.session_id,
            state: &input.state, callback,
        },
    ).await?;
    Ok(([("cache-control", "no-store")], Json(result)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestHandoffClaim { pub ticket: String }

pub async fn okta_test_claim(
    State(s): State<Arc<AdminState>>, Extension(caller): Extension<Caller>,
    Extension(store): Extension<Arc<pw_sso::transaction::LoginTransactionStore>>,
    Json(input): Json<TestHandoffClaim>,
) -> AdminResult<impl axum::response::IntoResponse> {
    let operator = okta_operator(&s, &caller)?;
    let claim = okta::handoff::claim(&s.backend, &s.audit, &operator, &s.cluster, &input.ticket).await?;
    let target = okta::RevisionTarget { cluster: &s.cluster, tenant: &claim.tenant, integration_id: &claim.integration_id, expected_revision: claim.expected_revision };
    let test = okta::candidate::begin_verified_test(&s.backend, &s.audit, &operator, &s.providers, &store, okta::candidate::CandidateTarget { target, candidate_revision: claim.candidate_revision }, &caller.session_id).await?;
    Ok(([("cache-control", "no-store")], Json(serde_json::json!({"redirect": test.redirect.as_str(), "state": test.state,
        "tenant": claim.tenant, "integration_id": claim.integration_id, "expected_revision": claim.expected_revision,
        "candidate_revision": claim.candidate_revision}))))
}

// --- session ---------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct SessionView {
    pub username: String,
    pub roles: Vec<String>,
    pub is_admin: bool,
}

/// Whoami + CSRF bootstrap. This GET is not itself CSRF-gated, so it is where the SPA obtains its
/// CSRF token: the response sets a non-`HttpOnly`, `SameSite=Strict` `csrf` cookie bound to the
/// session, which the SPA echoes in `X-CSRF-Token` on subsequent mutations (Requirement 16.3).
pub async fn session(Extension(caller): Extension<Caller>) -> impl axum::response::IntoResponse {
    let view = SessionView {
        username: caller.identity.username.clone(),
        roles: caller.identity.roles.clone(),
        is_admin: caller.is_admin(),
    };
    // The session id is unguessable to a cross-origin attacker, so it serves as the double-submit
    // token; SameSite=Strict is the primary CSRF defense and the double-submit is defense in depth.
    let csrf = format!(
        "{}={}; Path=/; SameSite=Strict",
        crate::auth::CSRF_COOKIE,
        caller.session_id
    );
    ([(http::header::SET_COOKIE, csrf)], Json(view))
}

pub async fn logout(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Value>> {
    state
        .sessions
        .revoke(&caller.context, &caller.session_id)
        .await?;
    audit(
        &state,
        AuditEvent::new(events::SESSION_END).with("kind", "admin_logout"),
        &caller.identity.username,
    )
    .await?;
    Ok(Json(serde_json::json!({ "status": "logged_out" })))
}

// --- overview / metrics ----------------------------------------------------------------------

#[derive(Serialize)]
pub struct Overview {
    pub relays: usize,
    pub hosts: usize,
    pub pathways: std::collections::BTreeMap<String, usize>,
    pub connectors: usize,
    /// `None` = unknown (health probe errored); surfaced explicitly, never coerced to healthy.
    pub auth_healthy: Option<bool>,
    pub proxy_healthy: Option<bool>,
    pub health_details: Vec<String>,
}

/// Build the current metrics snapshot from live structures (shared by `/overview`, `/metrics`, and
/// the debug `/metrics` source) so every surface is consistent (Requirement 12.3).
pub async fn build_snapshot(state: &AdminState) -> pw_errs::Result<MetricsSnapshot> {
    let relay_kinds: Vec<String> = state
        .relays
        .list()
        .into_iter()
        .map(|r| match r.kind {
            pw_tunnel::RelayKind::ClusterNode => "cluster_node".to_string(),
            pw_tunnel::RelayKind::Pathway => "pathway".to_string(),
            pw_tunnel::RelayKind::Leaf => "leaf".to_string(),
            pw_tunnel::RelayKind::Kube => "kube".to_string(),
        })
        .collect();
    let hosts = state.hosts.list().await?;
    let host_utils: Vec<HostUtil> = hosts
        .iter()
        .map(|h| HostUtil {
            in_use: h.in_use,
            capacity: h.capacity,
        })
        .collect();
    let pathways: Vec<pw_metrics::PathwayMetric> = match &state.pathways {
        Some(orch) => orch
            .list_all()
            .await?
            .iter()
            .map(|p| pw_metrics::PathwayMetric {
                status: status_str(p.status).to_string(),
                backend: p.backend.clone(),
            })
            .collect(),
        None => Vec::new(),
    };
    Ok(MetricsSnapshot::assemble(
        &state.metrics,
        &relay_kinds,
        &host_utils,
        &pathways,
        state.providers.snapshot().len(),
    ))
}
pub async fn overview(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Overview>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async {
            Ok({
                let snap = build_snapshot(&state).await?;
                let health = state.health.report().await;
                Json(Overview {
                    relays: snap.relays_connected,
                    hosts: snap.hosts_connected,
                    pathways: snap.pathways_by_status,
                    connectors: snap.connectors_configured,
                    auth_healthy: health.auth_healthy,
                    proxy_healthy: health.proxy_healthy,
                    health_details: health.details,
                })
            })
        },
    )
    .await
}

pub async fn metrics(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<MetricsSnapshot>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async { Ok(Json(build_snapshot(&state).await?)) },
    )
    .await
}

/// A [`pw_metrics::MetricsSource`] over the admin state, so the debug `/metrics` endpoint serves the
/// exact same snapshot as `/admin/v1/metrics`.
pub struct AdminMetricsSource {
    pub state: Arc<AdminState>,
}

#[async_trait::async_trait]
impl pw_metrics::MetricsSource for AdminMetricsSource {
    async fn snapshot(&self) -> pw_errs::Result<MetricsSnapshot> {
        build_snapshot(&self.state).await
    }
}

// --- relays / hosts --------------------------------------------------------------------------

#[derive(Serialize)]
pub struct RelayDto {
    pub id: String,
    pub kind: String,
    pub connected_at_unix: u64,
}

pub async fn relays(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<RelayDto>>> {
    admin_read(&state, &caller, ResourceKind::Node, Action::List, async {
        Ok({
            // Only direct-cluster relays are shown here. Pathway tunnels are represented on the Pathways
            // page (pathway status) and leaf-cluster tunnels on the Remote clusters page (tunnel online
            // state), so this list and the Resources summary count agree (Requirement 1.7).
            let out = state
                .relays
                .list()
                .into_iter()
                .filter(|r| matches!(r.kind, pw_tunnel::RelayKind::ClusterNode))
                .map(|r| RelayDto {
                    id: r.id,
                    kind: match r.kind {
                        pw_tunnel::RelayKind::ClusterNode => "cluster_node".into(),
                        pw_tunnel::RelayKind::Pathway => "pathway".into(),
                        pw_tunnel::RelayKind::Leaf => "leaf".into(),
                        pw_tunnel::RelayKind::Kube => "kube".into(),
                    },
                    connected_at_unix: unix(r.connected_at),
                })
                .collect();
            Json(out)
        })
    })
    .await
}

pub async fn hosts(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_pathways_remote::HostInfo>>> {
    admin_read(&state, &caller, ResourceKind::Node, Action::List, async {
        Ok(Json(state.hosts.list().await?))
    })
    .await
}

// --- relay provisioning + Resources summary / connector agents --------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRelayReq {
    pub node_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub apps: Vec<pw_adminops::relays::AppEntryDto>,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Serialize)]
pub struct CreateRelayResp {
    /// One-time join token — shown once, never persisted in plaintext, never in the YAML.
    pub token: String,
    /// Generated relay config YAML (carries no token).
    pub yaml: String,
}

/// `POST /admin/v1/relays` — provision a relay (Requirement 4): delegates entirely to the shared
/// `adminops::relays::provision_relay` core (the same logic the CLI door calls), then audits.
pub async fn create_relay(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<CreateRelayReq>,
) -> AdminResult<Json<CreateRelayResp>> {
    let proxy = pw_adminops::relays::ProxyParams {
        proxy_addr: state.proxy_public_addr.clone(),
        proxy_sni: state.proxy_sni.clone(),
    };
    let checks = admin_proof(&state, &caller, ResourceKind::Node, Action::Write).await?;
    let backend = state.backend.clone();
    let audit = state.audit.clone();
    let actor = caller.identity.username.clone();
    let op = operation_id_for(&headers, &actor, "relay.create");
    let req = pw_adminops::relays::ProvisionRelayReq {
        node_name: req.node_name,
        roles: req.roles,
        apps: req.apps,
        ttl_secs: req.ttl_secs,
    };
    let out = checks
        .commit(|conditions| async move {
            pw_adminops::relays::provision_relay(
                &backend, &audit, &actor, req, &proxy, &op, conditions,
            )
            .await
        })
        .await?;
    Ok(Json(CreateRelayResp {
        token: out.token,
        yaml: out.yaml,
    }))
}

/// `GET /admin/v1/relays/defs` — the stored relay definitions (created-but-maybe-not-connected).
pub async fn list_relay_defs(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_adminops::relays::RelayDef>>> {
    admin_read(&state, &caller, ResourceKind::Node, Action::List, async {
        Ok(Json(
            pw_adminops::relays::list_relay_defs(&state.backend).await?,
        ))
    })
    .await
}

#[derive(Serialize)]
pub struct ResourceCount {
    pub count: Option<usize>,
    pub error: Option<&'static str>,
}

impl ResourceCount {
    fn available(count: usize) -> Self {
        Self {
            count: Some(count),
            error: None,
        }
    }

    fn from_result(result: pw_errs::Result<usize>) -> Self {
        match result {
            Ok(count) => Self::available(count),
            Err(_) => Self {
                count: None,
                error: Some("unavailable"),
            },
        }
    }
}

#[derive(Serialize)]
pub struct ResourceSummary {
    pub relays: ResourceCount,
    pub connectors: ResourceCount,
    pub pathways: ResourceCount,
    pub remote_clusters: ResourceCount,
}

/// `GET /admin/v1/resources/summary` — independent counts for the Resources landing page
/// (Requirement 1.2). A failed source marks only its own count unavailable.
pub async fn resources_summary(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<ResourceSummary>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async {
            Ok({
                let relays = ResourceCount::available(
                    state
                        .relays
                        .list()
                        .into_iter()
                        .filter(|r| matches!(r.kind, pw_tunnel::RelayKind::ClusterNode))
                        .count(),
                );
                let connectors = ResourceCount::from_result(
                    state
                        .backend
                        .get_range("/bots/", "/bots0", 0)
                        .await
                        .map(|items| items.len()),
                );
                let pathways = ResourceCount::from_result(match &state.pathways {
                    Some(orch) => orch.list_all().await.map(|items| items.len()),
                    None => Ok(0),
                });
                let remote_clusters = ResourceCount::from_result(
                    trust_store(&state)
                        .list_remote()
                        .await
                        .map(|items| items.len()),
                );

                Json(ResourceSummary {
                    relays,
                    connectors,
                    pathways,
                    remote_clusters,
                })
            })
        },
    )
    .await
}

#[derive(Serialize)]
pub struct ConnectorAgentDto {
    pub name: String,
    pub impersonate_roles: Vec<String>,
    pub last_join_unix: u64,
    /// Best-effort liveness: connectors do not register a named tunnel, so this is derived from
    /// last-join freshness, not an authoritative signal (see DESIGN). `last_join_unix` is the truth.
    pub online: bool,
}

/// Deserialize-only mirror of the auth service's `BotRecord` (avoids a crate dependency on pw-auth).
#[derive(Deserialize)]
struct BotRecordView {
    name: String,
    #[serde(default)]
    permitted_roles: Vec<String>,
    last_join_time: SystemTime,
}

/// Window within which a connector agent's last join is treated as "online". Connectors re-join on
/// each renewal interval (default 1800s), so a running agent refreshes `last_join_time` well inside
/// this window; an agent silent for longer is shown offline.
const CONNECTOR_ONLINE_WINDOW_SECS: u64 = 3600;

/// `GET /admin/v1/connector_agents` — connector agents (bots) known to the cluster (Requirement 3).
pub async fn connector_agents(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<ConnectorAgentDto>>> {
    admin_read(&state, &caller, ResourceKind::User, Action::List, async {
        let items = state.backend.get_range("/bots/", "/bots0", 0).await?;
        let now = unix(SystemTime::now());
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            let rec: BotRecordView = serde_json::from_slice(&it.value)
                .map_err(|e| AdminError(Error::internal(format!("decode bot {}: {e}", it.key))))?;
            let last = unix(rec.last_join_time);
            out.push(ConnectorAgentDto {
                name: rec.name,
                impersonate_roles: rec.permitted_roles,
                last_join_unix: last,
                online: now.saturating_sub(last) < CONNECTOR_ONLINE_WINDOW_SECS,
            });
        }
        Ok(Json(out))
    })
    .await
}

// --- trusted clusters (federation) -----------------------------------------------------------

#[derive(Serialize)]
pub struct RemoteClusterDto {
    pub name: String,
    pub enabled: bool,
    /// Whether a live reverse tunnel from this leaf is currently registered.
    pub online: bool,
    pub created_at_unix: u64,
}

#[derive(Serialize)]
pub struct TrustedClusterDto {
    pub name: String,
    pub enabled: bool,
    pub tunnel_addr: String,
    pub role_map: pw_federation::RoleMap,
    pub created_at_unix: u64,
}

#[derive(Serialize)]
pub struct FederationTokenDto {
    /// One-time join token.
    pub token: String,
    /// This root cluster's name → the leaf's `federation.name` target.
    pub cluster_name: String,
    /// Root proxy/auth address (host:port) for the leaf handshake + CA fetch.
    pub root_addr: String,
    /// Root tunnel address the leaf dials for its reverse tunnel (usually the proxy address).
    pub tunnel_addr: String,
}

#[derive(Deserialize, Default)]
pub struct MintTokenReq {
    #[serde(default)]
    pub ttl_secs: u64,
}

fn trust_store(state: &AdminState) -> pw_federation::TrustStore {
    pw_federation::TrustStore::new(state.backend.clone())
}

/// `GET /admin/v1/federation/remote_clusters` — leaves connected to this (root) cluster, annotated
/// with live tunnel status from the relay pool (Requirement 10.1).
pub async fn federation_remote_clusters(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<RemoteClusterDto>>> {
    let remotes = admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::List,
        async {
            Ok(pw_adminops::federation::list_remote(&trust_store(&state))
                .await?
                .into_iter()
                .map(|rc| RemoteClusterDto {
                    online: state.relays.contains(&format!("leaf/{}", rc.name)),
                    name: rc.name,
                    enabled: rc.enabled,
                    created_at_unix: unix(rc.created_at),
                })
                .collect())
        },
    )
    .await?;
    Ok(Json(remotes))
}

/// `GET /admin/v1/federation/trusted` — roots this (leaf) cluster trusts, with the role map
/// (Requirement 10.2).
pub async fn federation_trusted_clusters(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<TrustedClusterDto>>> {
    let trusted = admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::List,
        async {
            Ok(pw_adminops::federation::list_trusted(&trust_store(&state))
                .await?
                .into_iter()
                .map(|tc| TrustedClusterDto {
                    name: tc.name,
                    enabled: tc.enabled,
                    tunnel_addr: tc.tunnel_addr,
                    role_map: tc.role_map,
                    created_at_unix: unix(tc.created_at),
                })
                .collect())
        },
    )
    .await?;
    Ok(Json(trusted))
}

/// `POST /admin/v1/federation/tokens` — mint a single-use trusted-cluster join token, returned once
/// (Requirement 10.3). Refused when the CA is not persistent (Requirement 14.3).
pub async fn federation_mint_token(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Option<Json<MintTokenReq>>,
) -> AdminResult<Json<FederationTokenDto>> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let actor = caller.identity.username.clone();
    let op = operation_id_for(&headers, &actor, "federation.token.create");
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    let fed = Arc::new(pw_federation::FederationTokens::new(state.backend.clone()));
    let audit = state.audit.clone();
    let persistent_ca = state.persistent_ca;
    let token = checks
        .commit(|conditions| async move {
            pw_adminops::federation::mint_token(
                &fed,
                &audit,
                &actor,
                persistent_ca,
                req.ttl_secs,
                &op,
                conditions,
            )
            .await
        })
        .await?;
    Ok(Json(FederationTokenDto {
        token,
        cluster_name: state.cluster.clone(),
        root_addr: state.proxy_public_addr.clone(),
        tunnel_addr: state.proxy_public_addr.clone(),
    }))
}

/// `DELETE /admin/v1/federation/remote_clusters/:name` — revoke a leaf (Requirement 7.2).
pub async fn federation_delete_remote(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    let actor = caller.identity.username.clone();
    let op = operation_id_for(&headers, &actor, "federation.remote.delete");
    let trust = trust_store(&state);
    let audit = state.audit.clone();
    let target = name.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    checks
        .commit(|conditions| async move {
            pw_adminops::federation::delete_remote(&trust, &audit, &actor, &target, &op, conditions)
                .await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "name": name }),
    ))
}

/// `DELETE /admin/v1/federation/trusted/:name` — remove trust in a root (Requirement 7.1).
pub async fn federation_delete_trusted(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    let actor = caller.identity.username.clone();
    let op = operation_id_for(&headers, &actor, "federation.trusted.delete");
    let trust = trust_store(&state);
    let audit = state.audit.clone();
    let target = name.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    checks
        .commit(|conditions| async move {
            pw_adminops::federation::delete_trusted(
                &trust, &audit, &actor, &target, &op, conditions,
            )
            .await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "name": name }),
    ))
}

// --- pathways --------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct PathwayDto {
    pub id: String,
    pub owner: String,
    pub operation_id: String,
    pub generation: String,
    pub backend: String,
    pub host_id: Option<String>,
    pub status: String,
    pub labels: std::collections::BTreeMap<String, String>,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub spec_digest: String,
    pub tunnel_key: Option<String>,
}

fn pathway_dto(p: pw_pathways_svc::Pathway) -> PathwayDto {
    PathwayDto {
        id: p.id,
        owner: p.owner,
        operation_id: p.operation_id,
        generation: p.generation,
        backend: p.backend,
        host_id: p.host_id,
        status: status_str(p.status).to_string(),
        labels: p.labels,
        created_at_unix: unix(p.created_at),
        expires_at_unix: unix(p.expires_at),
        spec_digest: p.spec_digest,
        tunnel_key: p.connect.map(|c| c.tunnel_key),
    }
}

#[derive(Serialize)]
pub struct PathwayBackendOptions {
    pub backends: Vec<String>,
    pub default_backend: Option<String>,
    pub admission: Option<pw_pathways_svc::AdmissionDiagnostics>,
}

pub async fn pathway_backends(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<PathwayBackendOptions>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Pathway,
        Action::List,
        async {
            let options = match &state.pathways {
                Some(orch) => PathwayBackendOptions {
                    backends: orch.backends().names(),
                    default_backend: orch.default_backend().map(str::to_string),
                    admission: Some(orch.admission_diagnostics()),
                },
                None => PathwayBackendOptions {
                    admission: None,
                    backends: Vec::new(),
                    default_backend: None,
                },
            };
            Ok(Json(options))
        },
    )
    .await
}

pub async fn list_pathways(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<PathwayDto>>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Pathway,
        Action::List,
        async {
            let Some(orch) = &state.pathways else {
                return Ok(Json(Vec::new()));
            };
            let all = orch.list_visible().await?;
            Ok(Json(all.into_iter().map(pathway_dto).collect()))
        },
    )
    .await
}

pub async fn get_pathway(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
) -> AdminResult<Json<PathwayDto>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Pathway,
        Action::Read,
        async {
            let orch = state
                .pathways
                .as_ref()
                .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
            let p = orch.store().get(&id).await?;
            Ok(Json(pathway_dto(p)))
        },
    )
    .await
}
#[derive(Serialize)]
pub struct UnownedPathwayDto {
    pub source_key: String,
    pub source_revision: String,
    pub raw_sha256: String,
    pub reason: String,
}

pub async fn unowned_pathways(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<UnownedPathwayDto>>> {
    admin_read(&state, &caller, ResourceKind::Pathway, Action::List, async {
        let orch = state.pathways.as_ref()
            .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
        let records = orch.store().list_legacy_quarantine().await?;
        Ok(Json(records.into_iter().map(|record| UnownedPathwayDto {
            source_key: record.original_key, source_revision: record.original_revision,
            raw_sha256: record.raw_sha256, reason: record.reason,
        }).collect()))
    }).await
}

pub async fn cleanup_status_all(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_pathways_svc::CleanupStatus>>> {
    admin_read(&state, &caller, ResourceKind::Pathway, Action::List, async {
        let orch = state.pathways.as_ref()
            .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
        Ok(Json(orch.admin_cleanup_status_all().await?))
    }).await
}

pub async fn cleanup_status(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
) -> AdminResult<Json<Vec<pw_pathways_svc::CleanupStatus>>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Pathway,
        Action::Read,
        async {
            let orch = state.pathways.as_ref()
                .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
            Ok(Json(orch.admin_cleanup_status(&id).await?))
        },
    ).await
}

#[derive(Deserialize)]
pub struct RetryCleanupReq {
    pub queue: String,
    pub expected_revision: String,
}

pub async fn retry_cleanup(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RetryCleanupReq>,
) -> AdminResult<Json<pw_pathways_svc::CleanupStatus>> {
    let state = state.as_ref();
    let operation_id = required_operation_id_for(
        &headers, &caller.identity.username, "pathway.cleanup_retry",
    )?;
    let checks = admin_proof(state, &caller, ResourceKind::Pathway, Action::Delete).await?;
    let orch = state.pathways.as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    checks.commit(|conditions| async move {
        let status = orch.admin_retry_cleanup(
            &id, &req.queue, &req.expected_revision, &operation_id,
            &caller.identity.username, conditions,
        ).await?;
        Ok(Json(status))
    }).await.map_err(AdminError)
}


const DEFAULT_PATHWAY_TTL_SECS: u64 = 3600;
const DEFAULT_PATHWAY_VCPUS: u32 = 1;
const DEFAULT_PATHWAY_MEM_MIB: u32 = 512;

/// A console-friendly pathway create request: minimal fields, with backend defaults filled in by
/// [`build_create_req`]. The CLI door (`POST /auth/v1/pathways`) takes a full `CreateReq`; this
/// adapter shapes a friendlier form into the same `CreateReq` the orchestrator consumes.
#[derive(Deserialize)]
pub struct CreatePathwayReq {
    /// Empty → the orchestrator's configured default backend.
    #[serde(default)]
    pub backend: String,
    /// OCI image reference; empty → `scratch`.
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub vcpus: u32,
    #[serde(default)]
    pub mem_mib: u32,
    #[serde(default)]
    pub disk_mib: u32,
    /// `in_memory` | `tap` | `vsock` | `user_mode`; empty → `in_memory`.
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub egress_allowed: Vec<String>,
    #[serde(default)]
    pub unrestricted_egress: bool,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    /// Roles to delegate into the pathway (must be within the caller's delegatable set).
    #[serde(default)]
    pub roles: Vec<String>,
}

fn parse_network(s: &str) -> AdminResult<NetworkMode> {
    match s {
        "in_memory" => Ok(NetworkMode::InMemory),
        "tap" => Ok(NetworkMode::Tap),
        "vsock" => Ok(NetworkMode::Vsock),
        "user_mode" => Ok(NetworkMode::UserMode),
        other => Err(AdminError(Error::bad_parameter(format!(
            "unknown network mode '{other}'"
        )))),
    }
}

/// Shape a [`CreatePathwayReq`] into the orchestrator's [`CreateReq`], applying defaults.
fn build_create_req(req: CreatePathwayReq) -> AdminResult<CreateReq> {
    let network = match req.network.as_deref() {
        None | Some("") => NetworkMode::InMemory,
        Some(s) => parse_network(s)?,
    };
    let image = ImageSource::Oci(match req.image {
        Some(i) if !i.is_empty() => i,
        _ => "scratch".to_string(),
    });
    let egress = if req.unrestricted_egress {
        EgressPolicy::unrestricted()
    } else {
        EgressPolicy::restricted(req.egress_allowed)
    };
    let spec = PathwaySpec {
        backend: req.backend,
        image,
        vcpus: if req.vcpus == 0 {
            DEFAULT_PATHWAY_VCPUS
        } else {
            req.vcpus
        },
        mem_mib: if req.mem_mib == 0 {
            DEFAULT_PATHWAY_MEM_MIB
        } else {
            req.mem_mib
        },
        disk_mib: req.disk_mib,
        network,
        egress,
        labels: req.labels,
        ttl_secs: if req.ttl_secs == 0 {
            DEFAULT_PATHWAY_TTL_SECS
        } else {
            req.ttl_secs
        },
        identity: None,
    };
    Ok(CreateReq {
        spec,
        roles: req.roles,
    })
}

pub async fn create_pathway(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<CreatePathwayReq>,
) -> AdminResult<Json<PathwayDto>> {
    let state = state.as_ref();
    let operation_id =
        required_operation_id_for(&headers, &caller.identity.username, "pathway.create")?;
    let checks = admin_proof(state, &caller, ResourceKind::Pathway, Action::Create).await?;
    let orch = state
        .pathways
        .as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    let create_req = build_create_req(req)?;
    let pathway = checks
        .commit(|conditions| async move {
            let pathway = orch
                .create(&caller.context, &operation_id, create_req, conditions)
                .await?;
            audit(
                state,
                AuditEvent::new("pathway.created").with("pathway", &pathway.id),
                &caller.identity.username,
            )
            .await?;
            Ok(pathway)
        })
        .await?;
    Ok(Json(pathway_dto(pathway)))
}

pub async fn terminate_pathway(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AdminResult<Json<Value>> {
    let state = state.as_ref();
    let operation_id = required_operation_id_for(
        &headers,
        &caller.identity.username,
        "pathway.admin_terminate",
    )?;
    let checks = admin_proof(state, &caller, ResourceKind::Pathway, Action::Delete).await?;
    let id = id.as_str();
    let orch = state
        .pathways
        .as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    checks
        .commit(|conditions| async move {
            orch.admin_terminate(id, &operation_id, conditions).await?;
            audit(
                state,
                AuditEvent::new("pathway.admin_terminated").with("pathway", id),
                &caller.identity.username,
            )
            .await?;
            Ok(())
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "terminating", "id": id }),
    ))
}

/// Hide a pathway from operator listings while retaining cleanup ownership and quota until
/// authenticated physical absence proof is committed.
pub async fn force_hide_pathway(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AdminResult<Json<Value>> {
    let state = state.as_ref();
    let operation_id =
        required_operation_id_for(&headers, &caller.identity.username, "pathway.force_hide")?;
    let checks = admin_proof(state, &caller, ResourceKind::Pathway, Action::Delete).await?;
    let orch = state
        .pathways
        .as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    let pathway_id = id.clone();
    checks
        .commit(|conditions| async move {
            orch.admin_force_hide(&pathway_id, &operation_id, conditions).await?;
            audit(
                state,
                AuditEvent::new("pathway.force_hidden").with("pathway", &pathway_id),
                &caller.identity.username,
            )
            .await?;
            Ok(())
        })
        .await?;
    Ok(Json(serde_json::json!({
        "status": "cleanup_pending",
        "id": id,
        "quota_retained": true,
    })))
}

// --- connectors ------------------------------------------------------------------------------

pub async fn connectors(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_sso::resource::SsoConnectorSummary>>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::List,
        async { Ok(Json(state.providers.snapshot().summaries())) },
    )
    .await
}
pub async fn diagnose_connector(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<pw_sso::diagnostic::DiagnosticReport>> {
    let mut checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Read).await?;
    let snapshot = state.providers.snapshot();
    let summary = snapshot
        .summaries()
        .into_iter()
        .find(|summary| summary.name == name)
        .ok_or_else(|| Error::not_found("SSO connector not found"))?;
    let authority = state
        .providers
        .provider_authority(&name, summary.revision)
        .await?;
    checks.extend(authority.checks);
    admitted_read(&state, checks, async {
        let report = pw_sso::diagnostic::run(&name, authority.provider).await;
        state
            .audit
            .emit(
                pw_audit::AuditEvent::new("sso.connector_tested")
                    .with("actor", &caller.identity.username)
                    .with("connector", &name)
                    .with("protocol", format!("{:?}", summary.kind).to_lowercase())
                    .with("stage", "diagnostic")
                    .with("category", "completed"),
            )
            .await?;
        Ok(Json(report))
    })
    .await
}

// --- roles -----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct RoleDto {
    pub name: String,
    pub origin: String,
    pub editable: bool,
    pub allow: Vec<pw_rbac::Rule>,
    pub deny: Vec<pw_rbac::Rule>,
}

fn role_dto(sr: pw_rbac::StoredRole) -> RoleDto {
    let origin = match sr.origin {
        pw_rbac::RoleOrigin::Builtin => "builtin",
        pw_rbac::RoleOrigin::Config => "config",
        pw_rbac::RoleOrigin::Editable => "editable",
    };
    RoleDto {
        name: sr.role.name,
        origin: origin.to_string(),
        editable: sr.origin.editable(),
        allow: sr.role.allow,
        deny: sr.role.deny,
    }
}

pub async fn list_roles(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<RoleDto>>> {
    let roles = admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::List,
        async {
            Ok(pw_adminops::roles::list(&state.roles)
                .await?
                .into_iter()
                .map(role_dto)
                .collect())
        },
    )
    .await?;
    Ok(Json(roles))
}

pub async fn get_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<RoleDto>> {
    let role = admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async {
            match state.roles.get(&name).await? {
                Some(sr) => Ok(role_dto(sr)),
                None => Err(Error::not_found(format!("role '{name}'")).into()),
            }
        },
    )
    .await?;
    Ok(Json(role))
}

pub async fn create_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(role): Json<Role>,
) -> AdminResult<Json<Value>> {
    let name = role.name.clone();
    let op = operation_id_for(&headers, &caller.identity.username, "role.create");
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    let roles = state.roles.clone();
    let audit = state.audit.clone();
    let actor = caller.identity.username.clone();
    checks
        .commit(|conditions| async move {
            pw_adminops::roles::create(&roles, &audit, &actor, role, &op, conditions).await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "created", "name": name }),
    ))
}

/// Role updates optionally require a same-browser `Kind::Admin` action. When supplied, its
/// server-derived operation/role/connector bindings are fenced and its spend is published with
/// the audited role mutation; create/delete and legacy callers retain their existing fail-closed
/// admission path.
pub async fn update_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(mut role): Json<Role>,
) -> AdminResult<Json<Value>> {
    role.name = name.clone();
    match state.roles.get(&name).await? {
        Some(sr) if !sr.origin.editable() => {
            return Err(AdminError(Error::bad_parameter(format!("role '{name}' is not editable"))))
        }
        Some(_) => {}
        None => return Err(AdminError(Error::not_found(format!("role '{name}'")))),
    }
    let op = operation_id_for(&headers, &caller.identity.username, "role.update");
    let mut checks = caller.admission.clone();
    let policy = match state.checker.check_action(
        &caller.identity, ResourceKind::Cluster, Action::Write, &Labels::new()
    ).await? {
        pw_rbac::ActionAdmission::Ordinary(fresh) => { checks.extend(fresh); None }
        pw_rbac::ActionAdmission::Delegated { checks: fresh, policy_digest } => {
            checks.extend(fresh);
            Some(hex::encode(policy_digest))
        }
    };
    let approval = headers.get("x-admin-approval-id").and_then(|v| v.to_str().ok());
    if policy.is_some() != approval.is_some() {
        return Err(AdminError(Error::mfa_required("role update approval does not match current policy")));
    }
    let mut spend = None;
    if let (Some(id), Some(policy)) = (approval, policy) {
        let connector = caller.context.connector_id();
        let revision = state.providers.snapshot().revision(connector)
            .ok_or_else(|| AdminError(Error::access_denied("approval provider is not active")))?;
        if caller.context.connector_revision() != Some(revision) {
            return Err(AdminError(Error::access_denied("approval session has a stale connector revision")));
        }
        checks.extend(state.providers.provider_authority(connector, revision).await?.checks);
        let target = hex::encode(ring::digest::digest(&ring::digest::SHA256, name.as_bytes()).as_ref());
        let encoded = serde_json::to_vec(&role).map_err(|_| AdminError(Error::bad_parameter("invalid role")))?;
        let action = hex::encode(ring::digest::digest(&ring::digest::SHA256, &encoded).as_ref());
        let subject = caller.context.federated_subject_binding()
            .ok_or_else(|| AdminError(Error::access_denied("verified federated subject required")))?;
        let expected = pw_adminops::actions::Operation {
            operation_id: Some(&op), principal: &caller.identity.username, subject_binding: subject,
            session_id: &caller.session_id, target_digest: &target, action_digest: &action,
            policy_revision: &policy, context: "role.update", connector,
            connector_revision: revision, kind: pw_adminops::actions::Kind::Admin,
        };
        let admitted = pw_adminops::actions::admit(&state.backend, id, &expected, &[]).await?;
        spend = Some(admitted);
    }
    let roles = state.roles.clone();
    let audit = state.audit.clone();
    let actor = caller.identity.username.clone();
    if let Some(spend) = spend {
        checks.commit(|conditions| async move {
            pw_adminops::roles::put_approved(&roles, &audit, &actor, role, &op, conditions, spend).await
        }).await?;
    } else {
        checks.commit(|conditions| async move {
            pw_adminops::roles::put(&roles, &audit, &actor, role, &op, conditions).await
        }).await?;
    }
    Ok(Json(serde_json::json!({ "status": "updated", "name": name })))
}
pub async fn delete_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    let op = operation_id_for(&headers, &caller.identity.username, "role.delete");
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    let roles = state.roles.clone();
    let audit = state.audit.clone();
    let actor = caller.identity.username.clone();
    let target = name.clone();
    checks
        .commit(|conditions| async move {
            pw_adminops::roles::delete(&roles, &audit, &actor, &target, &op, conditions).await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "name": name }),
    ))
}
// --- users / groups (SCIM-backed mutations) --------------------------------------------------

pub async fn list_users(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<pw_scim::ScimUser>>> {
    let store = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
    let users = admin_read(&state, &caller, ResourceKind::User, Action::List, async {
        Ok(store.users().await?)
    })
    .await?;
    Ok(Json(users))
}

pub async fn list_groups(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<pw_scim::UserGroup>>> {
    let store = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
    let groups = admin_read(&state, &caller, ResourceKind::User, Action::List, async {
        Ok(store
            .groups()
            .await?
            .into_iter()
            .map(|authority| authority.group)
            .collect())
    })
    .await?;
    Ok(Json(groups))
}

/// Validate a SCIM name is safe as a backend key (non-empty, `[A-Za-z0-9_.@-]`).
fn validate_scim_name(name: &str) -> AdminResult<()> {
    if name.is_empty() {
        return Err(AdminError(Error::bad_parameter("name must not be empty")));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        return Err(AdminError(Error::bad_parameter(format!(
            "name '{name}' has invalid characters"
        ))));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct CreateUserReq {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
}

pub async fn create_user(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<CreateUserReq>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&req.username)?;
    let user = pw_scim::ScimUser {
        name: req.username.clone(),
        display_name: req.display_name,
        external_id: String::new(),
        active: true,
    };
    let op = operation_id_for(&headers, &caller.identity.username, "scim.user.create");
    let store = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
    let actor = caller.identity.username.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(|conditions| async move { store.create_user(user, &actor, &op, conditions).await })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "created", "username": req.username }),
    ))
}

pub async fn delete_user(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    let op = operation_id_for(&headers, &caller.identity.username, "scim.user.delete");
    let accounts = AccountLifecycle::new(
        state.backend.clone(),
        state.audit.clone(),
        Some(state.web_users.clone()),
    )?;
    let actor = caller.identity.username.clone();
    let target = name.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(|conditions| async move {
            accounts
                .deactivate(
                    AccountDeactivation::DeleteScim(&target),
                    &actor,
                    &op,
                    conditions,
                )
                .await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "username": name }),
    ))
}

#[derive(Deserialize)]
pub struct CreateGroupReq {
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
}
pub async fn create_group(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<CreateGroupReq>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&req.name)?;
    let mut group = pw_scim::UserGroup::new(req.name.clone());
    group.members = req.members;
    let op = operation_id_for(&headers, &caller.identity.username, "scim.group.create");
    let store = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
    let actor = caller.identity.username.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(
            |conditions| async move { store.create_group(group, &actor, &op, conditions).await },
        )
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "created", "group": req.name }),
    ))
}

pub async fn delete_group(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    let op = operation_id_for(&headers, &caller.identity.username, "scim.group.delete");
    let store = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
    let actor = caller.identity.username.clone();
    let target = name.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(
            |conditions| async move { store.delete_group(&target, &actor, &op, conditions).await },
        )
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "group": name }),
    ))
}

#[derive(Deserialize)]
pub struct BindingReq {
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Set the roles a group grants its members. Persisted to `/group_bindings/<group>` where the auth
/// service reads it live at cert issuance (Requirement 10).
pub async fn put_group_binding(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<BindingReq>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    // Warn (don't reject) when a bound role isn't defined, so a typo is visible to the admin.
    let mut unknown = Vec::new();
    for role in &req.roles {
        if state.roles.get(role).await?.is_none() {
            unknown.push(role.clone());
        }
    }
    let op = operation_id_for(&headers, &caller.identity.username, "scim.group.binding");
    let store = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
    let actor = caller.identity.username.clone();
    let roles = req.roles.clone();
    let target = name.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(|conditions| async move {
            store
                .put_binding(&target, roles.clone(), &actor, &op, conditions)
                .await
        })
        .await?;
    Ok(Json(serde_json::json!({
        "status": "bound",
        "group": name,
        "roles": req.roles,
        "unknown_roles": unknown,
    })))
}

// --- local web users (console login accounts) ------------------------------------------------

#[derive(Deserialize)]
pub struct CreateWebUser {
    pub username: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub password: String,
}

#[derive(Deserialize)]
pub struct UpdateWebUser {
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    #[serde(default)]
    pub password: Option<String>,
}

pub async fn list_federated_aliases(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<pw_webuser::FederatedAlias>>> {
    admin_read(&state, &caller, ResourceKind::User, Action::List, async {
        Ok(Json(state.web_users.federated_aliases().await?))
    }).await
}


pub async fn rebind_federated_alias(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<pw_webuser::FederatedRebind>,
) -> AdminResult<Json<Value>> {
    let actor = caller.identity.username.clone();
    let op = operation_id_for(&headers, &actor, "federated_alias.rebind");
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    let result = checks
        .commit(|conditions| async move {
            let (principal, _) = state
                .web_users
                .rebind_federated(&actor, &op, &req, &conditions)
                .await?;
            Ok(serde_json::json!({ "status": "rebound", "principal": principal }))
        })
        .await?;
    Ok(Json(result))
}

pub async fn list_webusers(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<pw_webuser::WebUserView>>> {
    let users = admin_read(&state, &caller, ResourceKind::User, Action::List, async {
        Ok(state.web_users.list().await?)
    })
    .await?;
    Ok(Json(users))
}
pub async fn create_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<CreateWebUser>,
) -> AdminResult<Json<Value>> {
    let username = req.username.clone();
    let op = operation_id_for(&headers, &caller.identity.username, "webuser.create");
    let actor = caller.identity.username.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(|conditions| async move {
            state
                .web_users
                .put(
                    &req.username,
                    req.roles,
                    &req.password,
                    &actor,
                    &op,
                    conditions,
                )
                .await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "created", "username": username }),
    ))
}

pub async fn update_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateWebUser>,
) -> AdminResult<Json<Value>> {
    let op = operation_id_for(&headers, &caller.identity.username, "webuser.update");
    let actor = caller.identity.username.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::User, Action::Write).await?;
    let name = name.as_str();
    checks
        .commit(|conditions| async move {
            state
                .web_users
                .update(
                    name,
                    req.roles,
                    req.password.as_deref(),
                    &actor,
                    &op,
                    conditions,
                )
                .await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "updated", "username": name }),
    ))
}
pub async fn delete_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    let state = state.as_ref();
    let op = operation_id_for(&headers, &caller.identity.username, "webuser.delete");
    let actor = caller.identity.username.clone();
    let accounts = AccountLifecycle::new(
        state.backend.clone(),
        state.audit.clone(),
        Some(state.web_users.clone()),
    )?;
    let checks = admin_proof(state, &caller, ResourceKind::User, Action::Write).await?;
    checks
        .commit(|conditions| {
            accounts.deactivate(
                AccountDeactivation::DeleteLocal(&name),
                &actor,
                &op,
                conditions,
            )
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "username": name }),
    ))
}

// --- config ----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct ConfigView {
    pub effective: Value,
    pub runtime_mutable_paths: Vec<String>,
    /// Per-field annotation: each present leaf field path → whether it is runtime-mutable.
    pub mutability: std::collections::BTreeMap<String, bool>,
    pub pending_restart: Vec<String>,
}

/// Collect the dotted leaf-field paths of a JSON object (used to annotate per-field mutability).
fn leaf_paths(value: &Value, prefix: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                leaf_paths(v, &path, out);
            }
        }
        _ if !prefix.is_empty() => out.push(prefix.to_string()),
        _ => {}
    }
}

pub async fn get_config(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<ConfigView>> {
    let view = admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async {
            let effective = state.config.redacted_value()?;
            let mut paths = Vec::new();
            leaf_paths(&effective, "", &mut paths);
            let mutability = paths
                .into_iter()
                .map(|p| (p.clone(), pw_config::is_runtime_mutable(&p)))
                .collect();
            Ok(ConfigView {
                effective,
                runtime_mutable_paths: pw_config::RUNTIME_MUTABLE_PATHS
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                mutability,
                pending_restart: state.config.pending_paths().await?,
            })
        },
    )
    .await?;
    Ok(Json(view))
}
pub async fn put_config(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(patch): Json<ConfigPatch>,
) -> AdminResult<Json<Value>> {
    let path = patch.path.clone();
    let op = operation_id_for(&headers, &caller.identity.username, "config.apply");
    let actor = caller.identity.username.clone();
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    let outcome = checks
        .commit(
            |conditions| async move { state.config.apply(patch, &actor, &op, conditions).await },
        )
        .await?;
    let outcome_str = match outcome {
        pw_config::ApplyOutcome::AppliedLive => "applied_live",
        pw_config::ApplyOutcome::StagedPendingRestart => "staged_pending_restart",
    };
    Ok(Json(
        serde_json::json!({ "outcome": outcome_str, "path": path }),
    ))
}

// --- audit -----------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AuditQuery {
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn audit_search(
    Extension(caller): Extension<Caller>,
    State(state): State<Arc<AdminState>>,
    Query(q): Query<AuditQuery>,
) -> AdminResult<Json<Vec<AuditEvent>>> {
    admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async {
            Ok(Json(
                pw_adminops::audit_ops::search(&state.audit, q.kind, q.limit).await?,
            ))
        },
    )
    .await
}

// --- session recordings ----------------------------------------------------------------------

/// Authorize a recording action for `caller`. Recording access is a distinct permission
/// (specs/session-recording; REQ-031): the console `admin` role grants it, as does any role that
/// carries an explicit `Recording` RBAC rule; everything else is denied fail-closed (REQ-032) and the
/// denial is audited (REQ-029).
pub(crate) async fn authorize_recording(
    state: &AdminState,
    caller: &Caller,
    action: pw_rbac::Action,
    target_desc: &str,
) -> AdminResult<AdmissionChecks> {
    let decision = admin_proof(state, caller, ResourceKind::Recording, action).await;
    let error = match decision {
        Ok(checks) => return Ok(checks),
        Err(error) => error,
    };
    audit(
        state,
        AuditEvent::new(events::RECORDING_ACCESS_DENIED)
            .with("target", target_desc)
            .with("action", format!("{action:?}")),
        &caller.identity.username,
    )
    .await?;
    Err(error)
}

#[derive(Deserialize)]
pub struct RecordingsQuery {
    pub user: Option<String>,
    pub target: Option<String>,
    /// Session kind filter: `ssh-pty`, `ssh-exec`, `ssh-shell`, or `pathway`.
    pub kind: Option<String>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

fn parse_kind(s: &str) -> AdminResult<pw_session::SessionKind> {
    match s {
        "ssh-pty" => Ok(pw_session::SessionKind::SshPty),
        "ssh-exec" => Ok(pw_session::SessionKind::SshExec),
        "ssh-shell" => Ok(pw_session::SessionKind::SshShell),
        "pathway" => Ok(pw_session::SessionKind::Pathway),
        other => Err(AdminError(Error::bad_parameter(format!(
            "unknown recording kind '{other}' (use ssh-pty, ssh-exec, ssh-shell, or pathway)"
        )))),
    }
}

/// List recordings, newest-first, filtered and paginated (REQ-018, REQ-024).
pub async fn list_recordings(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Query(q): Query<RecordingsQuery>,
) -> AdminResult<Json<Vec<pw_recording::index::RecordingIndex>>> {
    let checks = authorize_recording(&state, &caller, pw_rbac::Action::List, "*").await?;
    let kind = match &q.kind {
        Some(k) => Some(parse_kind(k)?),
        None => None,
    };
    let filter = pw_recording::index::ListFilter {
        user: q.user,
        target: q.target,
        kind,
        from_ms: q.from,
        to_ms: q.to,
    };
    let page = pw_recording::Page {
        cursor: q.cursor,
        limit: q.limit.unwrap_or(0),
    };
    admitted_read(&state, checks, async {
        Ok(Json(state.recordings.list(&filter, &page).await?))
    })
    .await
}

/// Fetch one recording's metadata (REQ-026 labeling data).
pub async fn get_recording(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> AdminResult<Json<pw_recording::index::RecordingIndex>> {
    let checks = authorize_recording(&state, &caller, pw_rbac::Action::Read, &id).await?;
    admitted_read(&state, checks, async {
        Ok(Json(state.recordings.get(&id).await?))
    })
    .await
}

#[derive(Deserialize)]
pub struct StreamQuery {
    /// Resume from this chunk sequence (0 = whole recording).
    #[serde(default)]
    pub from_seq: Option<u64>,
}

/// Build the asciicast v2 document (header + event lines) for a recording, resuming at `from_seq`.
/// The header is emitted only when starting from the beginning.
async fn asciicast_body(state: &AdminState, id: &str, from_seq: u64) -> AdminResult<String> {
    let idx = state.recordings.get(id).await?;
    let mut out = String::new();
    if from_seq == 0 {
        let title = format!("{:?} {}@{}", idx.kind, idx.user, idx.target);
        let header = pw_recording::format::AsciicastHeader::new(
            idx.cols,
            idx.rows,
            idx.started_ms / 1000,
            Some(title),
        );
        out.push_str(&header.to_json_line()?);
        out.push('\n');
    }
    for ev in state.recordings.stream_events(id, from_seq).await? {
        out.push_str(&ev.to_asciicast_line()?);
        out.push('\n');
    }
    Ok(out)
}

/// Stream a recording's asciicast events for playback, resuming from `from_seq` (REQ-027). Content
/// access is audited (REQ-030). Retrieval is incremental via `from_seq`; a single response is
/// currently materialized before sending (true chunked streaming is a later refinement).
pub async fn stream_recording(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    Query(q): Query<StreamQuery>,
) -> AdminResult<axum::response::Response> {
    let checks = authorize_recording(&state, &caller, pw_rbac::Action::Read, &id).await?;
    admitted_read(&state, checks, async {
        let from_seq = q.from_seq.unwrap_or(0);
        let body = asciicast_body(&state, &id, from_seq).await?;
        if from_seq == 0 {
            audit(
                &state,
                AuditEvent::new(events::RECORDING_VIEWED)
                    .with("session_id", &id)
                    .with("mode", "stream"),
                &caller.identity.username,
            )
            .await?;
        }
        Ok((
            [(http::header::CONTENT_TYPE, "application/x-asciicast")],
            body,
        )
            .into_response())
    })
    .await
}

/// Download a recording as a complete `.cast` file (REQ-028). Content access is audited (REQ-030).
pub async fn export_recording(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> AdminResult<axum::response::Response> {
    let checks = authorize_recording(&state, &caller, pw_rbac::Action::Read, &id).await?;
    admitted_read(&state, checks, async {
        let body = state.recordings.export_cast(&id).await?;
        audit(
            &state,
            AuditEvent::new(events::RECORDING_VIEWED)
                .with("session_id", &id)
                .with("mode", "export"),
            &caller.identity.username,
        )
        .await?;
        let disposition = format!("attachment; filename=\"{id}.cast\"");
        Ok((
            [
                (
                    http::header::CONTENT_TYPE,
                    "application/x-asciicast".to_string(),
                ),
                (http::header::CONTENT_DISPOSITION, disposition),
            ],
            body,
        )
            .into_response())
    })
    .await
}

// --- locks -----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct LockDto {
    pub target: String,
    pub reason: String,
    pub expires_at_unix: Option<u64>,
}

#[derive(Deserialize)]
pub struct LockReq {
    pub target: String,
    #[serde(default)]
    pub reason: String,
    /// Lock lifetime in seconds; `0`/absent means no expiry. Converged with the CLI door, which has
    /// always supported a TTL (Requirement 9.5).
    #[serde(default)]
    pub ttl_secs: u64,
}

pub async fn list_locks(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<Json<Vec<LockDto>>> {
    let locks = admin_read(
        &state,
        &caller,
        ResourceKind::Cluster,
        Action::Read,
        async {
            Ok(pw_adminops::locks::list(&state.locks)
                .await?
                .into_iter()
                .map(|l| LockDto {
                    target: l.target,
                    reason: l.reason,
                    expires_at_unix: l.expires_at.map(unix),
                })
                .collect())
        },
    )
    .await?;
    Ok(Json(locks))
}

pub async fn create_lock(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(req): Json<LockReq>,
) -> AdminResult<Json<Value>> {
    let op = operation_id_for(&headers, &caller.identity.username, "lock.create");
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    let locks = state.locks.clone();
    let audit = state.audit.clone();
    let actor = caller.identity.username.clone();
    let target = req.target.as_str();
    let reason = req.reason.clone();
    let ttl_secs = req.ttl_secs;
    checks
        .commit(|conditions| async move {
            pw_adminops::locks::create(
                &locks,
                &audit,
                &actor,
                target,
                &reason,
                ttl_secs,
                pw_adminops::OperationContext {
                    operation_id: op.clone(),
                    checks: conditions,
                },
            )
            .await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "locked", "target": target }),
    ))
}

pub async fn delete_lock(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(target): Path<String>,
) -> AdminResult<Json<Value>> {
    let op = operation_id_for(&headers, &caller.identity.username, "lock.delete");
    let checks = admin_proof(&state, &caller, ResourceKind::Cluster, Action::Write).await?;
    let locks = state.locks.clone();
    let audit = state.audit.clone();
    let actor = caller.identity.username.clone();
    let name = target.clone();
    checks
        .commit(|conditions| async move {
            pw_adminops::locks::delete(&locks, &audit, &actor, &name, &op, conditions).await
        })
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "unlocked", "target": target }),
    ))
}

#[cfg(test)]
mod pathway_req_tests {
    use super::*;

    fn minimal() -> CreatePathwayReq {
        CreatePathwayReq {
            backend: String::new(),
            image: None,
            vcpus: 0,
            mem_mib: 0,
            disk_mib: 0,
            network: None,
            egress_allowed: Vec::new(),
            unrestricted_egress: false,
            ttl_secs: 0,
            labels: Default::default(),
            roles: Vec::new(),
        }
    }

    #[test]
    fn build_create_req_rejects_unknown_network() {
        let mut r = minimal();
        r.network = Some("quantum".into());
        assert!(matches!(
            build_create_req(r),
            Err(AdminError(Error::BadParameter(_)))
        ));
    }
}

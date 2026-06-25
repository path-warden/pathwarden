//! Admin API handlers. Each is a plain axum function over [`AdminState`], returning
//! `Result<Json<T>, AdminError>`. Reads are secret-free projections; mutations validate, are audited,
//! and never partially apply (Requirements 2–14, 16).

use crate::auth::Caller;
use crate::error::{AdminError, AdminResult};
use crate::state::{AdminState, ConnectorInfo};
use crate::audit;
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use pw_audit::{events, AuditEvent};
use pw_config::ConfigPatch;
use pw_errs::Error;
use pw_locks::Lock;
use pw_metrics::{HostUtil, MetricsSnapshot};
use pw_pathways::ComputeStatus;
use pw_rbac::Role;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::SystemTime;

// --- helpers ---------------------------------------------------------------------------------

fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

/// Read and decode every value under `[start, end)` into the typed record `T`.
async fn list_typed<T: serde::de::DeserializeOwned>(
    state: &AdminState,
    start: &str,
    end: &str,
) -> AdminResult<Vec<T>> {
    let items = state.backend.get_range(start, end, 0).await?;
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        out.push(
            serde_json::from_slice(&it.value)
                .map_err(|e| AdminError(Error::internal(format!("decode {}: {e}", it.key))))?,
        );
    }
    Ok(out)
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
    state.sessions.revoke(&caller.session_id).await?;
    audit(
        &state,
        AuditEvent::new(events::SESSION_END).with("kind", "admin_logout"),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "logged_out" })))
}

// --- overview / metrics ----------------------------------------------------------------------

#[derive(Serialize)]
pub struct Overview {
    pub relays: usize,
    pub hosts: usize,
    pub pathways: std::collections::BTreeMap<String, usize>,
    pub connectors: usize,
    pub auth_healthy: bool,
    pub proxy_healthy: bool,
}

/// Build the current metrics snapshot from live structures (shared by `/overview`, `/metrics`, and
/// the debug `/metrics` source) so every surface is consistent (Requirement 12.3).
pub async fn build_snapshot(state: &AdminState) -> MetricsSnapshot {
    let relays = state.relays.list().len();
    let hosts = state.hosts.list().await;
    let host_utils: Vec<HostUtil> = hosts
        .iter()
        .map(|h| HostUtil {
            in_use: h.in_use,
            capacity: h.capacity,
        })
        .collect();
    let statuses: Vec<String> = match &state.pathways {
        Some(orch) => orch
            .list_all()
            .await
            .unwrap_or_default()
            .iter()
            .map(|p| status_str(p.status).to_string())
            .collect(),
        None => Vec::new(),
    };
    MetricsSnapshot::assemble(
        &state.metrics,
        relays,
        &host_utils,
        &statuses,
        state.connectors.len(),
    )
}

pub async fn overview(State(state): State<Arc<AdminState>>) -> Json<Overview> {
    let snap = build_snapshot(&state).await;
    Json(Overview {
        relays: snap.relays_connected,
        hosts: snap.hosts_connected,
        pathways: snap.pathways_by_status,
        connectors: snap.connectors_configured,
        // No health source is wired into the admin state yet; report healthy.
        auth_healthy: true,
        proxy_healthy: true,
    })
}

pub async fn metrics(State(state): State<Arc<AdminState>>) -> Json<MetricsSnapshot> {
    Json(build_snapshot(&state).await)
}

/// A [`pw_metrics::MetricsSource`] over the admin state, so the debug `/metrics` endpoint serves the
/// exact same snapshot as `/admin/v1/metrics`.
pub struct AdminMetricsSource {
    pub state: Arc<AdminState>,
}

#[async_trait::async_trait]
impl pw_metrics::MetricsSource for AdminMetricsSource {
    async fn snapshot(&self) -> MetricsSnapshot {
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

pub async fn relays(State(state): State<Arc<AdminState>>) -> Json<Vec<RelayDto>> {
    let out = state
        .relays
        .list()
        .into_iter()
        .map(|r| RelayDto {
            id: r.id,
            kind: match r.kind {
                pw_tunnel::RelayKind::ClusterNode => "cluster_node".into(),
                pw_tunnel::RelayKind::Pathway => "pathway".into(),
            },
            connected_at_unix: unix(r.connected_at),
        })
        .collect();
    Json(out)
}

pub async fn hosts(
    State(state): State<Arc<AdminState>>,
) -> Json<Vec<pw_pathways_remote::HostInfo>> {
    Json(state.hosts.list().await)
}

// --- pathways --------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct PathwayDto {
    pub id: String,
    pub owner: String,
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

pub async fn list_pathways(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<PathwayDto>>> {
    let Some(orch) = &state.pathways else {
        return Ok(Json(Vec::new()));
    };
    let all = orch.list_all().await?;
    Ok(Json(all.into_iter().map(pathway_dto).collect()))
}

pub async fn get_pathway(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
) -> AdminResult<Json<PathwayDto>> {
    let orch = state
        .pathways
        .as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    let p = orch.store().get(&id).await?;
    Ok(Json(pathway_dto(p)))
}

pub async fn terminate_pathway(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> AdminResult<Json<Value>> {
    let orch = state
        .pathways
        .as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    orch.admin_terminate(&id).await?;
    audit(
        &state,
        AuditEvent::new("pathway.admin_terminated").with("pathway", &id),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "terminating", "id": id })))
}

// --- connectors ------------------------------------------------------------------------------

pub async fn connectors(State(state): State<Arc<AdminState>>) -> Json<Vec<ConnectorInfo>> {
    Json((*state.connectors).clone())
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

pub async fn list_roles(State(state): State<Arc<AdminState>>) -> AdminResult<Json<Vec<RoleDto>>> {
    let roles = state.roles.list().await?;
    Ok(Json(roles.into_iter().map(role_dto).collect()))
}

pub async fn get_role(
    State(state): State<Arc<AdminState>>,
    Path(name): Path<String>,
) -> AdminResult<Json<RoleDto>> {
    match state.roles.get(&name).await? {
        Some(sr) => Ok(Json(role_dto(sr))),
        None => Err(AdminError(Error::not_found(format!("role '{name}'")))),
    }
}

pub async fn create_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Json(role): Json<Role>,
) -> AdminResult<Json<Value>> {
    // Reject a duplicate name up front (409); the store also rejects shadowing immutable roles.
    if state.roles.get(&role.name).await?.is_some() {
        return Err(AdminError(Error::already_exists(format!(
            "role '{}' already exists",
            role.name
        ))));
    }
    let name = role.name.clone();
    state.roles.put(role).await?;
    audit(
        &state,
        AuditEvent::new("role.created").with("role", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "created", "name": name })))
}

pub async fn update_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    Json(mut role): Json<Role>,
) -> AdminResult<Json<Value>> {
    // The body must target the named editable role and that role must already exist.
    role.name = name.clone();
    match state.roles.get(&name).await? {
        Some(sr) if !sr.origin.editable() => {
            return Err(AdminError(Error::bad_parameter(format!(
                "role '{name}' is not editable"
            ))));
        }
        Some(_) => {}
        None => return Err(AdminError(Error::not_found(format!("role '{name}'")))),
    }
    state.roles.put(role).await?;
    audit(
        &state,
        AuditEvent::new("role.updated").with("role", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "updated", "name": name })))
}

pub async fn delete_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state.roles.delete(&name).await?;
    audit(
        &state,
        AuditEvent::new("role.deleted").with("role", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "deleted", "name": name })))
}

// --- users / groups (SCIM-backed, read-only) -------------------------------------------------

pub async fn list_users(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_scim::ScimUser>>> {
    Ok(Json(
        list_typed(&state, "/scim_users/default/", "/scim_users/default0").await?,
    ))
}

pub async fn list_groups(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_scim::UserGroup>>> {
    Ok(Json(
        list_typed(&state, "/usergroups/default/", "/usergroups/default0").await?,
    ))
}

// --- config ----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct ConfigView {
    pub effective: Value,
    pub runtime_mutable_paths: Vec<String>,
    pub pending_restart: Vec<String>,
}

pub async fn get_config(State(state): State<Arc<AdminState>>) -> AdminResult<Json<ConfigView>> {
    Ok(Json(ConfigView {
        effective: state.config.redacted_value()?,
        runtime_mutable_paths: pw_config::RUNTIME_MUTABLE_PATHS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        pending_restart: state.config.pending_paths().await?,
    }))
}

pub async fn put_config(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Json(patch): Json<ConfigPatch>,
) -> AdminResult<Json<Value>> {
    let path = patch.path.clone();
    let outcome = state.config.apply(patch).await?;
    let outcome_str = match outcome {
        pw_config::ApplyOutcome::AppliedLive => "applied_live",
        pw_config::ApplyOutcome::StagedPendingRestart => "staged_pending_restart",
    };
    audit(
        &state,
        AuditEvent::new("config.changed")
            .with("path", &path)
            .with("outcome", outcome_str),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "outcome": outcome_str, "path": path })))
}

// --- audit -----------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AuditQuery {
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn audit_search(
    State(state): State<Arc<AdminState>>,
    Query(q): Query<AuditQuery>,
) -> AdminResult<Json<Vec<AuditEvent>>> {
    let limit = q.limit.unwrap_or(100);
    Ok(Json(state.audit.search(q.kind, limit).await?))
}

// --- locks -----------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LockReq {
    pub target: String,
    #[serde(default)]
    pub reason: String,
}

pub async fn create_lock(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Json(req): Json<LockReq>,
) -> AdminResult<Json<Value>> {
    if req.target.trim().is_empty() {
        return Err(AdminError(Error::bad_parameter("lock target is required")));
    }
    state
        .locks
        .create(Lock {
            target: req.target.clone(),
            reason: req.reason.clone(),
            expires_at: None,
        })
        .await?;
    audit(
        &state,
        AuditEvent::new(events::LOCK_CREATED).with("target", &req.target),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "locked", "target": req.target })))
}

pub async fn delete_lock(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(target): Path<String>,
) -> AdminResult<Json<Value>> {
    state.locks.delete(&target).await?;
    audit(
        &state,
        AuditEvent::new(events::LOCK_DELETED).with("target", &target),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "unlocked", "target": target })))
}

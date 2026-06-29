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
    /// `None` = unknown (health probe errored); surfaced explicitly, never coerced to healthy.
    pub auth_healthy: Option<bool>,
    pub proxy_healthy: Option<bool>,
    pub health_details: Vec<String>,
}

/// Build the current metrics snapshot from live structures (shared by `/overview`, `/metrics`, and
/// the debug `/metrics` source) so every surface is consistent (Requirement 12.3).
pub async fn build_snapshot(state: &AdminState) -> MetricsSnapshot {
    let relay_kinds: Vec<String> = state
        .relays
        .list()
        .into_iter()
        .map(|r| match r.kind {
            pw_tunnel::RelayKind::ClusterNode => "cluster_node".to_string(),
            pw_tunnel::RelayKind::Pathway => "pathway".to_string(),
            pw_tunnel::RelayKind::Leaf => "leaf".to_string(),
        })
        .collect();
    let hosts = state.hosts.list().await;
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
            .await
            .unwrap_or_default()
            .iter()
            .map(|p| pw_metrics::PathwayMetric {
                status: status_str(p.status).to_string(),
                backend: p.backend.clone(),
            })
            .collect(),
        None => Vec::new(),
    };
    MetricsSnapshot::assemble(
        &state.metrics,
        &relay_kinds,
        &host_utils,
        &pathways,
        state.connectors.len(),
    )
}

pub async fn overview(State(state): State<Arc<AdminState>>) -> Json<Overview> {
    let snap = build_snapshot(&state).await;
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
                pw_tunnel::RelayKind::Leaf => "leaf".into(),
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
    pub token: String,
}

#[derive(Deserialize, Default)]
pub struct MintTokenReq {
    #[serde(default)]
    pub ttl_secs: u64,
}

const DEFAULT_FED_TOKEN_TTL_SECS: u64 = 3600;

fn trust_store(state: &AdminState) -> pw_federation::TrustStore {
    pw_federation::TrustStore::new(state.backend.clone())
}

/// `GET /admin/v1/federation/remote_clusters` — leaves connected to this (root) cluster, annotated
/// with live tunnel status from the relay pool (Requirement 10.1).
pub async fn federation_remote_clusters(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<RemoteClusterDto>>> {
    let remotes = trust_store(&state).list_remote().await?;
    let out = remotes
        .into_iter()
        .map(|rc| RemoteClusterDto {
            online: state.relays.contains(&format!("leaf/{}", rc.name)),
            name: rc.name,
            enabled: rc.enabled,
            created_at_unix: unix(rc.created_at),
        })
        .collect();
    Ok(Json(out))
}

/// `GET /admin/v1/federation/trusted` — roots this (leaf) cluster trusts, with the role map
/// (Requirement 10.2).
pub async fn federation_trusted_clusters(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<TrustedClusterDto>>> {
    let trusted = trust_store(&state).list_trusted().await?;
    let out = trusted
        .into_iter()
        .map(|tc| TrustedClusterDto {
            name: tc.name,
            enabled: tc.enabled,
            tunnel_addr: tc.tunnel_addr,
            role_map: tc.role_map,
            created_at_unix: unix(tc.created_at),
        })
        .collect();
    Ok(Json(out))
}

/// `POST /admin/v1/federation/tokens` — mint a single-use trusted-cluster join token, returned once
/// (Requirement 10.3). Refused when the CA is not persistent (Requirement 14.3).
pub async fn federation_mint_token(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    body: Option<Json<MintTokenReq>>,
) -> AdminResult<Json<FederationTokenDto>> {
    if !state.persistent_ca {
        return Err(AdminError(Error::bad_parameter(
            "trusted clusters require a persistent CA (start without --dev and with a stable \
             PATHWARD_ENCRYPTION_KEY)",
        )));
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let ttl = if req.ttl_secs == 0 {
        DEFAULT_FED_TOKEN_TTL_SECS
    } else {
        req.ttl_secs
    };
    let token = random_token()?;
    pw_federation::FederationTokens::new(state.backend.clone())
        .mint(&token, Some(SystemTime::now() + std::time::Duration::from_secs(ttl)))
        .await?;
    audit(
        &state,
        AuditEvent::new(events::FEDERATION_TOKEN_CREATED),
        &caller.identity.username,
    )
    .await;
    Ok(Json(FederationTokenDto { token }))
}

/// `DELETE /admin/v1/federation/remote_clusters/:name` — revoke a leaf (Requirement 7.2).
pub async fn federation_delete_remote(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    trust_store(&state).delete_remote(&name).await?;
    audit(
        &state,
        AuditEvent::new(events::FEDERATION_REMOTE_DELETED).with("leaf", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "deleted", "name": name })))
}

/// `DELETE /admin/v1/federation/trusted/:name` — remove trust in a root (Requirement 7.1).
pub async fn federation_delete_trusted(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    trust_store(&state).delete_trusted(&name).await?;
    audit(
        &state,
        AuditEvent::new(events::FEDERATION_TRUSTED_DELETED).with("root", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "deleted", "name": name })))
}

/// Generate a random 256-bit token as hex.
fn random_token() -> Result<String, AdminError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 32];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| AdminError(Error::internal("rng failure")))?;
    Ok(hex::encode(buf))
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

async fn put_json<T: Serialize>(state: &AdminState, key: &str, value: &T) -> AdminResult<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| AdminError(Error::internal(format!("encode {key}: {e}"))))?;
    state.backend.put(pw_backend::Item::new(key, bytes)).await?;
    Ok(())
}

/// Reject creating a record whose key already exists (so create is not a silent overwrite).
async fn ensure_absent(state: &AdminState, key: &str, what: &str) -> AdminResult<()> {
    match state.backend.get(key).await {
        Ok(_) => Err(AdminError(Error::already_exists(format!("{what} already exists")))),
        Err(Error::NotFound(_)) => Ok(()),
        Err(e) => Err(AdminError(e)),
    }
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
    Json(req): Json<CreateUserReq>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&req.username)?;
    let key = format!("/scim_users/default/{}", req.username);
    ensure_absent(&state, &key, &format!("user '{}'", req.username)).await?;
    let user = pw_scim::ScimUser {
        name: req.username.clone(),
        display_name: req.display_name,
        external_id: String::new(),
        active: true,
    };
    put_json(&state, &key, &user).await?;
    audit(
        &state,
        AuditEvent::new("scim.user.created").with("user", &req.username),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "created", "username": req.username })))
}

pub async fn delete_user(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state.backend.delete(&format!("/scim_users/default/{name}")).await?;
    audit(
        &state,
        AuditEvent::new("scim.user.deleted").with("user", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "deleted", "username": name })))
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
    Json(req): Json<CreateGroupReq>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&req.name)?;
    let key = format!("/usergroups/default/{}", req.name);
    ensure_absent(&state, &key, &format!("group '{}'", req.name)).await?;
    let group = pw_scim::UserGroup {
        name: req.name.clone(),
        display_name: String::new(),
        external_id: String::new(),
        members: req.members,
    };
    put_json(&state, &key, &group).await?;
    audit(
        &state,
        AuditEvent::new("scim.group.created").with("group", &req.name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "created", "group": req.name })))
}

pub async fn delete_group(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state.backend.delete(&format!("/usergroups/default/{name}")).await?;
    audit(
        &state,
        AuditEvent::new("scim.group.deleted").with("group", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "deleted", "group": name })))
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
    put_json(&state, &format!("/group_bindings/{name}"), &req.roles).await?;
    audit(
        &state,
        AuditEvent::new("scim.group.binding").with("group", &name),
        &caller.identity.username,
    )
    .await;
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

pub async fn list_webusers(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_webuser::WebUserView>>> {
    Ok(Json(state.web_users.list().await?))
}

pub async fn create_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Json(req): Json<CreateWebUser>,
) -> AdminResult<Json<Value>> {
    if state.web_users.exists(&req.username).await? {
        return Err(AdminError(Error::already_exists(format!(
            "web user '{}' already exists",
            req.username
        ))));
    }
    state.web_users.put(&req.username, req.roles, &req.password).await?;
    audit(
        &state,
        AuditEvent::new("webuser.created").with("user", &req.username),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "created", "username": req.username })))
}

pub async fn update_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    Json(req): Json<UpdateWebUser>,
) -> AdminResult<Json<Value>> {
    if !state.web_users.exists(&name).await? {
        return Err(AdminError(Error::not_found(format!("web user '{name}'"))));
    }
    if let Some(roles) = req.roles {
        state.web_users.set_roles(&name, roles).await?;
    }
    if let Some(password) = req.password {
        state.web_users.set_password(&name, &password).await?;
    }
    audit(
        &state,
        AuditEvent::new("webuser.updated").with("user", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "updated", "username": name })))
}

pub async fn delete_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state.web_users.delete(&name).await?;
    // Revoke any live sessions for the deleted user so access ends immediately.
    let _ = state.sessions.revoke_all(&name).await;
    audit(
        &state,
        AuditEvent::new("webuser.deleted").with("user", &name),
        &caller.identity.username,
    )
    .await;
    Ok(Json(serde_json::json!({ "status": "deleted", "username": name })))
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
        // Arrays and scalars are leaves at `prefix`.
        _ if !prefix.is_empty() => out.push(prefix.to_string()),
        _ => {}
    }
}

pub async fn get_config(State(state): State<Arc<AdminState>>) -> AdminResult<Json<ConfigView>> {
    let effective = state.config.redacted_value()?;
    let mut paths = Vec::new();
    leaf_paths(&effective, "", &mut paths);
    let mutability = paths
        .into_iter()
        .map(|p| {
            let mutable = pw_config::is_runtime_mutable(&p);
            (p, mutable)
        })
        .collect();
    Ok(Json(ConfigView {
        effective,
        runtime_mutable_paths: pw_config::RUNTIME_MUTABLE_PATHS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        mutability,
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

#[derive(Serialize)]
pub struct LockDto {
    pub target: String,
    pub reason: String,
    pub expires_at_unix: Option<u64>,
}

pub async fn list_locks(State(state): State<Arc<AdminState>>) -> AdminResult<Json<Vec<LockDto>>> {
    let locks = state.locks.list().await?;
    Ok(Json(
        locks
            .into_iter()
            .map(|l| LockDto {
                target: l.target,
                reason: l.reason,
                expires_at_unix: l.expires_at.map(unix),
            })
            .collect(),
    ))
}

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

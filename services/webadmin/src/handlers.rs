//! Admin API handlers. Each is a plain axum function over [`AdminState`], returning
//! `Result<Json<T>, AdminError>`. Reads are secret-free projections; mutations validate, are audited,
//! and never partially apply (Requirements 2–14, 16).

use crate::audit;
use crate::auth::Caller;
use crate::error::{AdminError, AdminResult};
use crate::state::{AdminState, ConnectorInfo};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use pw_audit::{events, AuditEvent};
use pw_config::ConfigPatch;
use pw_errs::Error;
use pw_identity::CertIdentity;
use pw_metrics::{HostUtil, MetricsSnapshot};
use pw_pathways::{ComputeStatus, EgressPolicy, ImageSource, NetworkMode, PathwaySpec};
use pw_pathways_svc::CreateReq;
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
            pw_tunnel::RelayKind::Kube => "kube".to_string(),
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
}

pub async fn hosts(
    State(state): State<Arc<AdminState>>,
) -> Json<Vec<pw_pathways_remote::HostInfo>> {
    Json(state.hosts.list().await)
}

// --- relay provisioning + Resources summary / connector agents --------------------------------

#[derive(Deserialize)]
pub struct CreateRelayReq {
    pub node_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub apps: Vec<pw_adminops::relays::AppEntryDto>,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub multi_use: bool,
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
    Json(req): Json<CreateRelayReq>,
) -> AdminResult<Json<CreateRelayResp>> {
    let proxy = pw_adminops::relays::ProxyParams {
        proxy_addr: state.proxy_public_addr.clone(),
        proxy_sni: state.proxy_sni.clone(),
    };
    // The shared core audits (relay.created + relay.token_minted) with the `actor` field, identical
    // to the CLI door.
    let out = pw_adminops::relays::provision_relay(
        &state.backend,
        &state.audit,
        &caller.identity.username,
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
    Ok(Json(CreateRelayResp {
        token: out.token,
        yaml: out.yaml,
    }))
}

/// `GET /admin/v1/relays/defs` — the stored relay definitions (created-but-maybe-not-connected).
pub async fn list_relay_defs(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<pw_adminops::relays::RelayDef>>> {
    Ok(Json(
        pw_adminops::relays::list_relay_defs(&state.backend).await?,
    ))
}

#[derive(Serialize)]
pub struct ResourceSummary {
    pub relays: usize,
    pub connectors: usize,
    pub pathways: usize,
    pub remote_clusters: usize,
}

/// `GET /admin/v1/resources/summary` — counts for the Resources landing page (Requirement 1.2). Each
/// count reflects live cluster state: cluster-node relays + connector-agent records + orchestrator
/// pathways + remote (leaf) clusters.
pub async fn resources_summary(
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<ResourceSummary>> {
    let relays = state
        .relays
        .list()
        .into_iter()
        .filter(|r| matches!(r.kind, pw_tunnel::RelayKind::ClusterNode))
        .count();
    let connectors = state.backend.get_range("/bots/", "/bots0", 0).await?.len();
    let pathways = match &state.pathways {
        Some(orch) => orch.list_all().await?.len(),
        None => 0,
    };
    let remote_clusters = trust_store(&state).list_remote().await?.len();
    Ok(Json(ResourceSummary {
        relays,
        connectors,
        pathways,
        remote_clusters,
    }))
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
    State(state): State<Arc<AdminState>>,
) -> AdminResult<Json<Vec<ConnectorAgentDto>>> {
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
) -> AdminResult<Json<Vec<RemoteClusterDto>>> {
    let remotes = pw_adminops::federation::list_remote(&trust_store(&state)).await?;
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
    let trusted = pw_adminops::federation::list_trusted(&trust_store(&state)).await?;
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
    let req = body.map(|Json(b)| b).unwrap_or_default();
    // Shared core (persistent-CA gate, TTL default, mint, audit) — identical to the CLI door.
    let fed = Arc::new(pw_federation::FederationTokens::new(state.backend.clone()));
    let token = pw_adminops::federation::mint_token(
        &fed,
        &state.audit,
        &caller.identity.username,
        state.persistent_ca,
        req.ttl_secs,
    )
    .await?;
    // Interface-specific projection: enrich with this root's non-secret leaf-join coordinates.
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
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    pw_adminops::federation::delete_remote(
        &trust_store(&state),
        &state.audit,
        &caller.identity.username,
        &name,
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "name": name }),
    ))
}

/// `DELETE /admin/v1/federation/trusted/:name` — remove trust in a root (Requirement 7.1).
pub async fn federation_delete_trusted(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    validate_scim_name(&name)?;
    pw_adminops::federation::delete_trusted(
        &trust_store(&state),
        &state.audit,
        &caller.identity.username,
        &name,
    )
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

/// `POST /admin/v1/pathways` — create a pathway (Requirement 6). Synthesizes a `CertIdentity` from the
/// admin caller and delegates to the orchestrator's `create` (the same operation the CLI door uses).
pub async fn create_pathway(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Json(req): Json<CreatePathwayReq>,
) -> AdminResult<Json<PathwayDto>> {
    let orch = state
        .pathways
        .as_ref()
        .ok_or_else(|| AdminError(Error::not_found("pathways disabled")))?;
    let create_req = build_create_req(req)?;
    let owner = CertIdentity {
        identity: caller.identity.clone(),
        cluster: state.cluster.clone(),
        renewable: false,
        bot_name: None,
        pinned_ip: None,
        route_to_app: None,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        not_after: SystemTime::now() + std::time::Duration::from_secs(3600),
    };
    let pathway = orch.create(&owner, create_req).await?;
    audit(
        &state,
        AuditEvent::new("pathway.created").with("pathway", &pathway.id),
        &caller.identity.username,
    )
    .await;
    Ok(Json(pathway_dto(pathway)))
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
    Ok(Json(
        serde_json::json!({ "status": "terminating", "id": id }),
    ))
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
    let roles = pw_adminops::roles::list(&state.roles).await?;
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
    let name = role.name.clone();
    pw_adminops::roles::create(&state.roles, &state.audit, &caller.identity.username, role).await?;
    Ok(Json(
        serde_json::json!({ "status": "created", "name": name }),
    ))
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
    Ok(Json(
        serde_json::json!({ "status": "updated", "name": name }),
    ))
}

pub async fn delete_role(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    pw_adminops::roles::delete(&state.roles, &state.audit, &caller.identity.username, &name)
        .await?;
    Ok(Json(
        serde_json::json!({ "status": "deleted", "name": name }),
    ))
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
        Ok(_) => Err(AdminError(Error::already_exists(format!(
            "{what} already exists"
        )))),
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
    Ok(Json(
        serde_json::json!({ "status": "created", "username": req.username }),
    ))
}

pub async fn delete_user(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state
        .backend
        .delete(&format!("/scim_users/default/{name}"))
        .await?;
    audit(
        &state,
        AuditEvent::new("scim.user.deleted").with("user", &name),
        &caller.identity.username,
    )
    .await;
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
    Ok(Json(
        serde_json::json!({ "status": "created", "group": req.name }),
    ))
}

pub async fn delete_group(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state
        .backend
        .delete(&format!("/usergroups/default/{name}"))
        .await?;
    audit(
        &state,
        AuditEvent::new("scim.group.deleted").with("group", &name),
        &caller.identity.username,
    )
    .await;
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
    state
        .web_users
        .put(&req.username, req.roles, &req.password)
        .await?;
    audit(
        &state,
        AuditEvent::new("webuser.created").with("user", &req.username),
        &caller.identity.username,
    )
    .await;
    Ok(Json(
        serde_json::json!({ "status": "created", "username": req.username }),
    ))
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
    Ok(Json(
        serde_json::json!({ "status": "updated", "username": name }),
    ))
}

pub async fn delete_webuser(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> AdminResult<Json<Value>> {
    state.web_users.delete(&name).await?;
    // Revoke any live sessions for the deleted user so access ends immediately.
    state.sessions.revoke_all(&name).await?;
    audit(
        &state,
        AuditEvent::new("webuser.deleted").with("user", &name),
        &caller.identity.username,
    )
    .await;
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
    State(state): State<Arc<AdminState>>,
    Query(q): Query<AuditQuery>,
) -> AdminResult<Json<Vec<AuditEvent>>> {
    Ok(Json(
        pw_adminops::audit_ops::search(&state.audit, q.kind, q.limit).await?,
    ))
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
) -> Result<(), AdminError> {
    let allowed = caller.is_admin()
        || state
            .checker
            .check_access(
                &caller.identity,
                pw_rbac::ResourceKind::Recording,
                action,
                &pw_rbac::Labels::new(),
            )
            .is_ok();
    if allowed {
        return Ok(());
    }
    audit(
        state,
        AuditEvent::new(events::RECORDING_ACCESS_DENIED)
            .with("target", target_desc)
            .with("action", format!("{action:?}")),
        &caller.identity.username,
    )
    .await;
    Err(AdminError(Error::access_denied("recording access denied")))
}

#[derive(Deserialize)]
pub struct RecordingsQuery {
    pub user: Option<String>,
    pub target: Option<String>,
    /// Session kind filter: `ssh-pty`, `ssh-exec`, or `pathway`.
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
        "pathway" => Ok(pw_session::SessionKind::Pathway),
        other => Err(AdminError(Error::bad_parameter(format!(
            "unknown recording kind '{other}' (use ssh-pty, ssh-exec, or pathway)"
        )))),
    }
}

/// List recordings, newest-first, filtered and paginated (REQ-018, REQ-024).
pub async fn list_recordings(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Query(q): Query<RecordingsQuery>,
) -> AdminResult<Json<Vec<pw_recording::index::RecordingIndex>>> {
    authorize_recording(&state, &caller, pw_rbac::Action::List, "*").await?;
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
    Ok(Json(state.recordings.list(&filter, &page).await?))
}

/// Fetch one recording's metadata (REQ-026 labeling data).
pub async fn get_recording(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> AdminResult<Json<pw_recording::index::RecordingIndex>> {
    authorize_recording(&state, &caller, pw_rbac::Action::Read, &id).await?;
    Ok(Json(state.recordings.get(&id).await?))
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
    authorize_recording(&state, &caller, pw_rbac::Action::Read, &id).await?;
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
        .await;
    }
    Ok((
        [(http::header::CONTENT_TYPE, "application/x-asciicast")],
        body,
    )
        .into_response())
}

/// Download a recording as a complete `.cast` file (REQ-028). Content access is audited (REQ-030).
pub async fn export_recording(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> AdminResult<axum::response::Response> {
    authorize_recording(&state, &caller, pw_rbac::Action::Read, &id).await?;
    let body = state.recordings.export_cast(&id).await?;
    audit(
        &state,
        AuditEvent::new(events::RECORDING_VIEWED)
            .with("session_id", &id)
            .with("mode", "export"),
        &caller.identity.username,
    )
    .await;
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
}

// --- locks -----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct LockDto {
    pub target: String,
    pub reason: String,
    pub expires_at_unix: Option<u64>,
}

pub async fn list_locks(State(state): State<Arc<AdminState>>) -> AdminResult<Json<Vec<LockDto>>> {
    let locks = pw_adminops::locks::list(&state.locks).await?;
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
    /// Lock lifetime in seconds; `0`/absent means no expiry. Converged with the CLI door, which has
    /// always supported a TTL (Requirement 9.5).
    #[serde(default)]
    pub ttl_secs: u64,
}

pub async fn create_lock(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Json(req): Json<LockReq>,
) -> AdminResult<Json<Value>> {
    pw_adminops::locks::create(
        &state.locks,
        &state.audit,
        &caller.identity.username,
        &req.target,
        &req.reason,
        req.ttl_secs,
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "status": "locked", "target": req.target }),
    ))
}

pub async fn delete_lock(
    State(state): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path(target): Path<String>,
) -> AdminResult<Json<Value>> {
    pw_adminops::locks::delete(
        &state.locks,
        &state.audit,
        &caller.identity.username,
        &target,
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "status": "unlocked", "target": target }),
    ))
}

#[cfg(test)]
mod pathway_req_tests {
    use super::*;
    use pw_test_support::TestResult;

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
    fn build_create_req_applies_defaults() -> TestResult {
        let req = build_create_req(minimal())
            .map_err(|error| std::io::Error::other(format!("create request: {}", error.0)))?;
        assert_eq!(req.spec.backend, ""); // left empty → orchestrator fills its default
        assert_eq!(req.spec.network, NetworkMode::InMemory);
        assert_eq!(req.spec.vcpus, DEFAULT_PATHWAY_VCPUS);
        assert_eq!(req.spec.mem_mib, DEFAULT_PATHWAY_MEM_MIB);
        assert_eq!(req.spec.ttl_secs, DEFAULT_PATHWAY_TTL_SECS);
        assert_eq!(req.spec.image, ImageSource::Oci("scratch".into()));
        // Default egress is restricted with no allow-list.
        assert!(matches!(
            req.spec.egress.mode,
            pw_pathways::EgressMode::Restricted
        ));
        Ok(())
    }

    #[test]
    fn build_create_req_honors_explicit_values() -> TestResult {
        let mut r = minimal();
        r.backend = "mock".into();
        r.image = Some("alpine".into());
        r.vcpus = 2;
        r.mem_mib = 1024;
        r.network = Some("tap".into());
        r.unrestricted_egress = true;
        r.ttl_secs = 600;
        r.roles = vec!["pathway-user".into()];
        let req = build_create_req(r)
            .map_err(|error| std::io::Error::other(format!("create request: {}", error.0)))?;
        assert_eq!(req.spec.backend, "mock");
        assert_eq!(req.spec.image, ImageSource::Oci("alpine".into()));
        assert_eq!(req.spec.vcpus, 2);
        assert_eq!(req.spec.mem_mib, 1024);
        assert_eq!(req.spec.network, NetworkMode::Tap);
        assert!(matches!(
            req.spec.egress.mode,
            pw_pathways::EgressMode::Unrestricted
        ));
        assert_eq!(req.spec.ttl_secs, 600);
        assert_eq!(req.roles, vec!["pathway-user"]);
        Ok(())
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

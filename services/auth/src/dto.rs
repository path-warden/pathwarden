//! Request/response DTOs and the API error type for the auth service.

use axum::response::{IntoResponse, Response};
use axum::Json;
use http::StatusCode;
use pw_errs::Error;
use serde::{Deserialize, Serialize};

/// Wraps [`pw_errs::Error`] so handlers can return `Result<_, ApiError>` and have it rendered as a
/// status + plain-text body via [`pw_errs::Error::http_status`].
pub struct ApiError(pub Error);

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        ApiError(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.http_status().as_u16())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, self.0.to_string()).into_response()
    }
}

/// A persisted bot record: the server-side authority for permitted impersonation roles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BotRecord {
    pub name: String,
    pub permitted_roles: Vec<String>,
    pub last_join_time: std::time::SystemTime,
}

/// A persisted bot-instance record: the monotonic generation counter a renewable bot cert is bound
/// to. Established at join and compare-and-swapped on every renewal, so a cloned credential renewed
/// from a stale generation is detected and the bot can be locked
/// (teleport-parity-hardening Requirement 1.2-1.5). `#[serde(default)]` on `created`/`last_renewal`
/// keeps older stored records readable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BotInstance {
    pub bot_name: String,
    pub instance_id: String,
    pub generation: u64,
    #[serde(default = "std::time::SystemTime::now")]
    pub created: std::time::SystemTime,
    #[serde(default = "std::time::SystemTime::now")]
    pub last_renewal: std::time::SystemTime,
}

#[derive(Debug, Deserialize)]
pub struct JoinReq {
    /// The bearer secret for a token join, or — when `method` is `"kubernetes"` — the projected
    /// ServiceAccount JWT to verify (specs/kubernetes-serviceaccount-join).
    pub token: String,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub bot_name: Option<String>,
    /// Join method selector. Absent or `"token"` uses the secret-token path unchanged (REQ-161);
    /// `"kubernetes"` verifies `token` as a ServiceAccount JWT (REQ-153).
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JoinResp {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub token_hash: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct IssueTlsReq {
    #[serde(default)]
    pub renew: bool,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CertResp {
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct IssueSshReq {
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SshResp {
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct KubeconfigReq {
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KubeconfigResp {
    /// A ready-to-use kubeconfig (YAML) embedding a short-lived client certificate.
    pub kubeconfig: String,
}

#[derive(Debug, Deserialize)]
pub struct IssueJwtReq {
    pub app_name: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub audience: String,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JwtResp {
    pub token: String,
    pub expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CaCertsResp {
    pub certs: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BotResp {
    pub name: String,
    pub permitted_roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ImpersonateReq {
    pub roles: Vec<String>,
}

/// Request to mint a Pathway's delegated identity (specs/pathways §3.8; Requirement 9). Admitted only
/// to the privileged orchestrator identity. The orchestrator has already constrained `roles` to a
/// subset of the owner's roles; the issued cert is non-renewable, bot-name-less, and bound to the
/// Pathway via its `route_to_app`.
#[derive(Debug, Deserialize)]
pub struct DelegatedReq {
    /// The owning user the delegated cert represents (for attribution + downstream RBAC).
    pub owner: String,
    /// Roles to embed (already validated as a subset of the owner's roles by the orchestrator).
    pub roles: Vec<String>,
    /// The Pathway id this identity is bound to.
    pub pathway_id: String,
    /// The owner's traits, carried for RBAC label interpolation downstream.
    #[serde(default)]
    pub traits: pw_identity::Traits,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct IssueAppReq {
    pub app_name: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub ttl_secs: u64,
}

/// Request a short-lived certificate scoped to one reviewed database resource.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueDatabaseReq {
    pub resource: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct WebSessionReq {
    pub username: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub traits: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub connector_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WebSessionResp {
    pub token: String,
    pub session_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokeQuery {
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginTokenResp {
    pub token_id: String,
    pub expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LoginToken {
    pub id: String,
    pub status: String,
    #[serde(default)]
    pub cert_pem: Option<String>,
    #[serde(default)]
    pub key_pem: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FulfillReq {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
}

#[derive(Debug, Deserialize)]
pub struct LockReq {
    pub target: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct RotateReq {
    /// "tls", "ssh", or "jwt".
    pub ca_type: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PutResourceReq {
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub spec: serde_json::Value,
    #[serde(default)]
    pub ttl_secs: u64,
}

// --- trusted clusters (federation) -----------------------------------------------------------

/// Admin request to mint a trusted-cluster join token.
#[derive(Debug, Default, Deserialize)]
pub struct FederationTokenReq {
    /// Token lifetime in seconds; `0`/absent uses the default.
    #[serde(default)]
    pub ttl_secs: u64,
}

/// The minted token, returned exactly once, with the non-secret leaf-join coordinates so either
/// front door (CLI/web) can assemble a complete leaf config (specs/resources-console; Requirement 5).
#[derive(Debug, Serialize, Deserialize)]
pub struct FederationTokenResp {
    pub token: String,
    /// This root cluster's name → the leaf's `federation.name` target.
    pub cluster_name: String,
    /// Root proxy/auth address (host:port) for the leaf handshake + CA fetch.
    pub root_addr: String,
    /// Root tunnel address the leaf dials (usually the proxy address).
    pub tunnel_addr: String,
}

/// Admin request to provision a relay (the CLI door for `adminops::relays::provision_relay`).
#[derive(Debug, Deserialize)]
pub struct RelayProvisionReq {
    pub node_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub apps: Vec<pw_adminops::relays::AppEntryDto>,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub multi_use: bool,
}

/// The provisioned relay's one-time join token and generated YAML (token never in the YAML). Same
/// shape as the web console's response so the two doors are identical (Requirement 9).
#[derive(Debug, Serialize, Deserialize)]
pub struct RelayProvisionResp {
    pub token: String,
    pub yaml: String,
}

/// Database-resource mutation body. The opaque revision is required for every update/delete so a
/// stale administrator cannot overwrite a concurrently reviewed security policy.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseResourceUpdateReq {
    pub revision: String,
    pub resource: pw_database::DatabaseResource,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseResourceDeleteReq {
    pub revision: String,
}

#[derive(Debug, Serialize)]
pub struct DatabaseResourceResp {
    pub resource: pw_database::DatabaseResource,
    pub revision: String,
}

impl From<pw_database::StoredDatabaseResource> for DatabaseResourceResp {
    fn from(stored: pw_database::StoredDatabaseResource) -> Self {
        Self {
            resource: stored.resource,
            revision: stored.revision,
        }
    }
}

/// Leaf-admin request to establish trust with a root (the leaf side of the handshake).
#[derive(Debug, Deserialize)]
pub struct FederationTrustedReq {
    /// Root cluster name (local record key).
    pub name: String,
    /// Root proxy/auth address for the handshake and CA fetch.
    pub root_proxy_addr: String,
    /// Root tunnel address the leaf will dial.
    pub tunnel_addr: String,
    /// Single-use join token minted by the root.
    pub token: String,
    #[serde(default)]
    pub role_map: pw_federation::RoleMap,
}

/// A user's request for a cross-cluster certificate to reach a resource in leaf `cluster`.
#[derive(Debug, Default, Deserialize)]
pub struct IssueClusterReq {
    pub cluster: String,
    /// Optional target app name on the leaf.
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub ttl_secs: u64,
}

/// One remote cluster (leaf) as seen by the root, without live tunnel status (the console joins in
/// tunnel state from the relay pool).
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoteClusterInfo {
    pub name: String,
    pub enabled: bool,
    pub created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RemoteClustersResp {
    pub clusters: Vec<RemoteClusterInfo>,
}

/// One trusted cluster (root) as seen by a leaf.
#[derive(Debug, Serialize, Deserialize)]
pub struct TrustedClusterInfo {
    pub name: String,
    pub enabled: bool,
    pub tunnel_addr: String,
    pub created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TrustedClustersResp {
    pub clusters: Vec<TrustedClusterInfo>,
}

/// Convenience alias for handler results.
pub type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

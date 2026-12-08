//! Request/response DTOs and the API error type for the auth service.

use axum::response::{IntoResponse, Response};
use axum::Json;
use http::StatusCode;
use pw_errs::Error;
use serde::{Deserialize, Serialize};

/// Wraps [`pw_errs::Error`] so handlers can return `Result<_, ApiError>` and have it rendered as a
/// status + body via [`pw_errs::Error::http_status`]. Ambiguous operations have a typed recovery body.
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
        match self.0 {
            Error::Indeterminate(operation_id) => (
                status,
                Json(serde_json::json!({
                    "code": "operation_indeterminate",
                    "operation_id": operation_id,
                    "fresh_authorization_required": true,
                })),
            )
                .into_response(),
            error => (status, error.to_string()).into_response(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct JoinResp {
    pub cert_pem: String,
    pub key_pem: String,
    pub token_hash: String,
    pub roles: Vec<String>,
    pub operation_id: String,
    pub credential_id: String,
    pub trust: pw_authclient::TrustEnrollment,
}

/// Public recovery metadata only. Generated keys and bearer credentials are never recoverable here.
#[derive(Debug, Serialize, Deserialize)]
pub struct JoinStatusResp {
    pub operation_id: String,
    pub state: pw_join::JoinOperationState,
    pub credential_id: Option<String>,
    pub cert_pem: Option<String>,
    pub expires: std::time::SystemTime,
}

#[derive(Debug, Deserialize)]
pub struct OperationStatusReq {
    pub action: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OperationStatusResp {
    pub operation_id: String,
    pub state: pw_ca::CaOperationState,
    pub credential_id: Option<String>,
    pub expires: Option<std::time::SystemTime>,
    pub result_hash: Option<String>,
    pub public_certificate: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueTlsReq {
    #[serde(default)]
    pub renew: bool,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Serialize, Deserialize)]
pub struct CertResp {
    pub cert_pem: String,
    pub key_pem: String,
    pub trust: pw_authclient::TrustEnrollment,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct KubeconfigReq {
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub requester_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct KubeconfigResp {
    pub server_addr: String,
    /// Short-lived mTLS identity and finite trust for the CLI-owned loopback adapter.
    pub credentials: CertResp,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Strict attestation submitted by the authenticated proxy for one app assertion.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueJwtAppProxyReq {
    pub user_der: Vec<u8>,
    pub source_ip: Option<std::net::IpAddr>,
    pub route_to_app: pw_identity::RouteToApp,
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
#[serde(deny_unknown_fields)]
pub struct ImpersonateReq {
    pub roles: Vec<String>,
}

/// An orchestrator consumes an accepted Pathway grant; identity claims are never request inputs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedReq {
    /// The Pathway id this identity is bound to.
    pub pathway_id: String,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueAppReq {
    pub app_name: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub requester_signature: Vec<u8>,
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
    /// Optional single-use delegated approval; omitted preserves ordinary role/MFA admission.
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub requester_signature: Vec<u8>,
}

/// Start a native requester approval bound to the authenticated parent credential.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeActionStartReq {
    pub target_digest: String,
    pub action_digest: String,
    pub context: String,
    pub kind: pw_adminops::actions::Kind,
    pub requester_key: String,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize)]
pub struct NativeActionStartResp {
    pub id: String,
    pub challenge: String,
    pub expires_at_unix: u64,
    pub signing_payload: Option<String>,
    pub subject_binding: String,
    pub session_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeActionCancelReq {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct NativeActionStatusResp {
    pub id: String,
    pub status: pw_adminops::actions::Status,
    pub expires_at_unix: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSessionReq {
    /// Opaque, single-use grant created by a completed server-side login transaction.
    pub grant: String,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaStatusQuery {
    #[serde(rename = "type")]
    pub ca_type: pw_ca::CaType,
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
#[serde(deny_unknown_fields)]
pub struct RelayProvisionReq {
    pub node_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub apps: Vec<pw_adminops::relays::AppEntryDto>,
    #[serde(default)]
    pub ttl_secs: u64,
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
#[serde(deny_unknown_fields)]
pub struct FederationTrustedReq {
    /// Root cluster name (local record key).
    pub name: String,
    /// Root proxy/auth address for the handshake and CA fetch.
    pub root_proxy_addr: String,
    /// Configured root trust anchor; authenticated before any join secret is sent.
    pub root_ca_pem: String,
    /// Independently enrolled root recovery anchor; must match the root's accepted response.
    pub root_recovery_ca_pem: String,
    pub tunnel_addr: String,
    /// Single-use join token minted by the root.
    pub token: String,
    #[serde(default)]
    pub role_map: pw_federation::RoleMap,
}

/// A user's request for a cross-cluster certificate to reach a resource in leaf `cluster`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueClusterReq {
    pub cluster: String,
    /// Exact application on the leaf; other cross-cluster protocols are unsupported.
    pub app: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default)]
    pub ttl_secs: u64,
}

/// One remote cluster (leaf) as seen at the root. Trust material is signed and finite; recovery
/// anchors are independently enrolled and are not substitutes for live trust.
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoteClusterInfo {
    pub name: String,
    pub enabled: bool,
    pub created_at: u64,
    pub leaf_trust: pw_ca::SignedTrustView,
    pub leaf_recovery_ca_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RemoteClustersResp {
    pub clusters: Vec<RemoteClusterInfo>,
}

/// One trusted cluster (root) as seen at a leaf.
#[derive(Debug, Serialize, Deserialize)]
pub struct TrustedClusterInfo {
    pub name: String,
    pub enabled: bool,
    pub tunnel_addr: String,
    pub created_at: u64,
    pub root_trust: pw_ca::SignedTrustView,
    pub root_recovery_ca_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TrustedClustersResp {
    pub clusters: Vec<TrustedClusterInfo>,
}

/// Convenience alias for handler results.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEnrollReq {
    pub host_id: String,
    pub backend: String,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    pub profile_sha256: String,
    pub token: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRenewReq {
    #[serde(default)]
    pub advance_generation: bool,
}
pub type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

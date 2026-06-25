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

#[derive(Debug, Deserialize)]
pub struct JoinReq {
    pub token: String,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub bot_name: Option<String>,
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

/// Convenience alias for handler results.
pub type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

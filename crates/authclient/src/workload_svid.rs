//! Native workload issuance uses issuer-child mTLS; no key or signer selector travels on the wire.
use super::{classified_body, Client};
use http::Method;
use pw_lifecycle::FailureClass;
use pw_rbac::workload::{validate_trust_domain, IssuanceQuery};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Profile {
    Jwt { audiences: Vec<String> },
    X509 { csr_pem: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRequest {
    pub operation_id: String,
    pub query: IssuanceQuery,
    pub assertion_jwt: String,
    /// Kernel-observed peer UID reported by the trusted agent, not a consumer assertion.
    pub local_peer_uid: u32,
    pub profile: Profile,
    pub requested_expiry: SystemTime,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub spiffe_id: String,
    /// Compact JWT or PEM leaf, according to the requested profile. Never a private key.
    pub credential: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueResponse {
    pub credentials: Vec<Credential>,
    pub expires_at: SystemTime,
}

/// Complete public workload trust state. Consumers replace, rather than merge, snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSnapshot {
    pub domain: String,
    pub revision: String,
    pub high_water: String,
    pub operation_id: String,
    pub phase: String,
    pub valid_until: SystemTime,
    pub bundle: serde_json::Value,
    pub pending_acks: Vec<WorkloadObserverAck>,
    pub cursor: pw_backend::ChangeCursor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadReadiness {
    pub ready: bool,
    pub revision: Option<String>,
    pub high_water: Option<pw_backend::ChangeCursor>,
    pub signer_not_after: Option<SystemTime>,
    pub valid_until: Option<SystemTime>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadObserverAck {
    pub observer_id: String,
    pub purpose: String,
    pub operation_id: String,
    pub revision: String,
    pub high_water: String,
    pub valid_until: SystemTime,
    pub bundle: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserverConfirmation {
    pub view: WorkloadObserverAck,
    pub assertion_jwt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRequest {
    pub binding: String,
    pub pod_uid: String,
    pub delegated_role: String,
    pub csr_pem: String,
    pub operation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateResponse {
    pub cert_pem: String,
    pub expires_at: SystemTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSnapshotRequest {
    pub assertion_jwt: String,
    pub after: Option<pw_backend::ChangeCursor>,
}

impl Client {
    pub async fn workload_snapshot(
        &self,
        domain: &str,
        assertion_jwt: &str,
        after: Option<pw_backend::ChangeCursor>,
    ) -> Result<WorkloadSnapshot, FailureClass> {
        validate_trust_domain(domain).map_err(|_| FailureClass::PermanentConfiguration)?;
        let body = serde_json::to_vec(&WorkloadSnapshotRequest {
            assertion_jwt: assertion_jwt.to_owned(),
            after,
        })
        .map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                Method::POST,
                &format!("/auth/v1/workload/snapshot/{domain}"),
                &body,
                &[("content-type", "application/json")],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }

    pub async fn acknowledge_workload_snapshot(
        &self,
        ack: &WorkloadObserverAck,
        assertion_jwt: &str,
    ) -> Result<(), FailureClass> {
        let body =
            serde_json::to_vec(&serde_json::json!({"view":ack,"assertion_jwt":assertion_jwt}))
                .map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                Method::POST,
                "/auth/v1/workload/observers/ack",
                &body,
                &[("content-type", "application/json")],
            )
            .await
            .map_err(FailureClass::from_error)?;
        classified_body(response).map(|_| ())
    }

    pub async fn workload_readiness(&self) -> Result<WorkloadReadiness, FailureClass> {
        let response = self
            .do_req(Method::GET, "/auth/v1/workload/readiness", &[])
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }
    pub async fn delegate_workload(
        &self,
        request: &DelegateRequest,
    ) -> Result<DelegateResponse, FailureClass> {
        if request.operation_id.is_empty() {
            return Err(FailureClass::PermanentConfiguration);
        }
        let body = serde_json::to_vec(request).map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                Method::POST,
                "/auth/v1/workload/delegate",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", request.operation_id.as_str()),
                ],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }
}

impl Client {
    pub async fn issue_workload_svid(
        &self,
        request: &IssueRequest,
    ) -> Result<IssueResponse, FailureClass> {
        let body = serde_json::to_vec(request).map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                Method::POST,
                "/auth/v1/workload/issue",
                &body,
                &[("content-type", "application/json")],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }

    /// Use a separately configured expected domain when importing this public SPIFFE bundle.
    pub async fn workload_bundle(&self, domain: &str) -> Result<serde_json::Value, FailureClass> {
        validate_trust_domain(domain).map_err(|_| FailureClass::PermanentConfiguration)?;
        let response = self
            .do_req(
                Method::GET,
                &format!("/auth/v1/workload/bundles/{domain}"),
                &[],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }
}

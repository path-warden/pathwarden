//! Kubernetes workload bot enrollment and renewal client.
use super::{classified_body, Client};
use http::Method;
use pw_lifecycle::FailureClass;
use serde::{Deserialize, Serialize};
use std::result::Result;
use std::time::SystemTime;

const ENROLL_PATH: &str = "/auth/v1/workload/enroll";
const RENEW_PATH: &str = "/auth/v1/workload/renew";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadEnrollmentRequest {
    pub binding: String,
    pub operation_id: String,
    pub assertion_jwt: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRenewalRequest {
    pub binding: String,
    pub operation_id: String,
    pub assertion_jwt: String,
    pub csr_pem: String,
    pub instance_id: String,
    pub generation: u64,
    pub pod_uid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadEnrollmentResponse {
    pub cert_pem: String,
    pub instance_id: String,
    pub generation: u64,
    pub binding: String,
    pub pod_uid: String,
    pub expires_at: SystemTime,
    pub accepted_operation: String,
}

impl Client {
    pub async fn enroll_workload(
        &self,
        request: &WorkloadEnrollmentRequest,
    ) -> Result<WorkloadEnrollmentResponse, FailureClass> {
        self.workload_enrollment_request(Method::POST, ENROLL_PATH, &request.operation_id, request)
            .await
    }

    pub async fn renew_workload(
        &self,
        request: &WorkloadRenewalRequest,
    ) -> Result<WorkloadEnrollmentResponse, FailureClass> {
        self.workload_enrollment_request(Method::POST, RENEW_PATH, &request.operation_id, request)
            .await
    }

    async fn workload_enrollment_request<T: Serialize>(
        &self,
        method: Method,
        path: &str,
        operation_id: &str,
        request: &T,
    ) -> Result<WorkloadEnrollmentResponse, FailureClass> {
        if operation_id.is_empty() {
            return Err(FailureClass::PermanentConfiguration);
        }
        let body = serde_json::to_vec(request).map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                method,
                path,
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", operation_id),
                ],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_wire_is_scoped_to_binding_and_projection() {
        let request = WorkloadEnrollmentRequest {
            binding: "payments".into(),
            operation_id: "op-1".into(),
            assertion_jwt: "jwt".into(),
            csr_pem: "csr".into(),
        };
        let value = serde_json::to_value(request).unwrap_or_default();
        assert!(value.get("binding").is_some());
        assert!(value.get("assertion_jwt").is_some());
        assert!(value.get("pod_uid").is_none());
        assert!(value.get("service_account").is_none());
    }
}

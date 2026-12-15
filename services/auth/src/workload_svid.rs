//! The handler chooses a workload signer, never a cluster signer or a caller-supplied key.
use crate::{
    dto::ApiError,
    handlers::{authed_identity, certificate_checks, AuthRequest},
    workload_issuer::{self, Format, WorkloadIssue},
    AuthState,
};
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Response},
    Json,
};
use http::header;
use pw_authclient::workload_svid::{Credential, IssueRequest, IssueResponse, Profile};
use pw_ca::workload::Purpose;
use pw_errs::Error;
use std::{sync::Arc, time::SystemTime};

pub(super) async fn issue(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Json(input): Json<IssueRequest>,
) -> Result<Response, ApiError> {
    let child = req.context()?;
    let denied = || Error::access_denied("live local workload issuer child required");
    if !child
        .certificate()
        .is_some_and(|c| c.is_workload_issuer() && c.cluster == state.cluster)
        || child.expires_at() <= SystemTime::now()
    {
        return Err(denied().into());
    }
    let domain = state.workload_trust_domain.as_deref().ok_or_else(denied)?;
    let fingerprint = child.certificate_fingerprint().ok_or_else(denied)?;
    let release_operation = workload_issuer::issue_operation(fingerprint, &input.operation_id)?;
    let (purpose, format) = match &input.profile {
        Profile::Jwt { audiences } => (Purpose::Jwt, Format::Jwt { audiences }),
        Profile::X509 { csr_pem } => (Purpose::X509, Format::X509 { csr: csr_pem }),
    };
    let active = state
        .ca
        .active_workload_signer(domain, purpose)
        .await
        .inspect_err(|error| {
            workload_issuer::failure_diagnostic(&release_operation, "signer_lookup", error)
        })?;
    let bytes = workload_issuer::issue_with_release_operation(
        &state,
        child,
        WorkloadIssue {
            operation: &input.operation_id,
            query: &input.query,
            assertion: &input.assertion_jwt,
            local_peer_uid: input.local_peer_uid,
            format,
            requested_expiry: input.requested_expiry,
        },
        &active,
        |definitions, expires_at| {
            let mut credentials = Vec::with_capacity(definitions.len());
            for definition in definitions {
                let id = &definition.spec.spiffe_id;
                let credential = match &input.profile {
                    Profile::Jwt { audiences } => active.sign_jwt(id, audiences, expires_at)?,
                    Profile::X509 { csr_pem } => active.sign_x509(id, csr_pem, expires_at)?,
                };
                credentials.push(Credential {
                    spiffe_id: id.clone(),
                    credential,
                });
            }
            serde_json::to_vec(&IssueResponse {
                credentials,
                expires_at,
            })
            .map_err(|_| Error::internal("failed to encode workload response"))
        },
        &release_operation,
    )
    .await;
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(Error::AccessDenied(_)) => {
            // The requester may not discover hidden definitions. Operators can correlate
            // the denial without persisting a caller-supplied operation, token, CSR or SVID.
            let event = pw_audit::AuditEvent::new("workload.issue_denied")
                .with("stage", "workload_admission_or_release")
                .with(
                    "issuer_fingerprint",
                    child.certificate_fingerprint().ok_or_else(denied)?,
                );
            let correlation = event.event_id.clone();
            state.audit.emit(event).await.inspect_err(|error| {
                workload_issuer::failure_diagnostic(&release_operation, "denial_audit", error);
            })?;
            return Err(Error::access_denied(format!(
                "workload identity not available ({correlation})"
            ))
            .into());
        }
        Err(error) => return Err(error.into()),
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

pub(super) async fn bundle(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Path(domain): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let context = req.context()?;
    let (checks, until) = if context
        .certificate()
        .is_some_and(|c| c.is_workload_issuer())
    {
        let grant = workload_issuer::admit_child(&state, context).await?;
        (grant.checks, grant.until)
    } else {
        let cert = authed_identity(&state, &req).await?;
        (
            certificate_checks(&state, cert).await?,
            context.expires_at().min(context.source_expires_at()),
        )
    };
    pw_rbac::workload::validate_trust_domain(&domain)?;
    // The immutable persisted pin, not a caller-controlled domain, governs export even during drain.
    let bundle = state.ca.workload_bundle(&domain).await?;
    checks
        .commit(|conditions| async move {
            state.backend.watermark(&conditions).await?;
            if SystemTime::now() >= until {
                return Err(Error::access_denied("workload bundle reader expired"));
            }
            Ok(Json(bundle))
        })
        .await
        .map_err(ApiError)
}

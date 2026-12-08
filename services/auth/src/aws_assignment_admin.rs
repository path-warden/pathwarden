//! Direct AWS edges have a separate mTLS and RBAC boundary. Neither client JSON
//! nor provisioning tokens select the acting principal or the owning cluster.
use super::{
    admitted_response, authed_identity, certificate_checks, AdminProof, ApiError, ApiResult,
    AuthRequest,
};
use crate::{
    aws_assignment::{Command, Status},
    AuthState,
};
use axum::{
    extract::{Path, State},
    Json,
};
use pw_rbac::{Action, Labels, ResourceKind};
use std::sync::Arc;

async fn authorize<'a>(
    state: &AuthState,
    request: &'a AuthRequest,
    tenant: &str,
    integration: &str,
    action: Action,
) -> Result<AdminProof<'a>, ApiError> {
    let cert = authed_identity(state, request).await?;
    let labels = Labels::from([
        ("cluster".into(), state.cluster.clone()),
        ("tenant".into(), tenant.to_owned()),
        ("integration".into(), integration.to_owned()),
    ]);
    let mut checks = state
        .checker
        .check_access(&cert.identity, ResourceKind::AwsAssignment, action, &labels)
        .await?;
    checks.extend(certificate_checks(state, cert).await?);
    Ok(AdminProof {
        identity: &cert.identity,
        checks,
    })
}

pub(crate) async fn status(
    State(state): State<Arc<AuthState>>,
    request: AuthRequest,
    Path((tenant, integration)): Path<(String, String)>,
) -> ApiResult<Status> {
    let proof = authorize(&state, &request, &tenant, &integration, Action::Read).await?;
    admitted_response(
        &state,
        proof.checks,
        state.aws_assignments.status(&state, &tenant, &integration),
    )
    .await
}

pub(crate) async fn execute(
    State(state): State<Arc<AuthState>>,
    request: AuthRequest,
    Path((tenant, integration)): Path<(String, String)>,
    Json(command): Json<Command>,
) -> ApiResult<Status> {
    let action = match &command {
        Command::Request { .. } => Action::Create,
        Command::Review { .. } => Action::AwsReview,
        Command::Consent { .. } => Action::AwsConsent,
        Command::Disable { .. } => Action::Delete,
    };
    let proof = authorize(&state, &request, &tenant, &integration, action).await?;
    let principal = &proof.identity.username;
    let result = proof
        .checks
        .commit(|checks| async move {
            state
                .aws_assignments
                .execute(&state, &tenant, &integration, principal, command, checks)
                .await
        })
        .await?;
    Ok(Json(result))
}

pub(crate) async fn observed(
    State(state): State<Arc<AuthState>>,
    request: AuthRequest,
    Path((tenant, integration, edge)): Path<(String, String, String)>,
) -> ApiResult<bool> {
    let proof = authorize(&state, &request, &tenant, &integration, Action::Read).await?;
    admitted_response(
        &state,
        proof.checks,
        state.aws_assignments.observed(&tenant, &integration, &edge),
    )
    .await
}

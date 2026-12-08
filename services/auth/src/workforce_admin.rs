//! No provisioning bearer, login connector role, or managed Okta grant is an operator credential.
use super::{
    admitted_response, authed_identity, certificate_checks, AdminProof, ApiError, ApiResult,
    AuthRequest,
};
use crate::AuthState;
use axum::{
    extract::{Path, State},
    Json,
};
use pw_adminops::workforce::{Adoption, DisconnectReceipt, Scope, Store};
use pw_rbac::{Action, Labels, ResourceKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

async fn operator<'a>(
    s: &AuthState,
    req: &'a AuthRequest,
    scope: &Scope,
    action: Action,
) -> Result<AdminProof<'a>, ApiError> {
    let cert = authed_identity(s, req).await?;
    let labels = Labels::from([
        ("cluster".to_owned(), scope.cluster.clone()),
        ("tenant".to_owned(), scope.tenant.clone()),
        ("integration".to_owned(), scope.integration.clone()),
    ]);
    let mut checks = s
        .checker
        .check_access(
            &cert.identity,
            ResourceKind::WorkforceIntegration,
            action,
            &labels,
        )
        .await?;
    checks.extend(certificate_checks(s, cert).await?);
    Ok(AdminProof {
        identity: &cert.identity,
        checks,
    })
}
fn target(s: &AuthState, tenant: String, integration: String) -> (Scope, Store) {
    (
        Scope {
            cluster: s.cluster.clone(),
            tenant,
            integration,
        },
        Store::new(s.backend.clone(), s.audit.clone()),
    )
}
#[derive(Serialize)]
pub struct Status {
    revision: u64,
    enabled: bool,
    users: usize,
    groups: usize,
    fresh_until: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cleanup_release: Option<pw_audit::ReleaseRef>,
}
pub async fn status(
    State(s): State<Arc<AuthState>>,
    h: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
) -> ApiResult<Status> {
    let (scope, store) = target(&s, tenant, id);
    let caller = operator(&s, &h, &scope, Action::Read).await?;
    admitted_response(&s, caller.checks, async {
        let (v, cleanup_release) = store.status(&scope).await?;
        Ok(Status {
            revision: v.revision,
            enabled: v.enabled,
            users: v.users.len(),
            groups: v.groups.len(),
            fresh_until: v.fresh_until,
            cleanup_release,
        })
    })
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    expected_revision: u64,
}
pub async fn disconnect(
    State(s): State<Arc<AuthState>>,
    h: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Revision>,
) -> ApiResult<DisconnectReceipt> {
    let (scope, store) = target(&s, tenant, id);
    let caller = operator(&s, &h, &scope, Action::Delete).await?;
    let actor = &caller.identity.username;
    Ok(Json(
        caller
            .checks
            .commit(|checks| async move {
                store
                    .disconnect(&scope, input.expected_revision, actor, checks)
                    .await
            })
            .await?,
    ))
}
pub async fn adopt(
    State(s): State<Arc<AuthState>>,
    h: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Adoption>,
) -> ApiResult<u64> {
    let (scope, store) = target(&s, tenant, id);
    let caller = operator(&s, &h, &scope, Action::Write).await?;
    let actor = &caller.identity.username;
    Ok(Json(
        caller
            .checks
            .commit(|checks| async move { store.adopt(&scope, &input, actor, checks).await })
            .await?,
    ))
}

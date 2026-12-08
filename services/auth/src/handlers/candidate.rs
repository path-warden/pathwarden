use super::{require_admin_for, required_operation_id, ApiResult, AuthRequest, AuthState};
use axum::{
    extract::{Path, State},
    Json,
};
use pw_adminops::{
    okta::handoff::{self, Claim},
    sso::candidate::Controller,
    sso_command::Command,
};
use pw_rbac::{Action, ResourceKind};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn manage(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
    Json(input): Json<Command>,
) -> ApiResult<Value> {
    let action = if matches!(input, Command::Schema | Command::Status | Command::Plan { .. }) {
        Action::Read
    } else {
        Action::Write
    };
    let admin = require_admin_for(&s, &headers, ResourceKind::Cluster, action).await?;
    let actor = &admin.identity.username;
    let op = required_operation_id(&headers, actor, &format!("{}:{name}", input.action()))?;
    let controller = Controller {
        backend: &s.backend,
        audit: &s.audit,
        providers: &s.providers,
        roles: &s.roles,
        cluster: &s.cluster,
        actor,
        name: &name,
    };
    Ok(Json(input.execute(controller, admin.checks, &op).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    expected_revision: u64,
    candidate_revision: u64,
}

pub async fn handoff(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path(name): Path<String>,
    Json(input): Json<Handoff>,
) -> ApiResult<Value> {
    let admin = require_admin_for(&s, &headers, ResourceKind::Cluster, Action::Write).await?;
    let controller = Controller {
        backend: &s.backend,
        audit: &s.audit,
        providers: &s.providers,
        roles: &s.roles,
        cluster: &s.cluster,
        actor: &admin.identity.username,
        name: &name,
    };
    let current = controller.status(admin.checks.clone()).await?;
    if current.revision != input.expected_revision
        || current.candidate_revision != Some(input.candidate_revision)
    {
        return Err(pw_errs::Error::already_exists("candidate revision changed").into());
    }
    let ticket = handoff::issue_generic(
        &s.backend,
        &s.audit,
        &s.cluster,
        &admin.identity.username,
        Claim {
            tenant: String::new(),
            integration_id: name,
            expected_revision: input.expected_revision,
            candidate_revision: input.candidate_revision,
        },
        admin.checks,
    )
    .await?;
    Ok(Json(json!({"ticket":ticket})))
}

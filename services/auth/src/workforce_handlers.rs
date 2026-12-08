use super::{okta_operator, required_operation_id, AuthRequest};
use crate::{ApiError, ApiResult, AuthState};
use axum::{
    extract::{Path, State},
    Json,
};
use http::StatusCode;
use pw_adminops::okta::{
    self,
    identity::{SubjectDisposition, SubjectStore},
    IntegrationMode, Privilege, RevisionTarget,
};
use pw_errs::Error;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Enable {
    expected_revision: u64,
    pull: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scan {
    expected_revision: u64,
}
#[derive(Serialize)]
pub(crate) struct Scanned {
    inventory_version: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Recovery {
    expected_revision: u64,
    upstream_id: String,
    denial_generation: u64,
}

fn target<'a>(
    s: &'a AuthState,
    tenant: &'a str,
    id: &'a str,
    expected_revision: u64,
) -> RevisionTarget<'a> {
    RevisionTarget {
        cluster: &s.cluster,
        tenant,
        integration_id: id,
        expected_revision,
    }
}

pub(crate) async fn enable(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Enable>,
) -> ApiResult<okta::Projection> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(
        &headers,
        &headers.context()?.identity().username,
        "okta.workforce.enable",
    )?;
    let (mut e, _) = okta::workforce::enrollment(
        &s.backend,
        &s.audit,
        &operator,
        target(&s, &tenant, &id, input.expected_revision),
        Privilege::Publish,
    )
    .await?;
    if !input.pull && (e.prerequisites.reader || e.mode == IntegrationMode::Managed) {
        return Err(Error::access_denied("cannot remove existing workforce capabilities").into());
    }
    if input.pull {
        e.prerequisites.scan_policy = Some(s.workforce_readers.scan_policy(&e)?);
        e.prerequisites.reader = true;
        e.prerequisites.worker = true;
        e.reader_credential_ref = Some("server:scoped-reader".into());
    } else if !s.scim_credentials.is_registered(&e) {
        return Err(
            Error::access_denied("no SCIM credential registered for this enrollment").into(),
        );
    }
    if e.mode != IntegrationMode::Managed {
        e.mode = IntegrationMode::ReadOnly;
    }
    Ok(Json(
        okta::put(
            &s.backend,
            &s.audit,
            e,
            input.expected_revision,
            &operator,
            &op,
        )
        .await?
        .projection(),
    ))
}

pub(crate) async fn scan(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Scan>,
) -> ApiResult<Scanned> {
    let operator = okta_operator(&s, &headers).await?;
    let actor = &headers.context()?.identity().username;
    let (e, _) = okta::workforce::enrollment(
        &s.backend,
        &s.audit,
        &operator,
        target(&s, &tenant, &id, input.expected_revision),
        Privilege::Scan,
    )
    .await?;
    let client = s.workforce_readers.for_enrollment(&e)?;
    let scope = okta::scan::ScanScope::enrolled(&e, actor);
    let inventory_version = okta::scan::run(
        &s.backend,
        &s.audit,
        &operator,
        client,
        scope,
        &pw_adminops::random_token()?,
    )
    .await?;
    Ok(Json(Scanned { inventory_version }))
}

pub(crate) async fn governance_refresh(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Scan>,
) -> ApiResult<serde_json::Value> {
    let authority = okta_operator(&s, &headers).await?;
    let t = || target(&s, &tenant, &id, input.expected_revision);
    let (e, _) =
        okta::workforce::enrollment(&s.backend, &s.audit, &authority, t(), Privilege::Scan).await?;
    let client = s.workforce_readers.for_enrollment(&e)?;
    let ctx = okta::governance::Governance::new(&s.backend, &s.audit, &authority, t());
    let version = okta::governance::catalog::refresh(&ctx, client).await?;
    Ok(Json(serde_json::json!({"catalog_version":version})))
}

pub(crate) async fn governance(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id, action)): Path<(String, String, String)>,
    Json(input): Json<okta::governance::Command>,
) -> ApiResult<serde_json::Value> {
    let authority = okta_operator(&s, &headers).await?;
    let ctx = okta::governance::Governance::new(
        &s.backend,
        &s.audit,
        &authority,
        target(&s, &tenant, &id, input.expected_revision),
    );
    Ok(Json(
        okta::governance::command(&ctx, &action, input.command).await?,
    ))
}

/// Preview, confirm, or reconcile one exact provider assignment edge. Admission is performed
/// before resolving the registered writer; the registry also verifies the writer's immutable
/// tenant/org/app binding against this enrollment.
pub(crate) async fn governance_writes(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<okta::governance::Command>,
) -> ApiResult<serde_json::Value> {
    let authority = okta_operator(&s, &headers).await?;
    let ctx = okta::governance::Governance::new(
        &s.backend,
        &s.audit,
        &authority,
        target(&s, &tenant, &id, input.expected_revision),
    );
    Ok(Json(okta::governance::writes::command(&ctx, &s.assignment_writers, input.command).await?))
}
pub(crate) async fn lifecycle(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<okta::governance::Command>,
) -> ApiResult<serde_json::Value> {
    let authority = okta_operator(&s, &headers).await?;
    let ctx = okta::governance::Governance::new(
        &s.backend,
        &s.audit,
        &authority,
        target(&s, &tenant, &id, input.expected_revision),
    );
    Ok(Json(
        okta::lifecycle::command(&ctx, &s.assignment_writers, input.command).await?,
    ))
}


pub(crate) async fn reactivate(
    State(s): State<Arc<AuthState>>,
    headers: AuthRequest,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Recovery>,
) -> Result<StatusCode, ApiError> {
    let operator = okta_operator(&s, &headers).await?;
    let op = required_operation_id(
        &headers,
        &headers.context()?.identity().username,
        "okta.workforce.reactivate",
    )?;
    let (e, fence) = okta::workforce::enrollment(
        &s.backend,
        &s.audit,
        &operator,
        target(&s, &tenant, &id, input.expected_revision),
        Privilege::Reactivate,
    )
    .await?;
    if !e.enabled || e.active_revision.is_none() || e.mode == IntegrationMode::LoginOnly {
        return Err(Error::access_denied("workforce integration is not active").into());
    }
    let store = SubjectStore::new(s.backend.clone(), s.audit.clone())?;
    let denied = store
        .get(&s.cluster, &tenant, &id, &input.upstream_id)
        .await?
        .filter(|v| {
            v.disposition == SubjectDisposition::Denied
                && v.denial_generation == input.denial_generation
        })
        .ok_or_else(|| Error::access_denied("no matching subject denial"))?;
    if e.prerequisites.reader {
        let client = s.workforce_readers.for_enrollment(&e)?;
        if !client
            .confirms_active_assignment(&e.workforce_app_id, &denied.upstream_id)
            .await
            .map_err(|_| Error::unavailable("could not confirm current workforce assignment"))?
        {
            return Err(Error::access_denied("subject is not active and assigned").into());
        }
    } else if !s.scim_credentials.is_registered(&e) {
        return Err(Error::access_denied("push-only enrollment is no longer registered").into());
    }
    store
        .reactivate_fenced(pw_adminops::okta::identity::Reactivation {
            target: pw_adminops::okta::identity::SubjectTarget {
                cluster: &s.cluster, tenant: &tenant, integration: &id, upstream_id: &denied.upstream_id,
            },
            login_alias: None, requester_eligible: None,
            expected_denial_generation: input.denial_generation,
            authority: &operator, operation_id: &op, caller_checks: vec![fence],
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

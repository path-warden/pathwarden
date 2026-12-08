use super::{admitted_read, unix, AdminResult, AdminState, Caller};
use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Extension, Json,
};
use pw_adminops::telemetry::{Command, Scope, Store};
use pw_backend::authority::AdmissionChecks;
use pw_rbac::{Action, Labels, ResourceKind};
use serde::Deserialize;
use std::{sync::Arc, time::SystemTime};

async fn authorize(
    s: &AdminState,
    caller: &Caller,
    scope: &Scope,
    actions: &[Action],
) -> AdminResult<AdmissionChecks> {
    let labels = Labels::from([
        ("cluster".into(), scope.cluster.clone()),
        ("tenant".into(), scope.tenant.clone()),
        ("integration".into(), scope.integration.clone()),
    ]);
    let mut checks = caller.admission.clone();
    for &action in actions {
        checks.extend(
            s.checker
                .check_access(
                    &caller.identity,
                    ResourceKind::IdentitySecurity,
                    action,
                    &labels,
                )
                .await?,
        );
    }
    checks.check()?;
    Ok(checks)
}

pub(crate) async fn view(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path((tenant, integration)): Path<(String, String)>,
) -> AdminResult<impl IntoResponse> {
    let scope = Scope::new(&s.cluster, &tenant, &integration)?;
    let checks = authorize(&s, &caller, &scope, &[Action::Read]).await?;
    let store = Store::new(s.backend.clone(), s.audit.clone());
    let view = admitted_read(&s, checks, async {
        Ok(store.view(&scope, unix(SystemTime::now())).await?)
    })
    .await?;
    Ok(([("cache-control", "no-store")], Json(view)))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Change {
    Disable,
    Purge,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    action: Change,
    expected_revision: u64,
}

pub(crate) async fn change(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Path((tenant, integration)): Path<(String, String)>,
    Json(request): Json<Request>,
) -> AdminResult<impl IntoResponse> {
    let scope = Scope::new(&s.cluster, &tenant, &integration)?;
    let (command, action) = match request.action {
        Change::Disable => (Command::Disable, Action::TelemetryDisable),
        Change::Purge => (Command::Purge, Action::TelemetryPurge),
    };
    // The mutation response also contains observations: a lifecycle grant alone cannot read them.
    let checks = authorize(&s, &caller, &scope, &[Action::Read, action]).await?;
    let store = Store::new(s.backend.clone(), s.audit.clone());
    let view = checks
        .commit(|conditions| async move {
            store
                .change(
                    &scope,
                    request.expected_revision,
                    command,
                    &caller.identity.username,
                    conditions,
                )
                .await
        })
        .await?;
    Ok(([("cache-control", "no-store")], Json(view)))
}

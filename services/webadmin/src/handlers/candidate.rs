use super::{
    admin_proof, required_operation_id_for, AdminResult, AdminState, Caller, TestCallback,
    TestHandoffClaim, TestRevisions,
};
use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Extension, Json,
};
use http::HeaderMap;
use pw_adminops::{okta::handoff, sso::candidate::Controller, sso_command::Command};
use pw_rbac::{Action, ResourceKind};
use pw_sso::{registry::CallbackInput, transaction::LoginTransactionStore};
use serde_json::json;
use std::sync::Arc;

fn controller<'a>(s: &'a AdminState, caller: &'a Caller, name: &'a str) -> Controller<'a> {
    Controller {
        backend: &s.backend,
        audit: &s.audit,
        providers: &s.providers,
        roles: &s.roles,
        cluster: &s.cluster,
        actor: &caller.identity.username,
        name,
    }
}

pub async fn health(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
) -> AdminResult<impl IntoResponse> {
    admin_proof(&s, &caller, ResourceKind::Cluster, Action::Read)
        .await?
        .check()?;
    Ok(([("cache-control", "no-store")], Json(s.providers.health())))
}

pub async fn manage(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(input): Json<Command>,
) -> AdminResult<impl IntoResponse> {
    let action = if matches!(input, Command::Schema | Command::Status | Command::Plan { .. }) {
        Action::Read
    } else {
        Action::Write
    };
    let checks = admin_proof(&s, &caller, ResourceKind::Cluster, action).await?;
    let op = required_operation_id_for(
        &headers,
        &caller.identity.username,
        &format!("{}:{name}", input.action()),
    )?;
    let projection = input
        .execute(controller(&s, &caller, &name), checks, &op)
        .await?;
    Ok(([("cache-control", "no-store")], Json(projection)))
}

async fn start(
    s: &AdminState,
    caller: &Caller,
    store: &LoginTransactionStore,
    name: &str,
    input: TestRevisions,
) -> AdminResult<impl IntoResponse> {
    let checks = admin_proof(s, caller, ResourceKind::Cluster, Action::Write).await?;
    let test = controller(s, caller, name)
        .begin(
            checks,
            input.expected_revision,
            input.candidate_revision,
            store,
            &caller.session_id,
        )
        .await?;
    Ok((
        [("cache-control", "no-store")],
        Json(
            json!({"redirect":test.redirect.as_str(), "state":test.state, "name":name, "expected_revision":input.expected_revision,"candidate_revision":input.candidate_revision}),
        ),
    ))
}

pub async fn begin(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Extension(store): Extension<Arc<LoginTransactionStore>>,
    Path(name): Path<String>,
    Json(input): Json<TestRevisions>,
) -> AdminResult<impl IntoResponse> {
    start(&s, &caller, &store, &name, input).await
}

pub async fn claim(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Extension(store): Extension<Arc<LoginTransactionStore>>,
    Json(input): Json<TestHandoffClaim>,
) -> AdminResult<impl IntoResponse> {
    let checks = admin_proof(&s, &caller, ResourceKind::Cluster, Action::Write).await?;
    let ticket = handoff::claim_generic(
        &s.backend,
        &s.audit,
        &s.cluster,
        &caller.identity.username,
        &input.ticket,
        checks,
    )
    .await?;
    start(
        &s,
        &caller,
        &store,
        &ticket.integration_id,
        TestRevisions {
            expected_revision: ticket.expected_revision,
            candidate_revision: ticket.candidate_revision,
        },
    )
    .await
}

pub async fn finish(
    State(s): State<Arc<AdminState>>,
    Extension(caller): Extension<Caller>,
    Extension(store): Extension<Arc<LoginTransactionStore>>,
    Path(name): Path<String>,
    Json(input): Json<TestCallback>,
) -> AdminResult<impl IntoResponse> {
    let checks = admin_proof(&s, &caller, ResourceKind::Cluster, Action::Write).await?;
    let callback = CallbackInput {
        state: input.state.clone(),
        code: input.code,
        error: input.error,
        pkce_verifier: None,
        expected_nonce: None,
        redirect_uri: None,
        saml_request: None,
    };
    let report = controller(&s, &caller, &name)
        .finish(pw_adminops::sso::candidate::FinishInput {
            checks,
            expected: input.expected_revision,
            candidate: input.candidate_revision,
            transactions: &store,
            browser: &caller.session_id,
            state: &input.state,
            callback,
        })
        .await?;
    Ok(([("cache-control", "no-store")], Json(report)))
}

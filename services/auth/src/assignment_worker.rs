//! One independently cancellable reconciliation loop per locally registered writer.
use crate::AuthState;
use pw_adminops::okta::{governance::dispatch, OktaAuthority};
use pw_errs::{Error, Result};
use pw_identity::Identity;
use std::{sync::Arc, time::Duration};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const ROLE: &str = "okta-assignment-reconciler";

pub async fn run(state: Arc<AuthState>, shutdown: CancellationToken) -> Result<()> {
    let store = state
        .roles
        .clone()
        .backend_store()
        .ok_or_else(|| Error::access_denied("durable assignment role authority required"))?;
    // Never borrow the consenting administrator's identity. Live RBAC predicates
    // are checked at dispatch and again before each provider mutation.
    let actor = Arc::new(OktaAuthority::new(
        state.backend.clone(),
        Identity {
            username: format!("service:{ROLE}"),
            roles: vec![ROLE.into()],
            traits: Default::default(),
            mfa_verified: false,
        },
        store,
    )?);
    let mut tasks = JoinSet::new();
    for (tenant, integration) in state.assignment_writers.scopes(&state.cluster) {
        let (tenant, integration) = (tenant.to_owned(), integration.to_owned());
        let s = state.clone();
        let actor = actor.clone();
        tasks.spawn(async move {
            loop {
                if dispatch::sweep(&s.backend, &s.audit, &actor, &s.assignment_writers, &s.cluster, &tenant, &integration).await.is_err() {
                    tracing::warn!(%tenant, %integration, "Okta assignment reconciliation deferred; check writer scope, role and residuals");
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
    }
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => { tasks.shutdown().await; Ok(()) }
        _ = tasks.join_next(), if !tasks.is_empty() => Err(Error::unavailable("assignment reconciliation task stopped")),
    }
}

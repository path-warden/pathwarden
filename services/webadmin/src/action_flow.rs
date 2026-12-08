//! Same-browser provider approval. This callback can approve one challenge, never issue a login.
use super::{fresh_browser_nonce, WebState};
use crate::Caller;
use axum::{
    extract::{Extension, Path, State},
    Json,
};
use pw_adminops::actions;
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_sso::registry::{BeginLogin, CallbackInput, SamlRequest};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Serialize, Deserialize)]
struct Exchange {
    challenge: String,
    connector: String,
    revision: u64,
    policy: [u8; 32],
    started: u64,
    nonce: String,
    pkce: String,
    saml: Option<SamlRequest>,
}

pub(super) fn subject(caller: &Caller) -> Result<&str> {
    caller
        .context
        .federated_subject_binding()
        .ok_or_else(|| Error::access_denied("an immutable federated subject is required"))
}

fn nonce() -> Result<String> {
    fresh_browser_nonce().map_err(|()| Error::unavailable("secure randomness unavailable"))
}

pub(super) fn valid_state(state: &str) -> bool {
    state.strip_prefix("a2.").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn key(state: &str) -> String {
    format!(
        "/actions/provider-exchanges/{}",
        hex::encode(ring::digest::digest(&ring::digest::SHA256, state.as_bytes()).as_ref())
    )
}

async fn owned(web: &WebState, caller: &Caller, id: &str) -> Result<actions::Pending> {
    let p = actions::pending(&web.backend, id).await?;
    if p.status != actions::Status::Pending
        || p.principal != caller.identity.username
        || p.subject_binding != subject(caller)?
        || p.session_id != caller.session_id
    {
        return Err(Error::access_denied(
            "challenge does not match this session",
        ));
    }
    Ok(p)
}

pub(super) async fn begin(
    State(web): State<Arc<WebState>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> crate::AdminResult<Json<serde_json::Value>> {
    let p = owned(&web, &caller, &id).await?;
    let connector = caller.context.connector_id();
    let roles = web.roles.authority(&caller.identity.roles).await?;
    if p.policy_revision != hex::encode(roles.policy_digest()?) {
        return Err(Error::access_denied("challenge role policy changed").into());
    }
    let revision = web
        .providers
        .snapshot()
        .revision(connector)
        .ok_or_else(|| Error::access_denied("inactive approval provider"))?;
    if p.connector != connector || p.connector_revision.parse::<u64>() != Ok(revision) {
        return Err(Error::access_denied("challenge connector changed").into());
    }
    let authority = web
        .providers
        .provider_authority(connector, revision)
        .await?;
    let policy = authority.provider.step_up_policy_digest().await?;
    let state = format!("a2.{}", nonce()?);
    let nonce_value = nonce()?;
    let pkce = nonce()?;
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::internal("invalid clock"))?
        .as_secs();
    let nav = authority
        .provider
        .begin_step_up(BeginLogin {
            state: state.clone(),
            nonce: nonce_value.clone(),
            pkce_verifier: pkce.clone(),
            return_to: None,
        })
        .await
        .map_err(|_| Error::access_denied("unable to start fresh provider authentication"))?;
    let record = Exchange {
        challenge: id,
        connector: connector.to_owned(),
        revision,
        policy,
        started,
        nonce: nonce_value,
        pkce,
        saml: nav.saml_request,
    };
    let key = key(&state);
    let value =
        serde_json::to_vec(&record).map_err(|_| Error::internal("encode approval exchange"))?;
    let until = UNIX_EPOCH + Duration::from_secs(p.expires_at_unix);
    let mut checks = caller.admission;
    checks.extend(authority.checks);
    checks.extend(roles.checks);
    checks
        .commit(|mut conditions| async move {
            conditions.push(Condition::Absent { key: key.clone() });
            web.backend
                .conditional_batch(Batch {
                    operation_id: format!("create:{key}"),
                    checks: conditions,
                    writes: vec![Mutation::Put(Item::new(key, value).with_expiry(until))],
                })
                .await?;
            Ok(())
        })
        .await?;
    let form = nav
        .saml_post
        .map(|f| serde_json::json!({"action":f.action,"fields":f.fields}));
    Ok(Json(
        serde_json::json!({"redirect":nav.redirect.as_str(),"form":form}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Return {
    state: String,
    connector: String,
    code: String,
    error: Option<String>,
}

pub(super) async fn finish(
    State(web): State<Arc<WebState>>,
    Extension(caller): Extension<Caller>,
    Json(input): Json<Return>,
) -> crate::AdminResult<http::StatusCode> {
    let deny = || Error::access_denied("invalid or expired action callback");
    if !valid_state(&input.state) || input.error.is_some() || input.code.is_empty() {
        return Err(deny().into());
    }
    let item = web
        .backend
        .get(&key(&input.state))
        .await
        .map_err(|_| deny())?;
    let record: Exchange = serde_json::from_slice(&item.value).map_err(|_| deny())?;
    let p = owned(&web, &caller, &record.challenge).await?;
    let roles = web.roles.authority(&caller.identity.roles).await?;
    if p.policy_revision != hex::encode(roles.policy_digest()?) {
        return Err(deny().into());
    }
    if record.connector != input.connector
        || record.connector != caller.context.connector_id()
        || p.connector_revision.parse::<u64>() != Ok(record.revision)
        || item.expires.is_none_or(|e| SystemTime::now() >= e)
    {
        return Err(deny().into());
    }
    let authority = web
        .providers
        .provider_authority(&record.connector, record.revision)
        .await?;
    if authority.provider.step_up_policy_digest().await? != record.policy {
        return Err(deny().into());
    }
    // Consume the exchange before sending the code to the IdP. A foreign session cannot burn it.
    web.backend
        .conditional_batch(Batch {
            operation_id: format!("return:{}", nonce()?),
            checks: vec![Condition::Revision {
                key: item.key.clone(),
                revision: item.revision.clone(),
            }],
            writes: vec![Mutation::Delete {
                key: item.key,
                expected_revision: Some(item.revision),
            }],
        })
        .await
        .map_err(|_| deny())?;
    let proof = authority
        .provider
        .complete_step_up(
            CallbackInput {
                state: input.state,
                code: Some(input.code),
                error: None,
                expected_nonce: Some(record.nonce),
                pkce_verifier: Some(record.pkce),
                saml_request: record.saml,
                redirect_uri: None,
            },
            record.started,
        )
        .await
        .map_err(|_| deny())?;
    if proof.username != p.principal || proof.subject_binding != p.subject_binding {
        return Err(deny().into());
    }
    let mut checks = caller.admission;
    checks.extend(authority.checks);
    checks.extend(roles.checks);
    checks
        .commit(|conditions| async move {
            actions::approve_provider(&web.backend, &record.challenge, &proof, conditions).await
        })
        .await?;
    Ok(http::StatusCode::NO_CONTENT)
}

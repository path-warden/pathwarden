//! IdP returns arrive after the local session has been revoked. They never issue credentials.
use super::{cookie, fresh_browser_nonce, WebState};
use axum::{
    extract::{Path, Query, RawQuery, State},
    response::{IntoResponse, Response},
};
use http::{header, HeaderMap, StatusCode};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_sso::registry::PendingLogout;
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

pub(super) const COOKIE: &str = "pathwarden_logout_state";
#[derive(Serialize, Deserialize)]
struct Flow {
    connector: String,
    revision: u64,
    browser_hash: String,
    saml: Option<PendingLogout>,
}
fn hash(v: &str) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, v.as_bytes()).as_ref())
}
fn key(state: &str) -> String {
    format!("/sso/logout-transactions/{}", hash(state))
}
fn denied() -> Error {
    Error::access_denied("invalid or expired logout return")
}

pub(super) async fn remember(
    web: &WebState,
    state: &str,
    connector: &str,
    revision: u64,
    saml: Option<PendingLogout>,
    mut checks: Vec<Condition>,
) -> Result<String> {
    // RelayState is disclosed to the provider. Browser possession must be independent.
    let browser =
        fresh_browser_nonce().map_err(|_| Error::unavailable("logout correlation unavailable"))?;
    let record = Flow {
        connector: connector.to_owned(),
        revision,
        browser_hash: hash(&browser),
        saml,
    };
    let key = key(state);
    checks.push(Condition::Absent { key: key.clone() });
    let data =
        serde_json::to_vec(&record).map_err(|_| Error::internal("encode logout transaction"))?;
    web.backend
        .conditional_batch(Batch {
            operation_id: format!("start:{key}"),
            checks,
            writes: vec![Mutation::Put(
                Item::new(key, data).with_expiry(SystemTime::now() + Duration::from_secs(300)),
            )],
        })
        .await?;
    Ok(browser)
}

async fn finish(
    web: &WebState,
    state: &str,
    headers: &HeaderMap,
    saml_return: Option<(String, String)>,
) -> Result<()> {
    if state.len() != 64 || !state.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(denied());
    }
    let browser = cookie(headers, COOKIE).ok_or_else(denied)?;
    let item = web.backend.get(&key(state)).await.map_err(|_| denied())?;
    let flow: Flow = serde_json::from_slice(&item.value).map_err(|_| denied())?;
    if item.expires.is_none_or(|e| e <= SystemTime::now()) || flow.browser_hash != hash(browser) {
        return Err(denied());
    }
    let authority = web
        .providers
        .provider_authority(&flow.connector, flow.revision)
        .await?;
    match (flow.saml, saml_return) {
        (Some(pending), Some((connector, query))) if connector == flow.connector => {
            authority
                .provider
                .finish_saml_logout(pending, state.to_owned(), query)?;
        }
        (None, None) => {} // OIDC browser return is not evidence that the IdP ended its session.
        _ => return Err(denied()),
    }
    authority
        .checks
        .commit(|mut checks| async move {
            checks.push(Condition::Revision {
                key: item.key.clone(),
                revision: item.revision.clone(),
            });
            web.backend
                .conditional_batch(Batch {
                    operation_id: format!(
                        "finish:{}",
                        fresh_browser_nonce().map_err(|_| denied())?
                    ),
                    checks,
                    writes: vec![Mutation::Delete {
                        key: item.key,
                        expected_revision: Some(item.revision),
                    }],
                })
                .await?;
            Ok(())
        })
        .await
}

#[derive(Deserialize)]
pub(super) struct OidcReturn {
    state: String,
}
#[derive(Deserialize)]
pub(super) struct SamlReturn {
    #[serde(rename = "RelayState")]
    state: String,
}
fn returned(result: Result<()>) -> Response {
    if result.is_err() {
        return (
            StatusCode::FORBIDDEN,
            "Local session ended; upstream logout was not confirmed.",
        )
            .into_response();
    }
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/web/login"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::SET_COOKIE,
                "pathwarden_logout_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
            ),
        ],
    )
        .into_response()
}
pub(super) async fn oidc(
    State(web): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<OidcReturn>,
) -> Response {
    returned(finish(&web, &q.state, &headers, None).await)
}
pub(super) async fn saml(
    State(web): State<Arc<WebState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(q): Query<SamlReturn>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(raw) = raw else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    returned(finish(&web, &q.state, &headers, Some((name, raw))).await)
}

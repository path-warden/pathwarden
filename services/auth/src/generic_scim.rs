//! Generic SCIM is opt-in. Neither an authenticated login nor a token for another enrollment grants provisioning authority.
use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use pw_adminops::workforce::{Enrollment, List, Mode, Scope, Store};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime},
};
mod http;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    tenant: String,
    integration: String,
    connector: String,
    issuer: String,
    client_id: String,
    client_secret: String,
    scopes: Vec<String>,
    lists: Vec<List>,
}
struct Registration {
    enrollment: Enrollment,
    client: String,
    secret: [u8; 32],
    binding: String,
    permissions: u8,
}
#[derive(Default, Clone)]
pub struct Registrations(Arc<BTreeMap<String, BTreeMap<String, Registration>>>);
#[derive(Serialize, Deserialize)]
struct Token {
    binding: String,
    permissions: u8,
    expires: SystemTime,
    release: ReleaseRef,
}
fn permissions<'a>(scopes: impl Iterator<Item = &'a str>) -> Result<u8> {
    let mut bits = 0;
    for s in scopes {
        bits |= match s {
            "scim.read" => 1,
            "scim.write" => 2,
            _ => return Err(Error::bad_parameter("invalid_scope")),
        };
    }
    if bits == 0 {
        return Err(Error::bad_parameter("invalid_scope"));
    }
    Ok(bits)
}
fn scopes(bits: u8) -> &'static str {
    match bits {
        1 => "scim.read",
        2 => "scim.write",
        _ => "scim.read scim.write",
    }
}
fn key(raw: &str) -> String {
    format!(
        "/workforce_oauth/{}",
        hex::encode(Sha256::digest(raw.as_bytes()))
    )
}
impl Registrations {
    pub fn parse(bytes: &[u8], cluster: &str) -> Result<Self> {
        let entries: Vec<Config> = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid generic workforce owner file"))?;
        let mut map = BTreeMap::<_, BTreeMap<_, _>>::new();
        for c in entries {
            if c.client_id.is_empty() || c.client_secret.is_empty() {
                return Err(Error::bad_parameter(
                    "missing confidential client credentials",
                ));
            }
            let permissions = permissions(c.scopes.iter().map(String::as_str))?;
            let e = Enrollment {
                scope: Scope {
                    cluster: cluster.into(),
                    tenant: c.tenant.clone(),
                    integration: c.integration.clone(),
                },
                connector: c.connector,
                issuer: c.issuer,
                mode: Mode::Scim,
                lists: c.lists,
            };
            let secret = Sha256::digest(c.client_secret.as_bytes()).into();
            let binding = hex::encode(Sha256::digest(
                serde_json::to_vec(&(&e, &c.client_id, permissions, &secret))
                    .map_err(|_| Error::internal("cannot encode registration"))?,
            ));
            if map
                .entry(c.tenant)
                .or_default()
                .insert(
                    c.integration,
                    Registration {
                        enrollment: e,
                        client: c.client_id,
                        secret,
                        binding,
                        permissions,
                    },
                )
                .is_some()
            {
                return Err(Error::already_exists(
                    "duplicate generic workforce registration",
                ));
            }
        }
        Ok(Self(Arc::new(map)))
    }
    pub fn enrollments(&self) -> impl Iterator<Item = (&Enrollment, &str)> {
        self.0
            .values()
            .flat_map(|v| v.values())
            .map(|r| (&r.enrollment, r.binding.as_str()))
    }
    #[cfg(test)]
    pub async fn enroll(&self, store: &Store) -> Result<()> {
        for r in self.0.values().flat_map(|v| v.values()) {
            store
                .enroll_reader(&r.enrollment, &r.binding, "workforce-config")
                .await?;
        }
        Ok(())
    }
    fn find(&self, t: &str, i: &str) -> Result<&Registration> {
        self.0
            .get(t)
            .and_then(|m| m.get(i))
            .ok_or_else(|| Error::unauthenticated("unknown scoped client"))
    }
}
async fn issue(
    s: &crate::AuthState,
    t: &str,
    i: &str,
    client: &str,
    secret: &str,
    scope: Option<&str>,
) -> Result<(String, &'static str)> {
    let r = s.generic_workforce.find(t, i)?;
    let hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    if r.client != client || !crate::handlers::ct_eq(&hash, &r.secret) {
        return Err(Error::unauthenticated("invalid_client"));
    }
    let bits = match scope {
        Some(scope) => permissions(scope.split_ascii_whitespace())?,
        None => r.permissions,
    };
    if bits & !r.permissions != 0 {
        return Err(Error::bad_parameter("invalid_scope"));
    }
    let fence = Store::new(s.backend.clone(), s.audit.clone())
        .authority(&r.enrollment.scope, Mode::Scim, &r.binding)
        .await?;
    let raw = pw_adminops::random_token()?;
    let key = key(&raw);
    let expires = SystemTime::now() + Duration::from_secs(300);
    let e = AuditEvent::new("workforce.oauth.issued")
        .for_operation(pw_adminops::random_token()?, "commit")
        .with("tenant", t)
        .with("integration", i)
        .with("client", client)
        .with("scope", scopes(bits));
    let doc = Token {
        release: e.release_ref(),
        binding: r.binding.clone(),
        permissions: bits,
        expires,
    };
    let value = serde_json::to_vec(&doc).map_err(|_| Error::internal("token encoding"))?;
    let checks = vec![fence, Condition::Absent { key: key.clone() }];
    let batch = Batch {
        operation_id: e.operation_id.clone(),
        checks: checks.clone(),
        writes: vec![Mutation::Put(Item::new(key, value).with_expiry(expires))],
    };
    s.audit
        .commit(AuditIntent::new(e, checks, None), batch)
        .await?;
    Ok((raw, scopes(bits)))
}
async fn authorize(s: &crate::AuthState, t: &str, i: &str, raw: &str, write: bool) -> Result<()> {
    let r = s.generic_workforce.find(t, i)?;
    let item = s
        .backend
        .get(&key(raw))
        .await
        .map_err(|_| Error::unauthenticated("invalid bearer"))?;
    let tok: Token = serde_json::from_slice(&item.value)
        .map_err(|_| Error::unauthenticated("invalid bearer"))?;
    if tok.expires <= SystemTime::now()
        || tok.binding != r.binding
        || tok.release.phase != "commit"
        || s.audit
            .check_release(&tok.release)
            .await?
            .committed_revision
            != item.revision
    {
        return Err(Error::unauthenticated("invalid bearer"));
    }
    if tok.permissions & (if write { 2 } else { 1 }) == 0 {
        return Err(Error::access_denied("insufficient_scope"));
    }
    Store::new(s.backend.clone(), s.audit.clone())
        .authority(&r.enrollment.scope, Mode::Scim, &r.binding)
        .await?;
    Ok(())
}
pub(crate) fn router(state: Arc<crate::AuthState>) -> Router {
    let scim = Router::new()
        .route("/ServiceProviderConfig", get(http::discovery))
        .route("/ResourceTypes", get(http::discovery))
        .route("/ResourceTypes/:id", get(http::discovery))
        .route("/Schemas", get(http::discovery))
        .route("/Schemas/:id", get(http::discovery))
        .route("/Users", get(http::list).post(http::create))
        .route("/Groups", get(http::list).post(http::create))
        .route(
            "/Users/:id",
            get(http::get)
                .put(http::replace)
                .patch(http::patch)
                .delete(http::delete),
        )
        .route(
            "/Groups/:id",
            get(http::get)
                .put(http::replace)
                .patch(http::patch)
                .delete(http::delete),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            http::admission,
        ))
        .layer(middleware::map_response(crate::scim::protocol::content));
    Router::new()
        .nest("/workforce/:tenant/:integration/scim/v2", scim)
        .route(
            "/workforce/:tenant/:integration/oauth/token",
            post(http::token),
        )
        .with_state(state)
}

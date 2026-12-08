use super::*;
use crate::{AdminResult, Caller};
use axum::{
    extract::{Path, RawQuery, State},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use http::{header, HeaderMap, HeaderValue};
use pw_adminops::actions;
use pw_backend::authority::AdmissionChecks;
use serde_json::json;
use std::time::{Duration, SystemTime};

pub(crate) fn router(web: Arc<WebState>) -> Router<Arc<WebState>> {
    Router::new()
        .route("/web/api/saml/apps", get(apps))
        .route("/web/api/saml/apps/:tenant/:id/launch", post(launch))
        .route("/web/api/saml/apps/:tenant/:id/issue", post(issue))
        .route("/web/saml/:tenant/:id/sso", get(sso))
        .layer(axum::middleware::from_fn_with_state(
            web,
            crate::auth::require_portal,
        ))
        .route("/web/saml/:tenant/:id/metadata", get(metadata))
        .route(
            "/web/saml/complete.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/javascript")],
                    include_str!("complete.js"),
                )
            }),
        )
}
fn private(body: impl IntoResponse) -> Response {
    let mut r = body.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}
async fn metadata(
    State(web): State<Arc<WebState>>,
    Path((tenant, id)): Path<(String, String)>,
) -> AdminResult<Response> {
    let e = web.downstream.get(&tenant, &id)?;
    web.backend.watermark(&[e.fence(&web).await?]).await?;
    e.protocol()?.live(SystemTime::now())?;
    Ok(private((
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        e.protocol()?.metadata().to_owned(),
    )))
}
async fn apps(
    State(web): State<Arc<WebState>>,
    Extension(c): Extension<Caller>,
) -> AdminResult<Response> {
    let mut visible = Vec::new();
    for ((tenant, id), e) in web.downstream.0.iter() {
        if e.allows(&c) && e.fence(&web).await.is_ok() {
            visible.push(json!({"tenant":tenant,"id":id}));
        }
    }
    Ok(private(Json(visible)))
}
struct Binding {
    checks: AdmissionChecks,
    policy: String,
    connector_revision: u64,
    subject: String,
    until: SystemTime,
    target: String,
    action: String,
}
impl Binding {
    async fn load(web: &WebState, e: &Entry, c: &Caller, payload: &[u8]) -> Result<Self> {
        if !e.allows(c) {
            return Err(denied());
        }
        let mut checks = c.admission.clone();
        checks.add_conditions(vec![e.fence(web).await?]);
        let roles = web.roles.authority(&c.identity.roles).await?;
        let policy = hex::encode(roles.policy_digest()?);
        if !e
            .spec()?
            .allowed_roles
            .iter()
            .any(|name| roles.roles.contains_key(name) && c.identity.roles.contains(name))
        {
            return Err(denied());
        }
        checks.extend(roles.checks);
        let connector = c.context.connector_id();
        let revision = c.context.connector_revision().ok_or_else(denied)?;
        checks.extend(
            web.providers
                .provider_authority(connector, revision)
                .await?
                .checks,
        );
        let origin = web.sessions.credential_origin(&c.context).await?;
        if origin.session_id != c.session_id || origin.expires_at <= SystemTime::now() {
            return Err(denied());
        }
        checks.extend(origin.checks);
        Ok(Self {
            checks,
            policy,
            connector_revision: revision,
            subject: c
                .context
                .federated_subject_binding()
                .ok_or_else(denied)?
                .to_owned(),
            until: origin.expires_at,
            target: e.fingerprint.clone(),
            action: digest(payload),
        })
    }
    async fn start(&self, web: &WebState, c: &Caller, context: &str) -> Result<actions::Challenge> {
        let r = actions::Request {
            principal: c.identity.username.clone(),
            subject_binding: self.subject.clone(),
            session_id: c.session_id.clone(),
            operation_id: Some(self.action.clone()),
            target_digest: self.target.clone(),
            action_digest: self.action.clone(),
            policy_revision: self.policy.clone(),
            connector: c.context.connector_id().to_owned(),
            connector_revision: self.connector_revision.to_string(),
            algorithm: "provider".into(),
            context: context.into(),
            requester_key: String::new(),
            kind: actions::Kind::Web,
            ttl_secs: 120,
        };
        web.backend.watermark(self.checks.conditions()).await?;
        actions::start(&web.backend, r).await
    }
    async fn spend(
        &self,
        web: &WebState,
        c: &Caller,
        id: &str,
        context: &str,
    ) -> Result<actions::AdmittedSpend> {
        let op = actions::Operation {
            principal: &c.identity.username,
            subject_binding: &self.subject,
            session_id: &c.session_id,
            operation_id: Some(&self.action),
            target_digest: &self.target,
            action_digest: &self.action,
            policy_revision: &self.policy,
            connector: c.context.connector_id(),
            connector_revision: self.connector_revision,
            kind: actions::Kind::Web,
            context,
        };
        actions::admit(&web.backend, id, &op, &[]).await
    }
}
async fn launch(
    State(web): State<Arc<WebState>>,
    Extension(c): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> AdminResult<Response> {
    let e = web.downstream.get(&tenant, &id)?;
    let spec = e.spec()?;
    let b = Binding::load(&web, e, &c, spec.start_url.as_bytes()).await?;
    let context = "downstream_saml_launch";
    let Some(approval) = headers.get("x-approval-id") else {
        let ch = b.start(&web, &c, context).await?;
        return Ok(private(Json(
            json!({"challenge":ch.id,"target_digest":b.target,"action_digest":b.action}),
        )));
    };
    let spend = b
        .spend(&web, &c, approval.to_str().map_err(|_| denied())?, context)
        .await?;
    let event = e.event("saml.sp.launch", &c.identity.username);
    let web = &*web;
    b.checks
        .commit(|mut checks| async move {
            checks.push(spend.fence().clone());
            publish(web, event, checks, vec![spend.into_mutation()]).await
        })
        .await?;
    Ok(private(Json(json!({"url":spec.start_url}))))
}
async fn sso(
    State(web): State<Arc<WebState>>,
    Extension(c): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> AdminResult<Response> {
    let e = web.downstream.get(&tenant, &id)?;
    let query = query.ok_or_else(denied)?;
    let p = e.protocol()?;
    p.verify(&query, SystemTime::now())?;
    let b = Binding::load(&web, e, &c, query.as_bytes()).await?;
    let ch = b.start(&web, &c, "downstream_saml_issue").await?;
    // All interpolated values are restricted path segments or server-generated hex.
    let page = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Review SAML sign-in</title><h1>Sign in to {id}</h1><p>Tenant: {tenant}</p><p>Verify this sign-in in a separate tab, then return here to continue.</p><p>Target: <code>{}</code><br>Action: <code>{}</code></p><a href="/web/review/action?id={}" target="_blank" rel="noopener noreferrer">Verify sign-in</a><p><button id="continue" data-challenge="{}" data-endpoint="/web/api/saml/apps/{tenant}/{id}/issue">Continue to application</button></p><p role="status"></p><script src="/web/saml/complete.js" defer></script></html>"#,
        b.target, b.action, ch.id, ch.id
    );
    let mut res = private(Html(page));
    let policy=format!("default-src 'none'; script-src 'self'; connect-src 'self'; form-action {}; base-uri 'none'; frame-ancestors 'none'",https(&e.spec()?.acs)?.origin().ascii_serialization());
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&policy).map_err(|_| denied())?,
    );
    Ok(res)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    id: String,
    query: String,
}
async fn issue(
    State(web): State<Arc<WebState>>,
    Extension(c): Extension<Caller>,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<Complete>,
) -> AdminResult<Response> {
    let e = web.downstream.get(&tenant, &id)?;
    let p = e.protocol()?;
    let now = SystemTime::now();
    let verified = p.verify(&input.query, now)?;
    let b = Binding::load(&web, e, &c, input.query.as_bytes()).await?;
    let spend = b
        .spend(&web, &c, &input.id, "downstream_saml_issue")
        .await?;
    let instant = spend.verified_at().ok_or_else(denied)?;
    if now
        .duration_since(instant)
        .map_or(true, |age| age > Duration::from_secs(120))
        || b.until
            .duration_since(now)
            .map_or(true, |left| left < Duration::from_secs(65))
    {
        return Err(denied().into());
    }
    let post = p.issue(&verified, &b.subject, &c.identity.traits, instant, b.until)?;
    let key = format!(
        "/downstream-saml/v1/replay/{}",
        digest(&encode(&(
            &e.manifest.cluster,
            &tenant,
            &id,
            &e.spec()?.entity_id,
            &verified.id
        ))?)
    );
    let event = e
        .event("saml.sp.assertion.issued", &c.identity.username)
        .with("request_digest", digest(verified.id.as_bytes()))
        .with(
            "signer_digest",
            digest(e.spec()?.outbound_certificate.as_bytes()),
        );
    let web = &*web;
    b.checks
        .commit(|mut checks| async move {
            checks.push(spend.fence().clone());
            checks.push(Condition::Absent { key: key.clone() });
            publish(
                web,
                event,
                checks,
                vec![
                    spend.into_mutation(),
                    Mutation::Put(
                        Item::new(key, vec![1]).with_expiry(now + Duration::from_secs(900)),
                    ),
                ],
            )
            .await
        })
        .await?;
    Ok(private(Json(
        json!({"destination":post.destination,"saml_response":post.saml_response,"relay_state":post.relay_state}),
    )))
}

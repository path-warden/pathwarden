use crate::handlers::ct_eq;
use crate::AuthState;
use axum::{
    extract::{Extension, Path, Query, State},
    response::IntoResponse,
    Json,
};
use http::{header::LOCATION, HeaderMap, StatusCode};
use pw_adminops::{
    okta::identity::{ExternalSubject, SubjectDisposition},
    okta::{self, Integration, IntegrationMode},
};
use pw_backend::Condition;
use pw_errs::Error;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
#[cfg(test)]
mod credential_tests;
pub(crate) mod discovery;
mod groups;
pub(crate) mod protocol;
pub(super) use protocol::router;
use protocol::{equality, list_response, ListResponse};

pub(crate) enum ScimError {
    Domain(Error),
    InvalidFilter,
    DiscoveryFilter,
}

impl From<pw_errs::Error> for ScimError {
    fn from(error: pw_errs::Error) -> Self {
        Self::Domain(error)
    }
}

impl axum::response::IntoResponse for ScimError {
    fn into_response(self) -> axum::response::Response {
        let (status, kind, detail) = match self {
            Self::InvalidFilter => (
                StatusCode::BAD_REQUEST,
                Some("invalidFilter"),
                "Unsupported SCIM equality filter",
            ),
            Self::DiscoveryFilter => (
                StatusCode::FORBIDDEN,
                Some("invalidFilter"),
                "Discovery endpoints do not support filters",
            ),
            // Backend predicates can contain encoded storage keys. Never put
            // those in protocol errors returned to a provisioning client.
            Self::Domain(e) => {
                let (kind, detail) = match e {
                    Error::AlreadyExists(_) => (
                        Some("uniqueness"),
                        "Resource already exists or was concurrently changed",
                    ),
                    Error::BadParameter(_) => (
                        Some("invalidValue"),
                        "Invalid resource, attribute or operation",
                    ),
                    Error::NotFound(_) => (None, "Resource not found"),
                    Error::Unauthenticated(_) => (None, "Scoped SCIM credential required"),
                    Error::AccessDenied(_) => (
                        None,
                        "Operation not permitted for this app or resource state",
                    ),
                    _ => (None, "Provisioning request could not be completed"),
                };
                (e.http_status(), kind, detail)
            }
        };
        protocol::error_response(status, kind, detail)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScimCredential {
    pub token: String,
    #[serde(default)]
    pub previous_token: Option<String>,
    pub cluster: String,
    pub org_id: String,
    pub org_origin: String,
    pub workforce_app_id: String,
    /// Immutable upstream attribute asserted by the SCIM client (normally externalId).
    pub immutable_id_attribute: String,
}
#[derive(Default)]
pub struct ScimCredentials(BTreeMap<String, ScimCredential>);

impl ScimCredentials {
    pub fn from_json(value: &str) -> Result<Self, Error> {
        let registrations: BTreeMap<String, ScimCredential> = serde_json::from_str(value)
            .map_err(|_| Error::bad_parameter("invalid PATHWARD_SCIM_SCOPED_CREDENTIALS JSON"))?;
        let mut tokens = std::collections::HashSet::with_capacity(registrations.len());
        for (scope, entry) in &registrations {
            if !scope
                .split_once('/')
                .is_some_and(|(t, i)| !t.is_empty() && !i.is_empty() && !i.contains('/'))
                || entry.immutable_id_attribute != "externalId"
                || [
                    &entry.cluster,
                    &entry.org_id,
                    &entry.org_origin,
                    &entry.workforce_app_id,
                ]
                .iter()
                .any(|v| v.trim().is_empty())
                || std::iter::once(&entry.token)
                    .chain(entry.previous_token.iter())
                    .any(|token| {
                        token.is_empty()
                            || !token.bytes().all(|b| b.is_ascii_graphic())
                            || !tokens.insert(token)
                    })
            {
                return Err(Error::bad_parameter(
                    "invalid or ambiguous scoped SCIM registration",
                ));
            }
        }
        Ok(Self(registrations))
    }
    fn key(tenant: &str, integration: &str) -> String {
        format!("{tenant}/{integration}")
    }

    pub(crate) fn is_registered(&self, integration: &Integration) -> bool {
        self.0
            .get(&Self::key(&integration.tenant, &integration.integration_id))
            .is_some_and(|c| {
                !c.token.is_empty()
                    && c.cluster == integration.cluster
                    && c.org_id == integration.org_id
                    && c.org_origin == integration.org_origin
                    && c.workforce_app_id == integration.workforce_app_id
                    && c.immutable_id_attribute == "externalId"
            })
    }

    fn is_enabled(&self, integration: &Integration) -> bool {
        self.is_registered(integration)
            && integration.enabled
            && integration.lifecycle == okta::Lifecycle::Active
            && integration.source == okta::IntegrationSource::Managed
            && integration.active_revision.is_some()
            && matches!(
                integration.mode,
                IntegrationMode::ReadOnly | IntegrationMode::Managed
            )
    }

    fn authenticate<'a>(
        &'a self,
        headers: &HeaderMap,
        tenant: &str,
        id: &str,
        legacy: Option<&str>,
    ) -> Result<&'a ScimCredential, ScimError> {
        let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
        let presented = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, token)| {
                scheme.eq_ignore_ascii_case("Bearer")
                    && !token.is_empty()
                    && values.next().is_none()
            })
            .map(|(_, token)| token)
            .ok_or_else(|| Error::unauthenticated("scoped SCIM credential required"))?;
        if legacy.is_some_and(|token| ct_eq(token.as_bytes(), presented.as_bytes())) {
            return Err(ScimError::from(Error::unauthenticated(
                "global SCIM credential is not valid for workforce apps",
            )));
        }
        if tenant.contains('/') || id.contains('/') {
            return Err(Error::unauthenticated("invalid SCIM scope").into());
        }
        let credential = self
            .0
            .get(&Self::key(tenant, id))
            .ok_or_else(|| Error::unauthenticated("credential is outside tenant scope"))?;
        let current = ct_eq(credential.token.as_bytes(), presented.as_bytes());
        let retiring = credential
            .previous_token
            .as_ref()
            .is_some_and(|t| ct_eq(t.as_bytes(), presented.as_bytes()));
        if !(current | retiring) {
            return Err(ScimError::from(Error::unauthenticated(
                "credential is outside tenant scope",
            )));
        }
        Ok(credential)
    }
}

#[derive(Default, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimQuery {
    pub filter: Option<String>,
    pub start_index: Option<i64>,
    pub count: Option<i64>,
}
#[derive(Debug, Deserialize)]
pub struct UserInput {
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "externalId")]
    pub external_id: String,
    #[serde(default)]
    pub active: Option<bool>,
}
#[derive(Debug, Serialize)]
pub struct UserResource {
    pub schemas: [&'static str; 1],
    pub id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "externalId")]
    pub external_id: String,
    pub active: bool,
}
#[derive(Clone)]
pub(super) struct Authorized(Integration, String, Condition);

async fn authorize(
    state: &AuthState,
    headers: &HeaderMap,
    tenant: &str,
    id: &str,
) -> Result<Authorized, ScimError> {
    state
        .scim_credentials
        .authenticate(headers, tenant, id, state.scim_token.as_deref())?;
    let (integration, enrollment) =
        okta::accepted_snapshot(&state.backend, &state.audit, &state.cluster, tenant, id)
            .await?
            .ok_or_else(|| Error::not_found("workforce integration not found"))?;
    if !state.scim_credentials.is_enabled(&integration) {
        return Err(ScimError::from(Error::access_denied(
            "workforce SCIM app is not enabled",
        )));
    }
    Ok(Authorized(
        integration,
        format!("scim:{tenant}/{id}"),
        enrollment,
    ))
}

fn resource(s: ExternalSubject) -> UserResource {
    UserResource {
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        id: resource_id(&s.upstream_id),
        user_name: s.login_alias.unwrap_or(s.subject),
        external_id: s.upstream_id,
        active: s.disposition == SubjectDisposition::Active,
    }
}
fn resource_id(upstream: &str) -> String {
    format!("u-{}", hex::encode(upstream.as_bytes()))
}
fn valid_upstream(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && id != "." && id != ".." && !id.contains('/')
}
fn upstream_id(id: &str) -> Result<String, ScimError> {
    let encoded = id
        .strip_prefix("u-")
        .ok_or_else(|| Error::not_found("SCIM user not found"))?;
    let missing = || Error::not_found("SCIM user not found");
    if encoded.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(missing().into());
    }
    let bytes = hex::decode(encoded).map_err(|_| missing())?;
    let uid = String::from_utf8(bytes).map_err(|_| missing())?;
    if !valid_upstream(&uid) {
        return Err(missing().into());
    }
    Ok(uid)
}

pub async fn create_user(
    State(state): State<Arc<AuthState>>,
    Extension(Authorized(integration, actor, enrollment)): Extension<Authorized>,
    Path((tenant, id)): Path<(String, String)>,
    Json(input): Json<UserInput>,
) -> Result<impl IntoResponse, ScimError> {
    if tenant != integration.tenant
        || id != integration.integration_id
        || !valid_upstream(&input.external_id)
        || input.user_name.trim().is_empty()
    {
        return Err(Error::bad_parameter("externalId and userName are required").into());
    }
    let op = format!("scim:create:{}", pw_adminops::random_token()?);
    let subjects =
        pw_adminops::okta::identity::SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let (existing, absent) = subjects
        .snapshot(&state.cluster, &tenant, &id, &input.external_id)
        .await?;
    if existing.is_some() {
        return Err(Error::already_exists("SCIM user already exists").into());
    }
    let subject = subjects
        .observe_fenced(pw_adminops::okta::identity::Observation {
            target: pw_adminops::okta::identity::SubjectTarget {
                cluster: &state.cluster, tenant: &tenant, integration: &id, upstream_id: &input.external_id,
            },
            login_alias: Some(input.user_name.trim().to_string()),
            active: input.active.unwrap_or(true), requester_eligible: None,
            actor: &actor, operation_id: &op, caller_checks: vec![enrollment, absent],
        })
        .await?;
    let rid = resource_id(&subject.upstream_id);
    let location = format!("/scim/v2/okta/{tenant}/{id}/Users/{rid}");
    Ok((
        StatusCode::CREATED,
        [(LOCATION, location)],
        Json(resource(subject)),
    ))
}

pub async fn list_users(
    State(state): State<Arc<AuthState>>,
    Extension(Authorized(integration, _, enrollment)): Extension<Authorized>,
    Path((tenant, id)): Path<(String, String)>,
    Query(query): Query<ScimQuery>,
) -> Result<Json<ListResponse>, ScimError> {
    let subjects =
        pw_adminops::okta::identity::SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let filter = query
        .filter
        .as_deref()
        .map(|f| equality(f, &["userName", "externalId", "id"]))
        .transpose()?;
    let mut values = match filter {
        Some((1, external)) if valid_upstream(&external) => subjects
            .get(&state.cluster, &tenant, &id, &external)
            .await?
            .into_iter()
            .collect(),
        Some((2, rid)) => match upstream_id(&rid) {
            Ok(uid) => subjects
                .get(&state.cluster, &tenant, &id, &uid)
                .await?
                .into_iter()
                .collect(),
            _ => Vec::new(),
        },
        Some((0, alias)) => {
            let alias = pw_adminops::okta::identity::SubjectStore::canonical_alias(&alias);
            let mut rows = subjects.list(&state.cluster, &tenant, &id).await?;
            rows.retain(|r| {
                pw_adminops::okta::identity::SubjectStore::canonical_alias(
                    r.login_alias.as_deref().unwrap_or(&r.subject),
                ) == alias
            });
            rows
        }
        Some(_) => Vec::new(),
        None => subjects.list(&state.cluster, &tenant, &id).await?,
    };
    values.retain(|s| s.integration_generation == integration.generation);
    state.backend.watermark(&[enrollment]).await?;
    Ok(protocol::page(values, &query, resource))
}

pub async fn get_user(
    State(state): State<Arc<AuthState>>,
    Extension(Authorized(integration, _, enrollment)): Extension<Authorized>,
    Path((tenant, id, user_id)): Path<(String, String, String)>,
) -> Result<Json<UserResource>, ScimError> {
    let subjects =
        pw_adminops::okta::identity::SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let (subject, fence) = subjects
        .snapshot(&state.cluster, &tenant, &id, &upstream_id(&user_id)?)
        .await?;
    let subject = subject.ok_or_else(|| Error::not_found("SCIM user not found"))?;
    if subject.integration_generation != integration.generation {
        return Err(Error::not_found("SCIM user not found").into());
    }
    state.backend.watermark(&[enrollment, fence]).await?;
    Ok(Json(resource(subject)))
}

pub async fn replace_user(
    State(state): State<Arc<AuthState>>,
    Extension(Authorized(integration, actor, enrollment)): Extension<Authorized>,
    Path((tenant, id, user_id)): Path<(String, String, String)>,
    Json(input): Json<UserInput>,
) -> Result<Json<UserResource>, ScimError> {
    let upstream = upstream_id(&user_id)?;
    if input.external_id != upstream || input.user_name.trim().is_empty() {
        return Err(Error::bad_parameter("userName required; externalId is immutable").into());
    }
    let subjects =
        pw_adminops::okta::identity::SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let (current, fence) = subjects
        .snapshot(&state.cluster, &tenant, &id, &upstream)
        .await?;
    let current = current.ok_or_else(|| Error::not_found("SCIM user not found"))?;
    if current.integration_generation != integration.generation {
        return Err(Error::not_found("SCIM user not found").into());
    }
    let active = input
        .active
        .unwrap_or(current.disposition == SubjectDisposition::Active);
    if active && current.disposition != SubjectDisposition::Active {
        return Err(Error::access_denied("denied user requires authorized recovery").into());
    }
    let op = format!("scim:replace:{}", pw_adminops::random_token()?);
    let subject = subjects
        .observe_fenced(pw_adminops::okta::identity::Observation {
            target: pw_adminops::okta::identity::SubjectTarget {
                cluster: &state.cluster, tenant: &tenant, integration: &id, upstream_id: &upstream,
            },
            login_alias: Some(input.user_name.trim().to_string()),
            active, requester_eligible: None, actor: &actor, operation_id: &op,
            caller_checks: vec![enrollment, fence],
        })
        .await?;
    Ok(Json(resource(subject)))
}

#[derive(Debug, Deserialize)]
pub(crate) struct PatchInput {
    #[serde(rename = "Operations")]
    pub operations: Vec<PatchOperation>,
}
#[derive(Debug, Deserialize)]
pub(crate) struct PatchOperation {
    pub op: String,
    pub path: Option<String>,
    pub value: Option<serde_json::Value>,
}

pub async fn patch_user(
    State(state): State<Arc<AuthState>>,
    Extension(Authorized(integration, actor, enrollment)): Extension<Authorized>,
    Path((tenant, id, user_id)): Path<(String, String, String)>,
    Json(input): Json<PatchInput>,
) -> Result<Json<UserResource>, ScimError> {
    let upstream = upstream_id(&user_id)?;
    let subjects =
        pw_adminops::okta::identity::SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let (current, fence) = subjects
        .snapshot(&state.cluster, &tenant, &id, &upstream)
        .await?;
    let current = current.ok_or_else(|| Error::not_found("SCIM user not found"))?;
    if current.integration_generation != integration.generation {
        return Err(Error::not_found("SCIM user not found").into());
    }
    if input.operations.is_empty() {
        return Err(Error::bad_parameter("expected a SCIM operation").into());
    }
    let mut active = current.disposition == SubjectDisposition::Active;
    let mut alias = current.login_alias.clone();
    let mut update = |field: &str, value: serde_json::Value| -> Result<(), ScimError> {
        if field.eq_ignore_ascii_case("active") {
            active = value
                .as_bool()
                .ok_or_else(|| Error::bad_parameter("active must be boolean"))?;
        } else if field.eq_ignore_ascii_case("userName") {
            alias = Some(
                value
                    .as_str()
                    .ok_or_else(|| Error::bad_parameter("userName must be string"))?
                    .trim()
                    .to_owned(),
            );
        } else if !field.eq_ignore_ascii_case("externalId") || value.as_str() != Some(&upstream) {
            return Err(Error::bad_parameter("unsupported or immutable SCIM attribute").into());
        }
        Ok(())
    };
    for operation in input.operations {
        if !operation.op.eq_ignore_ascii_case("replace")
            && !operation.op.eq_ignore_ascii_case("add")
        {
            return Err(Error::bad_parameter("unsupported user operation").into());
        }
        let value = operation
            .value
            .ok_or_else(|| Error::bad_parameter("value required"))?;
        if let Some(path) = operation.path {
            update(&path, value)?;
        } else if let serde_json::Value::Object(fields) = value {
            if fields.is_empty() {
                return Err(Error::bad_parameter("attributes required").into());
            }
            for (k, v) in fields {
                update(&k, v)?;
            }
        } else {
            return Err(Error::bad_parameter("expected an object").into());
        }
    }
    if alias.as_deref().is_some_and(|value| value.is_empty()) {
        return Err(Error::bad_parameter("userName must not be empty").into());
    }
    if active && current.disposition != SubjectDisposition::Active {
        return Err(Error::access_denied("denied user requires authorized recovery").into());
    }
    let op = format!("scim:patch:{}", pw_adminops::random_token()?);
    let subject = subjects
        .observe_fenced(pw_adminops::okta::identity::Observation {
            target: pw_adminops::okta::identity::SubjectTarget {
                cluster: &state.cluster, tenant: &tenant, integration: &id, upstream_id: &upstream,
            },
            login_alias: alias, active, requester_eligible: None, actor: &actor,
            operation_id: &op, caller_checks: vec![enrollment, fence],
        })
        .await?;
    Ok(Json(resource(subject)))
}

pub async fn delete_user(
    State(state): State<Arc<AuthState>>,
    Extension(Authorized(integration, actor, enrollment)): Extension<Authorized>,
    Path((tenant, id, user_id)): Path<(String, String, String)>,
) -> Result<StatusCode, ScimError> {
    let upstream = upstream_id(&user_id)?;
    let subjects =
        pw_adminops::okta::identity::SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let (current, fence) = subjects
        .snapshot(&state.cluster, &tenant, &id, &upstream)
        .await?;
    let current = current.ok_or_else(|| Error::not_found("SCIM user not found"))?;
    if current.integration_generation != integration.generation {
        return Err(Error::not_found("SCIM user not found").into());
    }
    let op = format!("scim:delete:{}", pw_adminops::random_token()?);
    subjects
        .observe_fenced(pw_adminops::okta::identity::Observation {
            target: pw_adminops::okta::identity::SubjectTarget {
                cluster: &state.cluster, tenant: &tenant, integration: &id, upstream_id: &upstream,
            },
            login_alias: None, active: false, requester_eligible: None, actor: &actor,
            operation_id: &op, caller_checks: vec![enrollment, fence],
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

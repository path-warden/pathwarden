//! Inbound group membership is app metadata, never an access grant. Resolve
//! additions against the same accepted user and enrollment generation as Users.
use super::{equality, upstream_id, Authorized, ListResponse, PatchInput, ScimError, ScimQuery};
use crate::AuthState;
use axum::{
    extract::{Path, Query, State},
    response::IntoResponse,
    Extension, Json,
};
use http::{header, StatusCode};
use pw_adminops::okta::identity::{SubjectDisposition, SubjectStore};
use pw_backend::Condition;
use pw_errs::Error;
use pw_scim::workforce_groups::{GroupAuthority, WorkforceGroup, WorkforceGroupStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GroupInput {
    display_name: String,
    external_id: Option<String>,
    #[serde(default)]
    members: Vec<Member>,
}
#[derive(Deserialize, Serialize)]
struct Member {
    value: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GroupResource {
    schemas: [&'static str; 1],
    id: String,
    display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    members: Vec<Member>,
}
impl From<WorkforceGroup> for GroupResource {
    fn from(g: WorkforceGroup) -> Self {
        Self {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            id: g.id,
            display_name: g.display_name,
            external_id: g.external_id,
            members: g
                .members
                .into_iter()
                .map(|value| Member { value, kind: None })
                .collect(),
        }
    }
}

fn store(s: &AuthState, a: &Authorized) -> Result<WorkforceGroupStore, ScimError> {
    Ok(WorkforceGroupStore::new(
        s.backend.clone(),
        s.audit.clone(),
        &a.0.cluster,
        &a.0.tenant,
        &a.0.integration_id,
        a.0.generation,
    )?)
}
async fn existing(store: &WorkforceGroupStore, id: &str) -> Result<GroupAuthority, ScimError> {
    store
        .get(id)
        .await?
        .ok_or_else(|| Error::not_found("group not found").into())
}
fn invalid() -> Error {
    Error::bad_parameter("invalid group attribute or patch operation")
}
fn check_name(value: &str) -> Result<(), ScimError> {
    if value.trim().is_empty() {
        return Err(invalid().into());
    }
    Ok(())
}
fn set_external(group: &mut WorkforceGroup, new: String) -> Result<(), ScimError> {
    if new.trim().is_empty() || group.external_id.as_ref().is_some_and(|old| old != &new) {
        return Err(invalid().into());
    }
    group.external_id = Some(new);
    Ok(())
}
fn member_ids(members: Vec<Member>) -> Result<BTreeSet<String>, ScimError> {
    members
        .into_iter()
        .map(|m| {
            if m.kind
                .as_deref()
                .is_some_and(|s| !s.eq_ignore_ascii_case("User"))
            {
                return Err(invalid().into());
            }
            // Reject alternate encodings that would allow duplicate membership.
            let user = upstream_id(&m.value)?;
            if m.value != super::resource_id(&user) {
                return Err(invalid().into());
            }
            Ok(m.value)
        })
        .collect()
}
async fn fence_additions(
    s: &AuthState,
    a: &Authorized,
    old: &[String],
    new: &[String],
    checks: &mut Vec<Condition>,
) -> Result<(), ScimError> {
    let subjects = SubjectStore::new(s.backend.clone(), s.audit.clone())?;
    // Persisted member IDs are sorted. Inactive users can still be removed;
    // unrelated edits don't re-authorize existing memberships.
    for id in new.iter().filter(|id| old.binary_search(id).is_err()) {
        let (record, fence) = subjects
            .snapshot(
                &a.0.cluster,
                &a.0.tenant,
                &a.0.integration_id,
                &upstream_id(id)?,
            )
            .await?;
        let user = record
            .filter(|u| u.integration_generation == a.0.generation)
            .ok_or_else(|| Error::not_found("unknown member"))?;
        if user.disposition != SubjectDisposition::Active {
            return Err(Error::access_denied("inactive member").into());
        }
        checks.push(fence);
    }
    Ok(())
}

pub(super) async fn create(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Json(input): Json<GroupInput>,
) -> Result<impl IntoResponse, ScimError> {
    check_name(&input.display_name)?;
    let mut group = WorkforceGroup {
        id: format!("g-{}", pw_adminops::random_token()?),
        display_name: input.display_name,
        external_id: None,
        members: member_ids(input.members)?.into_iter().collect(),
    };
    if let Some(value) = input.external_id {
        set_external(&mut group, value)?;
    }
    let mut checks = vec![a.2.clone()];
    fence_additions(&s, &a, &[], &group.members, &mut checks).await?;
    let group = store(&s, &a)?
        .create(group, &a.1, &pw_adminops::random_token()?, checks)
        .await?;
    let location = format!(
        "/scim/v2/okta/{}/{}/Groups/{}",
        a.0.tenant, a.0.integration_id, group.id
    );
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Json(GroupResource::from(group)),
    ))
}
pub(super) async fn get(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
) -> Result<Json<GroupResource>, ScimError> {
    let row = existing(&store(&s, &a)?, &id).await?;
    s.backend.watermark(&[a.2, row.check]).await?;
    Ok(Json(row.group.into()))
}
pub(super) async fn list(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Query(q): Query<ScimQuery>,
) -> Result<Json<ListResponse<GroupResource>>, ScimError> {
    let filter = q
        .filter
        .as_deref()
        .map(|f| equality(f, &["displayName", "externalId", "id"]))
        .transpose()?
        .map(|(i, v)| (i, if i == 0 { v.to_lowercase() } else { v }));
    let rows = store(&s, &a)?.list().await?;
    let values = rows
        .into_iter()
        .map(|r| r.group)
        .filter(|g| match &filter {
            None => true,
            Some((0, v)) => g.display_name.to_lowercase() == *v,
            Some((1, v)) => g.external_id.as_ref() == Some(v),
            Some((_, v)) => g.id == *v,
        })
        .collect();
    s.backend.watermark(&[a.2]).await?;
    Ok(super::protocol::page(values, &q, GroupResource::from))
}
pub(super) async fn replace(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
    Json(input): Json<GroupInput>,
) -> Result<Json<GroupResource>, ScimError> {
    check_name(&input.display_name)?;
    let db = store(&s, &a)?;
    let GroupAuthority { mut group, check } = existing(&db, &id).await?;
    group.display_name = input.display_name;
    if let Some(value) = input.external_id {
        set_external(&mut group, value)?;
    }
    let mut checks = vec![a.2.clone(), check];
    let desired = member_ids(input.members)?.into_iter().collect::<Vec<_>>();
    fence_additions(&s, &a, &group.members, &desired, &mut checks).await?;
    group.members = desired;
    Ok(Json(
        db.replace(group, &a.1, &pw_adminops::random_token()?, checks)
            .await?
            .into(),
    ))
}

// Interpret all operations in order before committing. Never partially apply
// a valid rename ahead of a failed member operation.
fn apply(
    group: &mut WorkforceGroup,
    members: &mut BTreeSet<String>,
    op: &str,
    path: &str,
    value: Option<Value>,
) -> Result<(), ScimError> {
    if path.eq_ignore_ascii_case("displayName") || path.eq_ignore_ascii_case("externalId") {
        let Some(Value::String(v)) = value else {
            return Err(invalid().into());
        };
        if op == "remove" {
            return Err(invalid().into());
        }
        if path.eq_ignore_ascii_case("externalId") {
            return set_external(group, v);
        }
        check_name(&v)?;
        group.display_name = v;
    } else if path.eq_ignore_ascii_case("members") {
        if op == "remove" && value.is_none() {
            members.clear();
            return Ok(());
        }
        let inputs = serde_json::from_value(value.ok_or_else(invalid)?).map_err(|_| invalid())?;
        let ids = member_ids(inputs)?;
        match op {
            "replace" => *members = ids,
            "add" => members.extend(ids),
            _ => members.retain(|m| !ids.contains(m)),
        }
    } else if let Some((attr, condition)) = path.split_once('[') {
        if op != "remove" || !attr.eq_ignore_ascii_case("members") {
            return Err(invalid().into());
        }
        let (_, id) = equality(condition.strip_suffix(']').ok_or_else(invalid)?, &["value"])?;
        members.remove(&id);
    } else {
        return Err(invalid().into());
    }
    Ok(())
}
pub(super) async fn patch(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
    Json(input): Json<PatchInput>,
) -> Result<Json<GroupResource>, ScimError> {
    if input.operations.is_empty() {
        return Err(invalid().into());
    }
    let db = store(&s, &a)?;
    let GroupAuthority { mut group, check } = existing(&db, &id).await?;
    let old = std::mem::take(&mut group.members);
    let mut desired = old.iter().cloned().collect();
    for operation in input.operations {
        let op = operation.op.to_ascii_lowercase();
        if !matches!(op.as_str(), "add" | "replace" | "remove") {
            return Err(invalid().into());
        }
        if let Some(path) = operation.path {
            apply(&mut group, &mut desired, &op, &path, operation.value)?;
        } else {
            let Some(Value::Object(fields)) = operation.value else {
                return Err(invalid().into());
            };
            if op == "remove" || fields.is_empty() {
                return Err(invalid().into());
            }
            for (k, v) in fields {
                apply(&mut group, &mut desired, &op, &k, Some(v))?;
            }
        }
    }
    group.members = desired.into_iter().collect();
    let mut checks = vec![a.2.clone(), check];
    fence_additions(&s, &a, &old, &group.members, &mut checks).await?;
    Ok(Json(
        db.replace(group, &a.1, &pw_adminops::random_token()?, checks)
            .await?
            .into(),
    ))
}
pub(super) async fn delete(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
) -> Result<StatusCode, ScimError> {
    store(&s, &a)?
        .delete(&id, &a.1, &pw_adminops::random_token()?, vec![a.2])
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

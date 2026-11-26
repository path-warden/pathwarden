use super::*;
use crate::scim::{
    discovery::{CONFIG, SCHEMAS, TYPES},
    protocol::{equality, page},
    ScimError, ScimQuery,
};
use axum::{
    extract::{Form, OriginalUri, Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension, Json,
};
use base64::Engine;
use pw_adminops::workforce::{Change, Group, Snapshot, User};
use serde_json::{json, Value};
#[derive(Deserialize)]
pub(super) struct Grant {
    grant_type: String,
    scope: Option<String>,
}
pub(super) async fn token(
    State(s): State<Arc<crate::AuthState>>,
    Path((t, i)): Path<(String, String)>,
    h: HeaderMap,
    Form(f): Form<Grant>,
) -> Response {
    let grant = async {
        if f.grant_type != "client_credentials" {
            return Err(Error::bad_parameter("unsupported_grant_type"));
        }
        let raw = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic "))
            .ok_or_else(|| Error::unauthenticated("invalid_client"))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|_| Error::unauthenticated("invalid_client"))?;
        let (client, secret) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.split_once(':'))
            .ok_or_else(|| Error::unauthenticated("invalid_client"))?;
        issue(&s, &t, &i, client, secret, f.scope.as_deref()).await
    }
    .await;
    let mut resp = match grant {
        Ok((token, scope)) => {
            Json(json!({"access_token":token,"token_type":"Bearer","expires_in":300,"scope":scope}))
                .into_response()
        }
        Err(Error::BadParameter(code)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error":code}))).into_response()
        }
        Err(Error::Unauthenticated(_) | Error::AccessDenied(_)) => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"workforce\"")],
            Json(json!({"error":"invalid_client"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"temporarily_unavailable"})),
        )
            .into_response(),
    };
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}
#[derive(Clone)]
pub(super) struct Context {
    scope: Scope,
    kind: String,
    id: Option<String>,
}
pub(super) async fn admission(
    State(s): State<Arc<crate::AuthState>>,
    Path(p): Path<BTreeMap<String, String>>,
    OriginalUri(uri): OriginalUri,
    mut req: Request,
    next: Next,
) -> std::result::Result<Response, ScimError> {
    let t = p.get("tenant").ok_or_else(invalid)?;
    let i = p.get("integration").ok_or_else(invalid)?;
    let raw = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::unauthenticated("missing bearer"))?;
    authorize(
        &s,
        t,
        i,
        raw,
        *req.method() != Method::GET && *req.method() != Method::HEAD,
    )
    .await?;
    let kind = uri
        .path()
        .rsplit_once("/scim/v2/")
        .and_then(|(_, tail)| tail.split('/').next())
        .ok_or_else(invalid)?;
    req.extensions_mut().insert(Context {
        scope: Scope {
            cluster: s.cluster.clone(),
            tenant: t.clone(),
            integration: i.clone(),
        },
        kind: kind.into(),
        id: p.get("id").cloned(),
    });
    Ok(next.run(req).await)
}
fn invalid() -> Error {
    Error::bad_parameter("invalid SCIM resource")
}
fn missing() -> Error {
    Error::not_found("no resource in this integration")
}
impl Context {
    fn user(&self) -> bool {
        self.kind == "Users"
    }
    async fn load(&self, s: &crate::AuthState) -> Result<(Store, Snapshot)> {
        let store = Store::new(s.backend.clone(), s.audit.clone());
        let snap = store.snapshot(&self.scope).await?;
        if !snap.enabled {
            return Err(Error::access_denied("workforce disconnected"));
        }
        Ok((store, snap))
    }
    fn item(&self, s: &Snapshot, id: &str) -> Result<Value> {
        if self.user() {
            s.users.get(id).map(user_doc)
        } else {
            s.groups.get(id).map(group_doc)
        }
        .ok_or_else(missing)
    }
}
fn user_doc(u: &User) -> Value {
    json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":u.id,"externalId":u.external_id,"userName":u.user_name,"active":u.active})
}
fn group_doc(g: &Group) -> Value {
    let mut v = json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":g.id,"displayName":g.display_name,"members":g.members.iter().map(|id|json!({"value":id})).collect::<Vec<_>>()});
    if let Some(external) = &g.external_id {
        v["externalId"] = json!(external);
    }
    v
}
pub(super) async fn discovery(
    Extension(c): Extension<Context>,
    Query(q): Query<ScimQuery>,
) -> std::result::Result<Response, ScimError> {
    if q.filter.is_some() {
        return Err(ScimError::DiscoveryFilter);
    }
    if c.kind == "ServiceProviderConfig" {
        let mut cfg = CONFIG.clone();
        cfg["etag"]["supported"] = json!(true);
        return Ok(Json(cfg).into_response());
    }
    let docs = if c.kind == "Schemas" {
        &*SCHEMAS
    } else {
        &*TYPES
    };
    if let Some(id) = c.id {
        return Ok(Json(docs.iter().find(|v| v["id"] == id).ok_or_else(missing)?).into_response());
    }
    Ok(page(docs.iter().collect(), &q, |v| v).into_response())
}
pub(super) async fn list(
    State(s): State<Arc<crate::AuthState>>,
    Extension(c): Extension<Context>,
    Query(q): Query<ScimQuery>,
) -> std::result::Result<Response, ScimError> {
    let (_, snap) = c.load(&s).await?;
    let names = [
        "id",
        "externalId",
        if c.user() { "userName" } else { "displayName" },
    ];
    let filter = q
        .filter
        .as_deref()
        .map(|f| equality(f, &names))
        .transpose()?;
    let include = |id: &str, external: Option<&str>, label: &str| {
        filter.as_ref().is_none_or(|(idx, v)| match idx {
            0 => id == v,
            1 => external == Some(v.as_str()),
            _ => label.eq_ignore_ascii_case(v),
        })
    };
    let result = if c.user() {
        page(
            snap.users
                .values()
                .filter(|u| include(&u.id, Some(&u.external_id), &u.user_name))
                .collect(),
            &q,
            user_doc,
        )
    } else {
        page(
            snap.groups
                .values()
                .filter(|g| include(&g.id, g.external_id.as_deref(), &g.display_name))
                .collect(),
            &q,
            group_doc,
        )
    };
    Ok(result.into_response())
}
fn version(rev: u64) -> String {
    format!("W/\"{rev}\"")
}
fn response(c: &Context, s: &Snapshot, id: &str, status: StatusCode) -> Result<Response> {
    let mut v = c.item(s, id)?;
    let tag = version(s.revision);
    v["meta"] = json!({"resourceType":if c.user(){"User"}else{"Group"},"version":tag});
    Ok((status, [(header::ETAG, tag)], Json(v)).into_response())
}
pub(super) async fn get(
    State(s): State<Arc<crate::AuthState>>,
    Extension(c): Extension<Context>,
) -> std::result::Result<Response, ScimError> {
    let (_, snap) = c.load(&s).await?;
    Ok(response(
        &c,
        &snap,
        c.id.as_deref().ok_or_else(missing)?,
        StatusCode::OK,
    )?)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(invalid)
}
fn members(v: &Value) -> Result<Vec<String>> {
    v.as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|m| text(m, "value").map(str::to_owned))
        .collect()
}
fn convert(c: &Context, id: &str, v: &Value, old: Option<&Value>) -> Result<Change> {
    if v.get("id").is_some_and(|i| i != id) {
        return Err(invalid());
    }
    if c.user() {
        Ok(Change::PutUser(User {
            id: id.into(),
            external_id: text(v, "externalId")?.into(),
            user_name: text(v, "userName")?.into(),
            active: v
                .get("active")
                .map(|v| v.as_bool().ok_or_else(invalid))
                .transpose()?
                .unwrap_or(true),
        }))
    } else {
        let ext = v
            .get("externalId")
            .map(|v| v.as_str().ok_or_else(invalid))
            .transpose()?;
        let prev = old.and_then(|v| v["externalId"].as_str());
        if prev.is_some() && ext.is_some() && ext != prev {
            return Err(invalid());
        }
        Ok(Change::PutGroup(Group {
            id: id.into(),
            external_id: ext.or(prev).map(str::to_owned),
            display_name: text(v, "displayName")?.into(),
            members: v
                .get("members")
                .map(members)
                .transpose()?
                .unwrap_or_default(),
        }))
    }
}
fn apply(c: &Context, v: &mut Value, patch: &Value) -> Result<()> {
    let ops = patch
        .get("Operations")
        .or_else(|| patch.get("operations"))
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?;
    for op in ops {
        let verb = text(op, "op")?.to_ascii_lowercase();
        let path = text(op, "path")?;
        let value = &op["value"];
        match (c.user(), verb.as_str(), path) {
            (true, "replace" | "add", "active" | "userName")
            | (false, "replace" | "add", "displayName") => v[path] = value.clone(),
            (false, "replace", "members") => {
                members(value)?;
                v[path] = value.clone();
            }
            (false, "add", "members") => {
                members(value)?;
                v[path]
                    .as_array_mut()
                    .ok_or_else(invalid)?
                    .extend(value.as_array().ok_or_else(invalid)?.iter().cloned());
            }
            (false, "remove", "members") => v[path] = json!([]),
            (false, "remove", p) if p.starts_with("members[") && p.ends_with(']') => {
                let (_, id) = equality(&p[8..p.len() - 1], &["value"]).map_err(|_| invalid())?;
                v["members"]
                    .as_array_mut()
                    .ok_or_else(invalid)?
                    .retain(|m| m["value"] != id);
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}
enum Edit {
    Create(Value),
    Put(Value),
    Patch(Value),
    Delete,
}
async fn modify(
    s: &crate::AuthState,
    c: Context,
    h: HeaderMap,
    edit: Edit,
) -> std::result::Result<Response, ScimError> {
    let (store, snap) = c.load(s).await?;
    let tag = h.get(header::IF_MATCH);
    let precondition = || {
        (StatusCode::PRECONDITION_FAILED,Json(json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"412","detail":"Resource version changed"}))).into_response()
    };
    if tag.is_some_and(|t| t.to_str().ok() != Some(&version(snap.revision)) && t != "*") {
        return Ok(precondition());
    }
    let id = match &edit {
        Edit::Create(_) => pw_adminops::random_token()?,
        _ => c.id.clone().ok_or_else(missing)?,
    };
    let creating = matches!(edit, Edit::Create(_));
    let deleting = matches!(edit, Edit::Delete);
    let old = if creating {
        None
    } else {
        Some(c.item(&snap, &id)?)
    };
    let change = match edit {
        Edit::Delete => {
            if c.user() {
                Change::DeleteUser(id.clone())
            } else {
                Change::DeleteGroup(id.clone())
            }
        }
        Edit::Create(v) | Edit::Put(v) => convert(&c, &id, &v, old.as_ref())?,
        Edit::Patch(p) => {
            let mut v = old.ok_or_else(missing)?;
            apply(&c, &mut v, &p)?;
            convert(&c, &id, &v, None)?
        }
    };
    let after = match store
        .change(&c.scope, snap.revision, change, "scim-client")
        .await
    {
        Err(Error::AlreadyExists(_)) if !creating && tag.is_some() => return Ok(precondition()),
        other => other?,
    };
    if deleting {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    Ok(response(
        &c,
        &after,
        &id,
        if creating {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
    )?)
}
macro_rules! mutation {
    ($name:ident,$op:ident) => {
        pub(super) async fn $name(
            State(s): State<Arc<crate::AuthState>>,
            Extension(c): Extension<Context>,
            h: HeaderMap,
            Json(v): Json<Value>,
        ) -> std::result::Result<Response, ScimError> {
            modify(&s, c, h, Edit::$op(v)).await
        }
    };
}
mutation!(create, Create);
mutation!(replace, Put);
mutation!(patch, Patch);
pub(super) async fn delete(
    State(s): State<Arc<crate::AuthState>>,
    Extension(c): Extension<Context>,
    h: HeaderMap,
) -> std::result::Result<Response, ScimError> {
    modify(&s, c, h, Edit::Delete).await
}

//! Advertise only provisioned attributes. No role, entitlement, or nested-group schema.
use super::*;
use axum::Extension;
use serde_json::{json, Value};
use std::sync::LazyLock;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
const TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";

pub(crate) static CONFIG: LazyLock<Value> = LazyLock::new(|| {
    json!({
        "schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch":{"supported":true}, "bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},
        "filter":{"supported":true,"maxResults":protocol::MAX_RESULTS}, "changePassword":{"supported":false},
        "sort":{"supported":false},"etag":{"supported":false},
        "authenticationSchemes":[{"type":"oauthbearertoken","name":"Bearer token","description":"App-scoped bearer credential","specUri":"https://www.rfc-editor.org/rfc/rfc6750","primary":true}],
        "meta":{"resourceType":"ServiceProviderConfig"}
    })
});
pub(crate) static TYPES: LazyLock<[Value; 2]> = LazyLock::new(|| {
    [
        json!({"schemas":[TYPE],"id":"User","name":"User","endpoint":"/Users","schema":USER,"meta":{"resourceType":"ResourceType"}}),
        json!({"schemas":[TYPE],"id":"Group","name":"Group","endpoint":"/Groups","schema":GROUP,"meta":{"resourceType":"ResourceType"}}),
    ]
});
fn attribute(
    name: &str,
    ty: &str,
    required: bool,
    case_exact: bool,
    mutability: &str,
    uniqueness: &str,
) -> Value {
    json!({"name":name,"type":ty,"multiValued":false,"required":required,"caseExact":case_exact,"mutability":mutability,"returned":"default","uniqueness":uniqueness})
}
pub(crate) static SCHEMAS: LazyLock<[Value; 2]> = LazyLock::new(|| {
    let mut members = attribute("members", "complex", false, false, "readWrite", "none");
    members["multiValued"] = json!(true);
    members["subAttributes"] = json!([attribute(
        "value",
        "string",
        true,
        true,
        "immutable",
        "none"
    )]);
    [
        json!({"schemas":[SCHEMA],"id":USER,"name":"User","description":"Enrolled workforce user","attributes":[
        attribute("userName","string",true,false,"readWrite","server"),attribute("externalId","string",true,true,"immutable","server"),attribute("active","boolean",false,false,"readWrite","none")],"meta":{"resourceType":"Schema"}}),
        json!({"schemas":[SCHEMA],"id":GROUP,"name":"Group","description":"App-scoped provisioning group; membership does not grant access","attributes":[
        attribute("displayName","string",true,false,"readWrite","server"),attribute("externalId","string",false,true,"immutable","server"),members],"meta":{"resourceType":"Schema"}}),
    ]
});

async fn check(state: &AuthState, scope: Authorized) -> Result<(), ScimError> {
    state.backend.watermark(&[scope.2]).await?;
    Ok(())
}
pub(super) async fn config(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
) -> Result<Json<&'static Value>, ScimError> {
    check(&s, a).await?;
    Ok(Json(&*CONFIG))
}
fn collection(
    items: &'static [Value; 2],
    q: &ScimQuery,
) -> Result<Json<ListResponse<&'static Value>>, ScimError> {
    if q.filter.is_some() {
        return Err(ScimError::DiscoveryFilter);
    }
    Ok(list_response(items.iter().collect(), q))
}
pub(super) async fn schemas(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Query(q): Query<ScimQuery>,
) -> Result<Json<ListResponse<&'static Value>>, ScimError> {
    check(&s, a).await?;
    collection(&SCHEMAS, &q)
}
pub(super) async fn types(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Query(q): Query<ScimQuery>,
) -> Result<Json<ListResponse<&'static Value>>, ScimError> {
    check(&s, a).await?;
    collection(&TYPES, &q)
}
fn lookup(items: &'static [Value; 2], id: &str) -> Result<Json<&'static Value>, ScimError> {
    items
        .iter()
        .find(|v| v["id"] == id)
        .map(Json)
        .ok_or_else(|| Error::not_found("unknown discovery resource").into())
}
pub(super) async fn schema(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
) -> Result<Json<&'static Value>, ScimError> {
    check(&s, a).await?;
    lookup(&SCHEMAS, &id)
}
pub(super) async fn resource_type(
    State(s): State<Arc<AuthState>>,
    Extension(a): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
) -> Result<Json<&'static Value>, ScimError> {
    check(&s, a).await?;
    lookup(&TYPES, &id)
}

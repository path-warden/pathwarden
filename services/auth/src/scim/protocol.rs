//! All workforce SCIM routes authenticate before deserializing a client document.
use super::*;
use axum::{
    extract::Request,
    middleware::{self, Next},
    response::Response,
    routing::{any, get, post},
    Router,
};
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};

pub(super) const MAX_RESULTS: usize = 200;
const MEDIA: &str = "application/scim+json";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListResponse<T = UserResource> {
    schemas: [&'static str; 1],
    total_results: usize,
    start_index: usize,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    resources: Vec<T>,
}

pub(super) fn list_response<T>(values: Vec<T>, q: &ScimQuery) -> Json<ListResponse<T>> {
    page(values, q, std::convert::identity)
}

pub(crate) fn page<T, R>(
    values: Vec<T>,
    q: &ScimQuery,
    project: impl Fn(T) -> R,
) -> Json<ListResponse<R>> {
    let total_results = values.len();
    let start_index = usize::try_from(q.start_index.unwrap_or(1).max(1)).unwrap_or(usize::MAX);
    let count = q.count.map_or(MAX_RESULTS, |v| {
        usize::try_from(v.max(0))
            .unwrap_or(usize::MAX)
            .min(MAX_RESULTS)
    });
    let offset = (start_index - 1).min(total_results);
    let resources: Vec<_> = values
        .into_iter()
        .skip(offset)
        .take(count)
        .map(project)
        .collect();
    Json(ListResponse {
        schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        total_results,
        start_index,
        items_per_page: resources.len(),
        resources,
    })
}

/// Only equality on advertised fields. A quoted literal may contain spaces and escapes.
pub(crate) fn equality(filter: &str, allowed: &[&str]) -> Result<(usize, String), ScimError> {
    let filter = filter.trim();
    let (field, rest) = filter
        .split_once(char::is_whitespace)
        .ok_or(ScimError::InvalidFilter)?;
    let field = allowed
        .iter()
        .position(|name| name.eq_ignore_ascii_case(field))
        .ok_or(ScimError::InvalidFilter)?;
    let (op, literal) = rest
        .trim_start()
        .split_once(char::is_whitespace)
        .ok_or(ScimError::InvalidFilter)?;
    if !op.eq_ignore_ascii_case("eq") {
        return Err(ScimError::InvalidFilter);
    }
    Ok((
        field,
        serde_json::from_str(literal.trim()).map_err(|_| ScimError::InvalidFilter)?,
    ))
}

pub(super) fn error_response(status: StatusCode, kind: Option<&str>, detail: &str) -> Response {
    #[derive(Serialize)]
    struct Problem<'a> {
        schemas: [&'static str; 1],
        status: String,
        detail: &'a str,
        #[serde(rename = "scimType", skip_serializing_if = "Option::is_none")]
        kind: Option<&'a str>,
    }
    let mut resp = (
        status,
        [(CONTENT_TYPE, MEDIA)],
        Json(Problem {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
            status: status.as_u16().to_string(),
            detail,
            kind,
        }),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(WWW_AUTHENTICATE, http::HeaderValue::from_static("Bearer"));
    }
    resp
}

async fn admit(
    State(s): State<Arc<AuthState>>,
    Path(path): Path<BTreeMap<String, String>>,
    mut request: Request,
    next: Next,
) -> Result<Response, ScimError> {
    let (Some(tenant), Some(id)) = (path.get("tenant"), path.get("integration")) else {
        return Err(Error::not_found("SCIM app not found").into());
    };
    let proof = authorize(&s, request.headers(), tenant, id).await?;
    request.extensions_mut().insert(proof);
    Ok(next.run(request).await)
}

pub(crate) async fn content(mut response: Response) -> Response {
    let status = response.status();
    // Normalize extractor, method and body-limit rejections without echoing input or
    // serialization internals back to an identity provider. Preserve Allow on 405.
    let media = response.headers().get(CONTENT_TYPE);
    if media.is_some_and(|v| v == "application/json") {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, http::HeaderValue::from_static(MEDIA));
    } else if !status.is_success() && !media.is_some_and(|v| v == MEDIA) {
        let allow = response.headers().get(ALLOW).cloned();
        let status = if status == StatusCode::UNPROCESSABLE_ENTITY {
            StatusCode::BAD_REQUEST
        } else {
            status
        };
        response = error_response(
            status,
            (status == StatusCode::BAD_REQUEST).then_some("invalidSyntax"),
            status.canonical_reason().unwrap_or("Invalid request"),
        );
        if let Some(allow) = allow {
            response.headers_mut().insert(ALLOW, allow);
        }
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    response
}

async fn missing() -> ScimError {
    Error::not_found("SCIM endpoint not found").into()
}

pub(crate) fn router(state: Arc<AuthState>) -> Router {
    let routes = Router::new()
        .route("/Users", post(create_user).get(list_users))
        .route(
            "/Users/:user_id",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/Groups", post(groups::create).get(groups::list))
        .route(
            "/Groups/:group_id",
            get(groups::get)
                .put(groups::replace)
                .patch(groups::patch)
                .delete(groups::delete),
        )
        .route("/ServiceProviderConfig", get(discovery::config))
        .route("/ResourceTypes", get(discovery::types))
        .route(
            "/ResourceTypes/:resource_type",
            get(discovery::resource_type),
        )
        .route("/Schemas", get(discovery::schemas))
        .route("/Schemas/:schema", get(discovery::schema))
        .route("/*unknown", any(missing));
    Router::new()
        .nest("/scim/v2/okta/:tenant/:integration", routes)
        .route_layer(middleware::from_fn_with_state(state.clone(), admit))
        .layer(middleware::map_response(content))
        .with_state(state)
}

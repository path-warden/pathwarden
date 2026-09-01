//! The admin API error type: maps `pw_errs::Error` to an HTTP status + JSON body (Requirement 16).

use axum::response::{IntoResponse, Response};
use axum::Json;
use http::StatusCode;
use pw_errs::Error;

/// Wraps [`pw_errs::Error`] so handlers can return `Result<Json<T>, AdminError>` and have it
/// rendered as the canonical status (400/401/403/404/409/503/500) with a `{ "error": msg }` body.
#[derive(Debug)]
pub struct AdminError(pub Error);

impl From<Error> for AdminError {
    fn from(e: Error) -> Self {
        AdminError(e)
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.http_status().as_u16())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            status,
            Json(serde_json::json!({ "error": self.0.to_string() })),
        )
            .into_response()
    }
}

/// Handler result alias.
pub type AdminResult<T> = std::result::Result<T, AdminError>;

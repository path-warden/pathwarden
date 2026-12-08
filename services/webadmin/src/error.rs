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
        // Backend/provider errors can contain credentials, URLs, SQL fragments, or other
        // implementation details. Keep those details out of the browser response.
        let message = match &self.0 {
            Error::Unavailable(_) => "service temporarily unavailable",
            Error::Internal(_) => "internal server error",
            Error::NotFound(_) => "not found",
            Error::AccessDenied(_) => "access denied",
            Error::MfaRequired(_) => "additional authentication required",
            Error::BadParameter(_) => "invalid request",
            Error::AlreadyExists(_) => "already exists",
            Error::HistoryUnavailable(_) => "history unavailable",
            Error::Unauthenticated(_) => "authentication required",
            Error::Indeterminate(_) => {
                "operation outcome indeterminate; fresh authentication required"
            }
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

/// Handler result alias.
pub type AdminResult<T> = std::result::Result<T, AdminError>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn backend_details_are_not_returned_to_clients() -> Result<(), Box<dyn std::error::Error>> {
        let response = AdminError(Error::internal("database password=secret")).into_response();
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let text = std::str::from_utf8(&body)?;
        assert!(!text.contains("database password=secret"));
        assert!(text.contains("internal server error"));
        Ok(())
    }
}

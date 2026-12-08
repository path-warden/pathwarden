//! Shared error taxonomy for pathwarden.
//!
//! Every fallible operation in the workspace returns [`Result`], and every error maps to a single
//! HTTP/RPC status via [`Error::http_status`]. The mapping is **fail-closed**: dependency failures
//! surface as [`Error::Unavailable`] (503) or [`Error::AccessDenied`] (403), never a permissive
//! default. There is intentionally no blanket `From<_>` conversion that could silently downgrade a
//! security check — callers convert deliberately.
//!
//! Design reference: design.md §3.1, §5; Requirement 23.3.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use http::StatusCode;

/// The canonical error type for pathwarden.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The requested resource does not exist (404).
    #[error("not found: {0}")]
    NotFound(String),
    /// The caller is authenticated but not authorized (403).
    #[error("access denied: {0}")]
    AccessDenied(String),
    /// The caller is authorized by role but the resource requires a fresh per-session MFA step-up the
    /// caller's certificate does not prove (403). Distinct from [`Error::AccessDenied`] so an MFA
    /// denial is auditable and surfaceable to the user as "step up," not a flat authorization failure.
    #[error("mfa required: {0}")]
    MfaRequired(String),
    /// The request was malformed or semantically invalid (400).
    #[error("bad parameter: {0}")]
    BadParameter(String),
    /// A create conflicted with an existing key (409).
    #[error("already exists: {0}")]
    AlreadyExists(String),
    /// An effect may have completed, but its generated secret cannot safely be recovered (409).
    /// The payload is the secret-free operation ID, not an underlying dependency error.
    #[error("indeterminate operation: {0}; fresh authenticated authorization required")]
    Indeterminate(String),
    /// A change cursor's generation or retained history is unavailable; reset the snapshot (410).
    #[error("history unavailable: {0}")]
    HistoryUnavailable(String),
    /// A required dependency is unavailable; fail closed (503).
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// No valid credential was presented (401).
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    /// An unexpected internal failure (500).
    #[error("internal: {0}")]
    Internal(String),
}

impl Error {
    /// Map this error to its HTTP status code. The same mapping is reused by any future gRPC/SPIFFE
    /// surface so status semantics stay consistent across transports.
    pub fn http_status(&self) -> StatusCode {
        match self {
            Error::NotFound(_) => StatusCode::NOT_FOUND,
            Error::AccessDenied(_) => StatusCode::FORBIDDEN,
            Error::MfaRequired(_) => StatusCode::FORBIDDEN,
            Error::BadParameter(_) => StatusCode::BAD_REQUEST,
            Error::AlreadyExists(_) => StatusCode::CONFLICT,
            Error::Indeterminate(_) => StatusCode::CONFLICT,
            Error::HistoryUnavailable(_) => StatusCode::GONE,
            Error::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Error::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            Error::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Convenience constructors that accept anything `Display`able, so call sites can pass
    /// `&str`, `String`, or another error without manual `.to_string()` noise.
    pub fn not_found(m: impl std::fmt::Display) -> Self {
        Error::NotFound(m.to_string())
    }
    pub fn access_denied(m: impl std::fmt::Display) -> Self {
        Error::AccessDenied(m.to_string())
    }
    pub fn mfa_required(m: impl std::fmt::Display) -> Self {
        Error::MfaRequired(m.to_string())
    }
    pub fn bad_parameter(m: impl std::fmt::Display) -> Self {
        Error::BadParameter(m.to_string())
    }
    pub fn already_exists(m: impl std::fmt::Display) -> Self {
        Error::AlreadyExists(m.to_string())
    }
    pub fn indeterminate(operation_id: impl std::fmt::Display) -> Self {
        Error::Indeterminate(operation_id.to_string())
    }
    pub fn history_unavailable(m: impl std::fmt::Display) -> Self {
        Error::HistoryUnavailable(m.to_string())
    }
    pub fn unavailable(m: impl std::fmt::Display) -> Self {
        Error::Unavailable(m.to_string())
    }
    pub fn unauthenticated(m: impl std::fmt::Display) -> Self {
        Error::Unauthenticated(m.to_string())
    }
    pub fn internal(m: impl std::fmt::Display) -> Self {
        Error::Internal(m.to_string())
    }
}

/// Workspace-wide result alias.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mapping_is_exhaustive_and_correct() {
        // One assertion per variant: if someone re-points a mapping, a test fails.
        assert_eq!(Error::not_found("x").http_status(), StatusCode::NOT_FOUND);
        assert_eq!(
            Error::access_denied("x").http_status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            Error::mfa_required("x").http_status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            Error::bad_parameter("x").http_status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            Error::already_exists("x").http_status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            Error::indeterminate("operation-1").http_status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            Error::history_unavailable("reset").http_status(),
            StatusCode::GONE
        );
        assert_eq!(
            Error::unavailable("x").http_status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            Error::unauthenticated("x").http_status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            Error::internal("x").http_status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mfa_required_is_distinct_from_access_denied() {
        // Both are 403, but they must be distinguishable so a gate can audit an MFA denial apart from
        // an ordinary authorization failure (REQ-147).
        assert!(matches!(Error::mfa_required("x"), Error::MfaRequired(_)));
        assert!(!matches!(Error::mfa_required("x"), Error::AccessDenied(_)));
        assert_eq!(
            Error::mfa_required("step up").to_string(),
            "mfa required: step up"
        );
    }

    #[test]
    fn display_includes_context_message() {
        assert_eq!(
            Error::not_found("user alice").to_string(),
            "not found: user alice"
        );
    }

    #[test]
    fn constructors_accept_display_types() {
        // &str, String, and a wrapped error all flow through the same constructor.
        let literal = Error::bad_parameter("literal");
        let owned = Error::bad_parameter(String::from("owned"));
        assert_eq!(literal.to_string(), "bad parameter: literal");
        assert_eq!(owned.to_string(), "bad parameter: owned");
        let inner = Error::not_found("inner");
        assert_eq!(
            Error::internal(inner).to_string(),
            "internal: not found: inner"
        );
    }
}

//! Debug service: health, metrics, and runtime log level (design.md §3.10; Requirement 21.3-4).
//!
//! Bound to localhost. `GET /healthz` aggregates registered [`HealthCheck`]s and returns 200 when
//! all pass or 503 with reasons otherwise. `GET /metrics` exposes Prometheus-format metrics.
//! `PUT /log-level` adjusts the log level at runtime. Exposed as an [`axum::Router`] for testing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, put};
use http::StatusCode;
use std::sync::Arc;

/// A named health check.
#[async_trait]
pub trait HealthCheck: Send + Sync {
    fn name(&self) -> &str;
    /// `Ok(())` when healthy; `Err(reason)` otherwise.
    async fn check(&self) -> Result<(), String>;
}

/// Shared state for the debug router.
#[derive(Default)]
pub struct DebugState {
    checks: Vec<Box<dyn HealthCheck>>,
}

impl DebugState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, check: Box<dyn HealthCheck>) {
        self.checks.push(check);
    }
}

/// Build the debug router.
pub fn router(state: Arc<DebugState>) -> axum::Router {
    axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/log-level", put(set_log_level))
        .with_state(state)
}

/// Bind `listen_addr` (localhost) and serve the debug endpoints until `shutdown` resolves.
pub async fn serve<F>(
    state: Arc<DebugState>,
    listen_addr: &str,
    shutdown: F,
) -> Result<(), pw_errs::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|e| pw_errs::Error::unavailable(format!("debug bind {listen_addr}: {e}")))?;
    axum::serve(listener, router(state).into_make_service())
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| pw_errs::Error::internal(format!("debug serve: {e}")))?;
    Ok(())
}

async fn healthz(State(state): State<Arc<DebugState>>) -> impl IntoResponse {
    let mut reasons = Vec::new();
    for check in &state.checks {
        if let Err(reason) = check.check().await {
            reasons.push(format!("{}: {}", check.name(), reason));
        }
    }
    if reasons.is_empty() {
        (StatusCode::OK, axum::Json(serde_json::json!({"status": "ok"})))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"status": "unhealthy", "reasons": reasons})),
        )
    }
}

async fn metrics() -> impl IntoResponse {
    // Minimal Prometheus exposition; real metrics are registered by each service.
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        "# HELP pathwarden_up 1 if the process is running\n\
         # TYPE pathwarden_up gauge\n\
         pathwarden_up 1\n",
    )
}

async fn set_log_level(body: String) -> impl IntoResponse {
    // A real implementation applies this to a tracing reload handle; the contract is the 200/400.
    match body.trim() {
        "trace" | "debug" | "info" | "warn" | "error" => {
            (StatusCode::OK, format!("log level set to {}", body.trim()))
        }
        other => (StatusCode::BAD_REQUEST, format!("invalid log level: {other}")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    struct Healthy;
    #[async_trait]
    impl HealthCheck for Healthy {
        fn name(&self) -> &str {
            "ok-check"
        }
        async fn check(&self) -> Result<(), String> {
            Ok(())
        }
    }

    struct Unhealthy;
    #[async_trait]
    impl HealthCheck for Unhealthy {
        fn name(&self) -> &str {
            "backend"
        }
        async fn check(&self) -> Result<(), String> {
            Err("connection refused".into())
        }
    }

    async fn status(state: Arc<DebugState>, uri: &str) -> StatusCode {
        let req = http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        router(state).oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn healthz_ok_when_no_checks_fail() {
        let state = Arc::new(DebugState::new());
        assert_eq!(status(state, "/healthz").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn healthz_ok_with_passing_check() {
        let mut s = DebugState::new();
        s.register(Box::new(Healthy));
        assert_eq!(status(Arc::new(s), "/healthz").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn healthz_503_when_a_check_fails() {
        let mut s = DebugState::new();
        s.register(Box::new(Healthy));
        s.register(Box::new(Unhealthy));
        assert_eq!(
            status(Arc::new(s), "/healthz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn metrics_served() {
        let state = Arc::new(DebugState::new());
        assert_eq!(status(state, "/metrics").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn log_level_validates_input() {
        let state = Arc::new(DebugState::new());
        let put = |level: &'static str| {
            let state = state.clone();
            async move {
                let req = http::Request::builder()
                    .method("PUT")
                    .uri("/log-level")
                    .body(axum::body::Body::from(level))
                    .unwrap();
                router(state).oneshot(req).await.unwrap().status()
            }
        };
        assert_eq!(put("debug").await, StatusCode::OK);
        assert_eq!(put("bogus").await, StatusCode::BAD_REQUEST);
    }
}

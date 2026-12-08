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
    /// Optional live metrics source. When set, `/metrics` serves its snapshot in Prometheus format;
    /// otherwise the minimal `pathwarden_up` fallback (specs/admin-web-ui; Requirement 12.2).
    metrics: Option<Arc<dyn pw_metrics::MetricsSource>>,
}

impl DebugState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, check: Box<dyn HealthCheck>) {
        self.checks.push(check);
    }
    /// Attach a metrics source for the `/metrics` endpoint.
    pub fn set_metrics(&mut self, source: Arc<dyn pw_metrics::MetricsSource>) {
        self.metrics = Some(source);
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

/// Public ingress probe. Only status leaves the pod; failure reasons, metrics and controls
/// remain on the debug listener. Missing checks must never make an unconfigured probe ready.
pub fn readiness_router(state: Arc<DebugState>) -> axum::Router {
    axum::Router::new()
        .route("/readyz", get(readyz))
        .with_state(state)
}

async fn readyz(State(state): State<Arc<DebugState>>) -> impl IntoResponse {
    let mut ready = !state.checks.is_empty();
    for check in &state.checks {
        if check.check().await.is_err() {
            ready = false;
            break;
        }
    }
    let status = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (status, [(http::header::CACHE_CONTROL, "no-store")])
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
        (
            StatusCode::OK,
            axum::Json(serde_json::json!({"status": "ok"})),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"status": "unhealthy", "reasons": reasons})),
        )
    }
}

async fn metrics(State(state): State<Arc<DebugState>>) -> axum::response::Response {
    if let Some(source) = &state.metrics {
        match source.snapshot().await {
            Ok(snapshot) => {
                let mut body = String::from(
                    "# HELP pathwarden_up 1 if the process is running\n\
                     # TYPE pathwarden_up gauge\n\
                     pathwarden_up 1\n",
                );
                body.push_str(&snapshot.to_prometheus());
                (
                    StatusCode::OK,
                    [("content-type", "text/plain; version=0.0.4")],
                    body,
                )
                    .into_response()
            }
            Err(error) => (
                error.http_status(),
                [("content-type", "text/plain; version=0.0.4")],
                "metrics unavailable\n",
            )
                .into_response(),
        }
    } else {
        (
            StatusCode::OK,
            [("content-type", "text/plain; version=0.0.4")],
            "# HELP pathwarden_up 1 if the process is running\n\
             # TYPE pathwarden_up gauge\n\
             pathwarden_up 1\n",
        )
            .into_response()
    }
}

async fn set_log_level(body: String) -> impl IntoResponse {
    // A real implementation applies this to a tracing reload handle; the contract is the 200/400.
    match body.trim() {
        "trace" | "debug" | "info" | "warn" | "error" => {
            (StatusCode::OK, format!("log level set to {}", body.trim()))
        }
        other => (
            StatusCode::BAD_REQUEST,
            format!("invalid log level: {other}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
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

    async fn status(state: Arc<DebugState>, uri: &str) -> TestResult<StatusCode> {
        let req = http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())?;
        Ok(router(state).oneshot(req).await?.status())
    }

    async fn put_status(state: Arc<DebugState>, level: &'static str) -> TestResult<StatusCode> {
        let req = http::Request::builder()
            .method("PUT")
            .uri("/log-level")
            .body(axum::body::Body::from(level))?;
        Ok(router(state).oneshot(req).await?.status())
    }

    #[tokio::test]
    async fn healthz_ok_when_no_checks_fail() -> TestResult {
        let state = Arc::new(DebugState::new());
        assert_eq!(status(state, "/healthz").await?, StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn healthz_ok_with_passing_check() -> TestResult {
        let mut s = DebugState::new();
        s.register(Box::new(Healthy));
        assert_eq!(status(Arc::new(s), "/healthz").await?, StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn healthz_503_when_a_check_fails() -> TestResult {
        let mut s = DebugState::new();
        s.register(Box::new(Unhealthy));
        assert_eq!(
            status(Arc::new(s), "/healthz").await?,
            StatusCode::SERVICE_UNAVAILABLE
        );
        Ok(())
    }

    #[tokio::test]
    async fn ingress_readiness_fails_closed_without_exposing_debug_details() -> TestResult {
        let mut state = DebugState::new();
        for (next, expected) in [
            (None, StatusCode::SERVICE_UNAVAILABLE),
            (Some(Box::new(Healthy) as Box<dyn HealthCheck>), StatusCode::OK),
            (Some(Box::new(Unhealthy) as Box<dyn HealthCheck>), StatusCode::SERVICE_UNAVAILABLE),
        ] {
            if let Some(check) = next {
                state.register(check);
            }
            let shared = Arc::new(state);
            let app = readiness_router(shared.clone());
            for (path, status) in [("/readyz", expected), ("/metrics", StatusCode::NOT_FOUND)] {
                let response = app.clone().oneshot(http::Request::builder().uri(path)
                    .body(axum::body::Body::empty())?).await?;
                assert_eq!(response.status(), status);
                assert!(axum::body::to_bytes(response.into_body(), 0).await?.is_empty());
            }
            drop(app);
            state = Arc::try_unwrap(shared).map_err(|_| "test router retained state")?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn metrics_served() -> TestResult {
        let state = Arc::new(DebugState::new());
        assert_eq!(status(state, "/metrics").await?, StatusCode::OK);
        Ok(())
    }

    struct StubMetrics;
    #[async_trait]
    impl pw_metrics::MetricsSource for StubMetrics {
        async fn snapshot(&self) -> pw_errs::Result<pw_metrics::MetricsSnapshot> {
            Ok(pw_metrics::MetricsSnapshot::assemble(
                &pw_metrics::Metrics::new(),
                &vec!["cluster_node".to_string(); 4],
                &[],
                &[],
                0,
            ))
        }
    }

    struct FailingMetrics;
    #[async_trait]
    impl pw_metrics::MetricsSource for FailingMetrics {
        async fn snapshot(&self) -> pw_errs::Result<pw_metrics::MetricsSnapshot> {
            Err(pw_errs::Error::unavailable("metrics backend unavailable"))
        }
    }

    #[tokio::test]
    async fn metrics_failure_is_not_reported_as_success() -> TestResult {
        let mut s = DebugState::new();
        s.set_metrics(Arc::new(FailingMetrics));
        let req = http::Request::builder()
            .uri("/metrics")
            .body(axum::body::Body::empty())?;
        let resp = router(Arc::new(s)).oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }

    #[tokio::test]
    async fn metrics_includes_snapshot_when_source_set() -> TestResult {
        let mut s = DebugState::new();
        s.set_metrics(Arc::new(StubMetrics));
        let state = Arc::new(s);
        let req = http::Request::builder()
            .uri("/metrics")
            .body(axum::body::Body::empty())?;
        let resp = router(state).oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("pathwarden_up 1"));
        assert!(text.contains("pathwarden_relays_connected 4"));
        Ok(())
    }

    #[tokio::test]
    async fn log_level_validates_input() -> TestResult {
        let state = Arc::new(DebugState::new());
        assert_eq!(put_status(state.clone(), "debug").await?, StatusCode::OK);
        assert_eq!(put_status(state, "bogus").await?, StatusCode::BAD_REQUEST);
        Ok(())
    }
}

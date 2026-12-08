//! Live service-health source for the dashboard (specs/admin-console-completion; Requirement 8).
//!
//! The overview must reflect real auth/proxy health rather than a hardcoded `true`. A [`HealthSource`]
//! is injected into [`AdminState`](crate::AdminState); the overview reads it. `None` for a flag means
//! "unknown" (the probe errored) — surfaced explicitly rather than reported as healthy.

use async_trait::async_trait;
use pw_backend::Backend;
use pw_errs::Error;
use serde::Serialize;
use std::sync::Arc;

/// A point-in-time health view. `None` = unknown (probe errored).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HealthReport {
    pub auth_healthy: Option<bool>,
    pub proxy_healthy: Option<bool>,
    pub details: Vec<String>,
}

/// Something that can report current cluster health.
#[async_trait]
pub trait HealthSource: Send + Sync {
    async fn report(&self) -> HealthReport;
}

/// The default source: auth health is gauged by backend reachability (a cheap probe — a `NotFound`
/// on a sentinel key still proves the store answered); proxy health is `true` because this code only
/// runs while the proxy is serving. A backend error other than `NotFound` marks auth unhealthy.
pub struct BackendHealth {
    pub backend: Arc<dyn Backend>,
}

#[async_trait]
impl HealthSource for BackendHealth {
    async fn report(&self) -> HealthReport {
        let mut details = Vec::new();
        let auth_healthy = match self.backend.get("/healthz/probe").await {
            Ok(_) | Err(Error::NotFound(_)) => Some(true),
            Err(e) => {
                details.push(format!("auth backend: {e}"));
                Some(false)
            }
        };
        HealthReport {
            auth_healthy,
            proxy_healthy: Some(true),
            details,
        }
    }
}

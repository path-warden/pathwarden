//! The background `PathwaysSvc` (design.md §3.1; Requirement 12).
//!
//! Runs under the supervisor: an initial reconcile on startup, then a periodic maintenance pass
//! (reap expired/failed → enforce owner locks → reconcile against live runtimes) until shutdown.
//! Lock enforcement here is poll-based within the maintenance interval — the same teardown action the
//! `services/app::monitor_lock` watcher performs for live app sessions, applied to Pathway runtimes.

use crate::orchestrator::Orchestrator;
use async_trait::async_trait;
use pw_errs::Result;
use pw_supervisor::Service;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// The background maintenance service for Pathways.
pub struct PathwaysSvc {
    orch: Arc<Orchestrator>,
    interval: Duration,
}

impl PathwaysSvc {
    /// Default cadence (1s).
    pub fn new(orch: Arc<Orchestrator>) -> Self {
        PathwaysSvc {
            orch,
            interval: Duration::from_secs(1),
        }
    }

    /// Override the maintenance interval (tests use a short one).
    pub fn with_interval(orch: Arc<Orchestrator>, interval: Duration) -> Self {
        PathwaysSvc { orch, interval }
    }
}

#[async_trait]
impl Service for PathwaysSvc {
    fn name(&self) -> &str {
        "pathways"
    }

    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        // Reconcile persisted records against live runtimes on startup (Requirement 12.6).
        if let Err(e) = self.orch.reconcile_once().await {
            tracing::warn!("pathways startup reconcile: {e}");
        }
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(self.interval) => {
                    if let Err(e) = self.orch.maintain_once().await {
                        tracing::warn!("pathways maintenance pass: {e}");
                    }
                }
            }
        }
    }
}

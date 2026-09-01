//! Service lifecycle manager (design.md §3.10; Requirement 20.1-2).
//!
//! The supervisor starts all registered services concurrently and blocks until the shared
//! [`CancellationToken`] is cancelled (wired to SIGINT/SIGTERM by the binary) or any service
//! returns. On shutdown it cancels the token and waits up to `shutdown_timeout` for services to
//! stop. No service knows about another.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_errs::Result;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// A long-running, independently startable component.
#[async_trait]
pub trait Service: Send + Sync + 'static {
    /// Stable name for logging.
    fn name(&self) -> &str;
    /// Run until `shutdown` is cancelled (or return early on a fatal error).
    async fn run(&self, shutdown: CancellationToken) -> Result<()>;
}

/// Starts, monitors, and gracefully stops a set of [`Service`]s.
pub struct Supervisor {
    services: Vec<Box<dyn Service>>,
    shutdown_timeout: Duration,
}

impl Default for Supervisor {
    fn default() -> Self {
        Supervisor {
            services: Vec::new(),
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
        }
    }
}

impl Supervisor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    pub fn register(&mut self, service: Box<dyn Service>) {
        self.services.push(service);
    }

    /// Run all services until `shutdown` fires or any service exits, then drain with a timeout.
    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        let mut set: JoinSet<(String, Result<()>)> = JoinSet::new();
        for service in self.services {
            let token = shutdown.clone();
            set.spawn(async move {
                let name = service.name().to_string();
                let result = service.run(token).await;
                (name, result)
            });
        }

        // Block until shutdown is requested or a service exits (which also triggers shutdown).
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("supervisor: shutdown requested");
            }
            Some(joined) = set.join_next() => {
                match joined {
                    Ok((name, Err(e))) => tracing::error!("service {name} failed: {e}"),
                    Ok((name, Ok(()))) => tracing::warn!("service {name} exited"),
                    Err(e) => tracing::error!("service task panicked: {e}"),
                }
                shutdown.cancel();
            }
        }

        shutdown.cancel();

        // Drain remaining services within the timeout.
        let drain = async { while set.join_next().await.is_some() {} };
        if tokio::time::timeout(self.shutdown_timeout, drain)
            .await
            .is_err()
        {
            tracing::warn!("supervisor: shutdown timed out; aborting remaining services");
            set.shutdown().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A service that loops until cancelled, incrementing a shared counter on clean stop.
    struct LoopService {
        name: String,
        stopped: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl Service for LoopService {
        fn name(&self) -> &str {
            &self.name
        }
        async fn run(&self, shutdown: CancellationToken) -> Result<()> {
            shutdown.cancelled().await;
            self.stopped.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A service that returns an error immediately.
    struct FailFast;
    #[async_trait]
    impl Service for FailFast {
        fn name(&self) -> &str {
            "fail-fast"
        }
        async fn run(&self, _shutdown: CancellationToken) -> Result<()> {
            Err(pw_errs::Error::internal("boom"))
        }
    }

    #[tokio::test]
    async fn cancellation_stops_all_services() -> TestResult {
        let stopped = Arc::new(AtomicUsize::new(0));
        let mut sup = Supervisor::new();
        sup.register(Box::new(LoopService {
            name: "a".into(),
            stopped: stopped.clone(),
        }));
        sup.register(Box::new(LoopService {
            name: "b".into(),
            stopped: stopped.clone(),
        }));
        let token = CancellationToken::new();
        let handle = tokio::spawn(sup.run(token.clone()));
        // Let services start, then request shutdown.
        tokio::time::sleep(Duration::from_millis(20)).await;
        token.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(2), handle).await?;
        let service_result = joined?;
        service_result?;
        assert_eq!(
            stopped.load(Ordering::SeqCst),
            2,
            "both services stopped cleanly"
        );
        Ok(())
    }

    #[tokio::test]
    async fn one_service_failure_triggers_shutdown_of_others() -> TestResult {
        let stopped = Arc::new(AtomicUsize::new(0));
        let mut sup = Supervisor::new();
        sup.register(Box::new(LoopService {
            name: "long".into(),
            stopped: stopped.clone(),
        }));
        sup.register(Box::new(FailFast));
        let token = CancellationToken::new();
        // run() should return on its own because FailFast exits and triggers shutdown.
        tokio::time::timeout(Duration::from_secs(2), sup.run(token)).await??;
        assert_eq!(
            stopped.load(Ordering::SeqCst),
            1,
            "the long-running service was cancelled by the failure"
        );
        Ok(())
    }
}

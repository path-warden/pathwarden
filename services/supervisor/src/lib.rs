//! Service lifecycle manager (design.md §3.10; Requirement 20.1-2).
//!
//! The supervisor starts all registered services concurrently and blocks until the shared
//! [`CancellationToken`] is cancelled (wired to SIGINT/SIGTERM by the binary) or any service
//! returns. On shutdown it cancels the token and waits up to `shutdown_timeout` for services to
//! stop. No service knows about another.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_lifecycle::ReadinessReason;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::{Id, JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Secret-free process ownership state. A terminal failure cannot be overwritten by shutdown.
#[derive(Clone, Default)]
pub struct SupervisorHealth(Arc<AtomicU8>);

impl SupervisorHealth {
    pub fn readiness(&self) -> ReadinessReason {
        match self.0.load(Ordering::Acquire) {
            0 => ReadinessReason::Starting,
            1 => ReadinessReason::Ready,
            2 => ReadinessReason::ShuttingDown,
            _ => ReadinessReason::TerminalFailure,
        }
    }

    /// Withdraw readiness before broadcasting a requested shutdown.
    pub fn request_shutdown(&self, shutdown: &CancellationToken) {
        self.stopping();
        shutdown.cancel();
    }

    fn started(&self) {
        let _ = self
            .0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
    }

    fn stopping(&self) {
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state != 3).then_some(2)
            });
    }

    fn failed(&self) {
        self.0.store(3, Ordering::Release);
    }
}

struct CompletionHealth {
    health: SupervisorHealth,
    completed: bool,
}

impl Drop for CompletionHealth {
    fn drop(&mut self) {
        if !self.completed {
            self.health.failed();
        }
    }
}

type ServiceCompletion = (Result<()>, bool);

fn completion_failure(
    joined: std::result::Result<(Id, ServiceCompletion), JoinError>,
    names: &mut HashMap<Id, String>,
) -> Option<Error> {
    let id = match &joined {
        Ok((id, _)) => *id,
        Err(error) => error.id(),
    };
    let Some(name) = names.remove(&id) else {
        return Some(Error::internal(format!("untracked supervised task {id}")));
    };
    match joined {
        Ok((_, (Ok(()), true))) => None,
        Ok((_, (Ok(()), false))) => Some(Error::internal(format!(
            "owned task {name} returned before cancellation"
        ))),
        Ok((_, (Err(error), _))) => Some(Error::internal(format!(
            "owned task {name} failed: {error}"
        ))),
        Err(error) => Some(Error::internal(format!(
            "owned task {name} {}",
            if error.is_panic() {
                "panicked"
            } else {
                "was aborted unexpectedly"
            }
        ))),
    }
}

fn retain_failure(first: &mut Option<Error>, error: Error) {
    tracing::error!(%error, "supervised task failed");
    if first.is_none() {
        *first = Some(error);
    }
}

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
    services: Vec<(Box<dyn Service>, bool)>,
    shutdown_timeout: Duration,
    health: SupervisorHealth,
}

impl Default for Supervisor {
    fn default() -> Self {
        Supervisor {
            services: Vec::new(),
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            health: SupervisorHealth::default(),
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
        self.services.push((service, false));
    }

    /// Register an owner whose work is already running during startup.
    pub fn register_started(&mut self, service: Box<dyn Service>) {
        self.services.push((service, true));
    }

    /// Join already-running owners after startup fails, without starting serving components.
    pub async fn shutdown_started(mut self) -> Result<()> {
        self.health.stopping();
        self.services.retain(|(_, started)| *started);
        if self.services.is_empty() {
            return Ok(());
        }
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        self.run(shutdown).await
    }

    pub fn health(&self) -> SupervisorHealth {
        self.health.clone()
    }

    /// Run all services until `shutdown` fires or any service exits, then drain with a timeout.
    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        if self.services.is_empty() {
            self.health.failed();
            return Err(Error::bad_parameter(
                "supervisor has no registered services",
            ));
        }
        let mut set: JoinSet<ServiceCompletion> = JoinSet::new();
        let mut names = HashMap::with_capacity(self.services.len());
        for (service, _) in self.services {
            let name = service.name().to_owned();
            let token = shutdown.clone();
            let health = self.health.clone();
            let task = set.spawn(async move {
                let mut completion = CompletionHealth {
                    health,
                    completed: false,
                };
                let result = service.run(token.clone()).await;
                let cancelled = token.is_cancelled();
                if result.is_err() || !cancelled {
                    completion.health.failed();
                } else {
                    completion.health.stopping();
                }
                completion.completed = true;
                (result, cancelled)
            });
            names.insert(task.id(), name);
        }
        self.health.started();
        let mut failure = None;
        tokio::select! {
            biased;
            Some(joined) = set.join_next_with_id() => {
                if let Some(error) = completion_failure(joined, &mut names) {
                    retain_failure(&mut failure, error);
                }
            }
            _ = shutdown.cancelled() => {
                tracing::info!("supervisor: shutdown requested");
            }
        }

        self.health.request_shutdown(&shutdown);
        let drain = async {
            while let Some(joined) = set.join_next_with_id().await {
                if let Some(error) = completion_failure(joined, &mut names) {
                    self.health.failed();
                    retain_failure(&mut failure, error);
                }
            }
        };
        if tokio::time::timeout(self.shutdown_timeout, drain)
            .await
            .is_err()
        {
            self.health.failed();
            let mut outstanding: Vec<&str> = names.values().map(String::as_str).collect();
            outstanding.sort_unstable();
            retain_failure(
                &mut failure,
                Error::internal(format!(
                    "shutdown deadline exceeded; forcing abort of owned tasks: {}",
                    outstanding.join(", ")
                )),
            );
            set.abort_all();
            while set.join_next().await.is_some() {}
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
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
    async fn failed_startup_joins_existing_owners_without_starting_listeners() -> TestResult {
        let stopped = Arc::new(AtomicUsize::new(0));
        let mut supervisor = Supervisor::new();
        supervisor.register(Box::new(FailFast));
        supervisor.register_started(Box::new(LoopService {
            name: "startup-monitor".into(),
            stopped: stopped.clone(),
        }));
        supervisor.shutdown_started().await?;
        assert_eq!(stopped.load(Ordering::SeqCst), 1);
        Ok(())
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
        let result = tokio::time::timeout(Duration::from_secs(2), sup.run(token)).await?;
        assert!(result.is_err(), "child failure must reach the process exit");
        assert_eq!(
            stopped.load(Ordering::SeqCst),
            1,
            "the long-running service was cancelled by the failure"
        );
        Ok(())
    }

    enum FailureMode {
        Return,
        Panic,
        Cleanup,
        Stall,
    }

    struct BrokenService {
        mode: FailureMode,
        released: Arc<AtomicUsize>,
    }

    impl Drop for BrokenService {
        fn drop(&mut self) {
            self.released.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl Service for BrokenService {
        fn name(&self) -> &str {
            "broken-owner"
        }

        async fn run(&self, shutdown: CancellationToken) -> Result<()> {
            match self.mode {
                FailureMode::Return => Ok(()),
                FailureMode::Panic => std::panic::resume_unwind(Box::new("injected child panic")),
                FailureMode::Cleanup => {
                    shutdown.cancelled().await;
                    Err(Error::internal("cleanup failed"))
                }
                FailureMode::Stall => std::future::pending().await,
            }
        }
    }

    async fn check_child_failure(mode: FailureMode) -> TestResult {
        let released = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicUsize::new(0));
        let mut supervisor = Supervisor::new();
        let health = supervisor.health();
        supervisor.register(Box::new(BrokenService {
            mode,
            released: released.clone(),
        }));
        supervisor.register(Box::new(LoopService {
            name: "sibling".into(),
            stopped: stopped.clone(),
        }));
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            supervisor.run(CancellationToken::new()),
        )
        .await?;
        assert!(
            matches!(result, Err(Error::Internal(ref cause)) if cause.contains("broken-owner"))
        );
        assert_eq!(health.readiness(), ReadinessReason::TerminalFailure);
        assert_eq!(released.load(Ordering::SeqCst), 1);
        assert_eq!(stopped.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn unexpected_success_is_terminal_and_joins_siblings() -> TestResult {
        check_child_failure(FailureMode::Return).await
    }

    #[tokio::test]
    async fn child_panic_is_terminal_and_joins_siblings() -> TestResult {
        check_child_failure(FailureMode::Panic).await
    }

    #[tokio::test]
    async fn shutdown_cannot_hide_cleanup_failure() -> TestResult {
        let mut supervisor = Supervisor::new();
        let health = supervisor.health();
        supervisor.register(Box::new(BrokenService {
            mode: FailureMode::Cleanup,
            released: Arc::new(AtomicUsize::new(0)),
        }));
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let result = supervisor.run(shutdown).await;
        assert!(
            matches!(result, Err(Error::Internal(ref cause)) if cause.contains("broken-owner"))
        );
        assert_eq!(health.readiness(), ReadinessReason::TerminalFailure);
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_deadline_names_and_joins_stalled_owner() -> TestResult {
        let released = Arc::new(AtomicUsize::new(0));
        let mut supervisor = Supervisor::new().with_shutdown_timeout(Duration::from_millis(5));
        let health = supervisor.health();
        supervisor.register(Box::new(BrokenService {
            mode: FailureMode::Stall,
            released: released.clone(),
        }));
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let result = tokio::time::timeout(Duration::from_secs(2), supervisor.run(shutdown)).await?;
        assert!(
            matches!(result, Err(Error::Internal(ref cause)) if cause.contains("broken-owner"))
        );
        assert_eq!(health.readiness(), ReadinessReason::TerminalFailure);
        assert_eq!(
            released.load(Ordering::SeqCst),
            1,
            "aborted owner must release its resources"
        );
        Ok(())
    }
}

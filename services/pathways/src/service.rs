//! Independently supervised admission, status, cleanup, and recovery workers.
//! Physical work has per-item deadlines and durable retry ownership; it never runs
//! in the expiry/lock worker or in the live status observer.
use crate::orchestrator::Orchestrator;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_supervisor::Service;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct PathwaysSvc {
    orch: Arc<Orchestrator>,
    interval: Duration,
    ready: Arc<AtomicU8>,
}

#[derive(Clone, Copy, Debug)]
enum Worker { Lifecycle, Status, Cleanup, Recovery }

struct RunGuard<'a>(&'a PathwaysSvc);
impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        self.0.ready.store(0, Ordering::Release);
        self.0.orch.clear_runtime_owners();
    }
}

impl PathwaysSvc {
    pub fn new(orch: Arc<Orchestrator>) -> Self {
        Self::with_interval(orch, Duration::from_secs(1))
    }

    pub fn with_interval(orch: Arc<Orchestrator>, interval: Duration) -> Self {
        Self { orch, interval, ready: Arc::new(AtomicU8::new(0)) }
    }

    pub fn is_ready(&self) -> bool { self.ready.load(Ordering::Acquire) == 0b1111 }
}

#[async_trait]
impl Service for PathwaysSvc {
    fn name(&self) -> &str { "pathways" }

    async fn run(&self, shutdown: CancellationToken) -> Result<()> {
        let _owners = RunGuard(self);
        let stop = shutdown.child_token();
        let _cancel_on_drop = stop.clone().drop_guard();
        let mut tasks = JoinSet::new();
        for (index, worker) in [Worker::Lifecycle, Worker::Status, Worker::Cleanup, Worker::Recovery]
            .into_iter().enumerate()
        {
            let orch = Arc::clone(&self.orch);
            let ready = Arc::clone(&self.ready);
            let cancel = stop.child_token();
            let interval = self.interval;
            let bit = 1u8 << index;
            tasks.spawn(async move {
                loop {
                    let result = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(()),
                        result = async {
                            match worker {
                                Worker::Lifecycle => {
                                    orch.reap_once().await?;
                                    orch.enforce_locks_once().await
                                }
                                Worker::Status => orch.reconcile_once().await,
                                Worker::Cleanup => orch.cleanup_once().await,
                                Worker::Recovery => orch.recover_once().await,
                            }
                        } => result,
                    };
                    match result {
                        Ok(()) => { ready.fetch_or(bit, Ordering::Release); }
                        Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_) | Error::AlreadyExists(_))) => {
                            ready.fetch_and(!bit, Ordering::Release);
                            tracing::warn!(?worker, %error, "Pathways worker dependency unavailable");
                        }
                        Err(error) => return Err(error),
                    }
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(interval) => {}
                    }
                }
            });
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            joined = tasks.join_next() => match joined {
                Some(Ok(Err(error))) => Err(error),
                Some(Err(error)) => Err(Error::internal(format!("Pathways worker join: {error}"))),
                _ => Err(Error::unavailable("Pathways worker exited unexpectedly")),
            },
        };
        stop.cancel();
        while let Some(joined) = tasks.join_next().await {
            if let Err(error) = joined { tracing::warn!(%error, "Pathways worker shutdown join failed"); }
        }
        result
    }
}

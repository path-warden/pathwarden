//! Root authority owns the autonomous resource driver through its joined stop proof.
use pw_errs::{Error, Result};
use pw_session::guard::SessionGuard;
use std::{future::Future, sync::Arc};
use tokio::{sync::{oneshot, Mutex}, task::JoinHandle};
use tokio_util::sync::CancellationToken;

type Driver = Arc<Mutex<Option<JoinHandle<Result<()>>>>>;

pub(crate) struct RuntimeLease {
    cancel: CancellationToken,
    // Retained even if the guard's bounded cleanup wait expires. Dropping an await must
    // neither abort physical cleanup nor detach its only join handle.
    _driver: Driver,
    guard: Mutex<GuardJoin>,
}

struct GuardJoin {
    task: Option<JoinHandle<Result<Result<()>>>>,
    stopped: Option<std::result::Result<(), String>>,
}

impl RuntimeLease {
    /// `work` owns preparation, the live VM/engine, and their cleanup. Its output is
    /// exclusively the physical stop proof, not the reason the VM stopped. It must
    /// observe this guard's cancellation token and retain failed cleanup receipts.
    pub fn start(guard: SessionGuard, work: impl Future<Output = Result<()>> + Send + 'static) -> Self {
        let cancel = guard.cancellation_token();
        let (finished, observe) = oneshot::channel();
        let driver = Arc::new(Mutex::new(Some(tokio::spawn(async move {
            let stopped = work.await;
            let _ = finished.send(());
            stopped
        }))));
        let owned = driver.clone();
        let stop = cancel.clone();
        let guard = guard.with_cleanup(async move {
            stop.cancel();
            let mut task = owned.lock().await;
            let result = match task.as_mut() {
                Some(task) => task.await,
                None => return Err(Error::unavailable("runtime resource stop proof was already consumed")),
            };
            task.take();
            result.map_err(|error| Error::unavailable(format!("runtime resource driver failed: {error}")))?
        });
        let task = tokio::spawn(async move {
            guard.run_with_stop_proof(async move {
                observe.await.map_err(|_| Error::unavailable("runtime resource driver exited without completion"))?;
                Err(Error::unavailable("runtime resource owner stopped"))
            }).await
        });
        Self { cancel, _driver: driver, guard: Mutex::new(GuardJoin { task: Some(task), stopped: None }) }
    }

    pub fn is_live(&self) -> bool { !self.cancel.is_cancelled() }

    pub async fn stop(&self) -> Result<()> {
        self.cancel.cancel();
        let mut state = self.guard.lock().await;
        if state.stopped.is_none() {
            let result = match state.task.as_mut() {
                Some(task) => match task.await {
                    // The inner work result may be revocation or VM exit; only the outer
                    // result proves that cleanup and the forwarded STOPPED ACK joined.
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(error.to_string()),
                    Err(error) => Err(format!("runtime guard driver failed: {error}")),
                },
                None => Err("runtime guard join owner is missing".to_owned()),
            };
            state.task.take();
            state.stopped = Some(result);
        }
        match state.stopped.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => {
                // Keep the autonomous driver owned after a bounded guard cleanup failure.
                // Reconciliation, not a fabricated ACK, resolves its durable receipts.
                Err(Error::unavailable(error.clone()))
            }
            None => Err(Error::unavailable("runtime stop remains unproven")),
        }
    }
}

impl Drop for RuntimeLease {
    fn drop(&mut self) { self.cancel.cancel(); }
}

#[cfg(test)]
#[path = "lease_tests.rs"]
mod tests;

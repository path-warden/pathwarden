//! A fully in-process [`VmBackend`] for CI (design.md §3.3; Requirement 3).
//!
//! No external processes, kernel images, or privileges. It advances through the real compute-status
//! states, exposes a connectable in-memory endpoint, and supports deterministic fault injection so
//! the orchestrator's error paths are testable without a hypervisor.

use crate::backend::{EffectFence, VmBackend};
use crate::spec::{Capabilities, ConnectInfo, ImageKind, NetworkMode, PathwaySpec, VmHandle};
use crate::status::ComputeStatus;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::DuplexStream;
use tokio::sync::watch;

/// Deterministic fault injection for the mock (Requirement 3.3).
#[derive(Debug, Clone, Copy, Default)]
pub struct MockControls {
    /// `provision` returns an error.
    pub fail_provision: bool,
    /// `destroy` returns an error (to exercise teardown-failure handling).
    pub fail_destroy: bool,
    /// Delay before the runtime reaches `Ready`; set large to force a readiness timeout.
    pub ready_delay: Duration,
}

struct Inner {
    states: HashMap<String, Arc<watch::Sender<ComputeStatus>>>,
    endpoints: HashMap<String, DuplexStream>,
    echo_tasks: HashMap<String, tokio::task::JoinHandle<()>>,
}

/// In-process mock backend.
pub struct MockBackend {
    name: String,
    controls: MockControls,
    inner: Arc<Mutex<Inner>>,
    counter: Arc<AtomicU64>,
    fence: Option<Arc<dyn EffectFence>>,
}

impl MockBackend {
    /// A mock with no faults injected.
    pub fn new(name: impl Into<String>) -> Self {
        Self::with_controls(name, MockControls::default())
    }

    /// A mock with the given fault-injection controls.
    pub fn with_controls(name: impl Into<String>, controls: MockControls) -> Self {
        MockBackend {
            name: name.into(),
            controls,
            inner: Arc::new(Mutex::new(Inner {
                states: HashMap::new(),
                endpoints: HashMap::new(),
                echo_tasks: HashMap::new(),
            })),
            counter: Arc::new(AtomicU64::new(0)),
            fence: None,
        }
    }

    /// Retrieve the client side of a provisioned runtime's in-memory endpoint (test helper).
    pub fn take_endpoint(&self, handle: &VmHandle) -> Option<DuplexStream> {
        match self.inner.lock() {
            Ok(mut inner) => inner.endpoints.remove(handle.as_str()),
            Err(_) => None,
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>> {
        if let Some(fence) = &self.fence {
            fence.check()?;
        }
        self.inner
            .lock()
            .map_err(|_| Error::internal("mock backend mutex poisoned"))
    }
}

#[async_trait]
impl VmBackend for MockBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn with_fence(&self, fence: Arc<dyn EffectFence>) -> Result<Arc<dyn VmBackend>> {
        fence.check()?;
        Ok(Arc::new(Self {
            name: self.name.clone(),
            controls: self.controls,
            inner: self.inner.clone(),
            counter: self.counter.clone(),
            fence: Some(fence),
        }))
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::KernelRootfs, ImageKind::Oci],
            network_modes: vec![NetworkMode::InMemory, NetworkMode::Tap],
            max_vcpus: 0,
            max_mem_mib: 0,
            max_disk_mib: 0,
            supports_restricted_egress: true,
            supports_snapshot: false,
        }
    }

    async fn provision(&self, _spec: &PathwaySpec) -> Result<VmHandle> {
        if let Some(fence) = &self.fence {
            fence.check()?;
        }
        if self.controls.fail_provision {
            return Err(Error::unavailable("mock: provision fault injected"));
        }
        let id = format!("mock-{}", self.counter.fetch_add(1, Ordering::SeqCst));
        let (sender, _rx) = watch::channel(ComputeStatus::Provisioning);
        let sender = Arc::new(sender);

        // A genuinely connectable endpoint: echo on the guest side, hand the client side out.
        let (guest, client) = tokio::io::duplex(64 * 1024);
        let echo_task = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(guest);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });

        {
            let mut inner = self.lock()?;
            inner.states.insert(id.clone(), sender.clone());
            inner.endpoints.insert(id.clone(), client);
            inner.echo_tasks.insert(id.clone(), echo_task);
        }

        // Advance to Ready: synchronously when there is no delay (deterministic, no dependence on a
        // background task being scheduled), otherwise after the configured delay.
        let delay = self.controls.ready_delay;
        if delay.is_zero() {
            sender.send_replace(ComputeStatus::Ready);
        } else {
            let ready_sender = sender.clone();
            let fence = self.fence.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                if fence.as_ref().is_some_and(|fence| fence.check().is_err()) {
                    return;
                }
                let _ = ready_sender.send_if_modified(|status| {
                    if *status == ComputeStatus::Provisioning {
                        *status = ComputeStatus::Ready;
                        true
                    } else {
                        false
                    }
                });
            });
        }

        Ok(VmHandle::new(id))
    }

    async fn start(&self, handle: &VmHandle) -> Result<()> {
        let inner = self.lock()?;
        if inner.states.contains_key(handle.as_str()) {
            Ok(())
        } else {
            Err(Error::not_found(format!(
                "mock: unknown handle {}",
                handle.0
            )))
        }
    }

    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        let mut rx = {
            let inner = self.lock()?;
            inner
                .states
                .get(handle.as_str())
                .map(|s| s.subscribe())
                .ok_or_else(|| Error::not_found(format!("mock: unknown handle {}", handle.0)))?
        };
        loop {
            if let Some(fence) = &self.fence {
                fence.check()?;
            }
            if *rx.borrow() == ComputeStatus::Ready {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::unavailable("mock: wait_ready deadline elapsed"));
            }
            match tokio::time::timeout(deadline - now, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return Err(Error::unavailable("mock: runtime gone")),
                Err(_) => return Err(Error::unavailable("mock: wait_ready deadline elapsed")),
            }
        }
    }

    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        let inner = self.lock()?;
        if inner.states.contains_key(handle.as_str()) {
            Ok(ConnectInfo {
                tunnel_key: format!("pathway/{}", handle.0),
            })
        } else {
            Err(Error::not_found(format!(
                "mock: unknown handle {}",
                handle.0
            )))
        }
    }

    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        let inner = self.lock()?;
        match inner.states.get(handle.as_str()) {
            Some(s) => Ok(*s.borrow()),
            // A handle the backend no longer knows about reads as failed (drives reconcile).
            None => Ok(ComputeStatus::Failed),
        }
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        if self.controls.fail_destroy {
            return Err(Error::unavailable("mock: destroy fault injected"));
        }
        let (echo_task, endpoint) = {
            let mut inner = self.lock()?;
            if let Some(sender) = inner.states.get(handle.as_str()) {
                sender.send_replace(ComputeStatus::Terminated);
            }
            (
                inner.echo_tasks.remove(handle.as_str()),
                inner.endpoints.remove(handle.as_str()),
            )
        };
        // Dropping the retained endpoint and aborting its echo task closes the runtime connection.
        drop(endpoint);
        if let Some(task) = echo_task {
            task.abort();
        }
        // Idempotent: an unknown handle is a no-op success.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{EgressPolicy, ImageSource};
    use pw_test_support::{required, TestResult};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn spec() -> PathwaySpec {
        PathwaySpec {
            backend: "mock".into(),
            image: ImageSource::KernelRootfs {
                kernel: "k".into(),
                rootfs: "r".into(),
            },
            vcpus: 1,
            mem_mib: 256,
            disk_mib: 512,
            network: NetworkMode::InMemory,
            egress: EgressPolicy::unrestricted(),
            labels: BTreeMap::new(),
            ttl_secs: 60,
            identity: None,
        }
    }

    #[tokio::test]
    async fn provision_reaches_ready_and_endpoint_echoes() -> TestResult {
        let be = MockBackend::new("mock");
        let h = be.provision(&spec()).await?;
        be.start(&h).await?;
        be.wait_ready(&h, Instant::now() + Duration::from_secs(2))
            .await?;
        assert_eq!(be.status(&h).await?, ComputeStatus::Ready);

        let mut ep = required(be.take_endpoint(&h), "mock endpoint")?;
        ep.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        ep.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        Ok(())
    }

    #[tokio::test]
    async fn fail_provision_injects_error() {
        let be = MockBackend::with_controls(
            "mock",
            MockControls {
                fail_provision: true,
                ..Default::default()
            },
        );
        assert!(be.provision(&spec()).await.is_err());
    }

    #[tokio::test]
    async fn ready_delay_forces_wait_ready_timeout() -> TestResult {
        let be = MockBackend::with_controls(
            "mock",
            MockControls {
                ready_delay: Duration::from_secs(30),
                ..Default::default()
            },
        );
        let h = be.provision(&spec()).await?;
        let r = be
            .wait_ready(&h, Instant::now() + Duration::from_millis(50))
            .await;
        assert!(r.is_err(), "should time out before the 30s ready delay");
        Ok(())
    }

    #[tokio::test]
    async fn destroy_without_watcher_persists_terminated_status() -> TestResult {
        let be = MockBackend::new("mock");
        let h = be.provision(&spec()).await?;

        be.destroy(&h).await?;

        assert_eq!(be.status(&h).await?, ComputeStatus::Terminated);
        Ok(())
    }

    #[tokio::test]
    async fn destroy_closes_client_endpoint() -> TestResult {
        let be = MockBackend::new("mock");
        let h = be.provision(&spec()).await?;
        let mut endpoint = required(be.take_endpoint(&h), "mock endpoint")?;

        be.destroy(&h).await?;

        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), endpoint.read(&mut buf)).await??;
        assert_eq!(read, 0, "destroy should close the client endpoint");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_readiness_does_not_revive_terminated_runtime() -> TestResult {
        let be = MockBackend::with_controls(
            "mock",
            MockControls {
                ready_delay: Duration::from_secs(60),
                ..Default::default()
            },
        );
        let h = be.provision(&spec()).await?;
        be.destroy(&h).await?;
        assert_eq!(be.status(&h).await?, ComputeStatus::Terminated);

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(be.status(&h).await?, ComputeStatus::Terminated);
        Ok(())
    }

    #[tokio::test]
    async fn mock_passes_conformance_suite() -> TestResult {
        let be = MockBackend::new("mock");
        crate::conformance::run_conformance(&be).await?;
        Ok(())
    }

    #[tokio::test]
    async fn destroy_is_idempotent_and_can_fail() -> TestResult {
        let be = MockBackend::new("mock");
        let h = be.provision(&spec()).await?;
        be.destroy(&h).await?;
        be.destroy(&h).await?; // second destroy is a no-op success
        be.destroy(&VmHandle::new("never")).await?; // unknown handle: success

        let be = MockBackend::with_controls(
            "mock",
            MockControls {
                fail_destroy: true,
                ..Default::default()
            },
        );
        let h = be.provision(&spec()).await?;
        assert!(be.destroy(&h).await.is_err());
        Ok(())
    }
}

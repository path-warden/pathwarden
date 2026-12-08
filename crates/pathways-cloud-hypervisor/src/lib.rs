//! `pw-pathways-cloud-hypervisor` — Cloud Hypervisor [`VmBackend`] (specs/pathways §3.12;
//! Requirement 14).
//!
//! Cloud Hypervisor exposes an HTTP REST API on a per-VM Unix socket, structurally very close to
//! Firecracker: `PUT /api/v1/vm.create` with the full VM config, then `PUT /api/v1/vm.boot`. This
//! adapter drives that API; it compiles everywhere and runs on Linux with KVM. Conformance is
//! env-gated (`PATHWAYS_CH_TEST=1`). It drops into the orchestrator's registry with no core changes.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{
    Capabilities, ComputeStatus, ConnectInfo, ImageKind, ImageSource, NetworkMode, PathwaySpec,
    VmBackend, VmHandle,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;

/// Static configuration for the Cloud Hypervisor backend.
#[derive(Debug, Clone)]
pub struct CloudHypervisorConfig {
    pub binary: String,
    pub run_dir: String,
}

impl Default for CloudHypervisorConfig {
    fn default() -> Self {
        CloudHypervisorConfig {
            binary: "cloud-hypervisor".into(),
            run_dir: "/run/pathways-ch".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChHandle {
    id: String,
    socket: String,
    pid: u32,
}

impl ChHandle {
    fn encode(&self) -> Result<VmHandle> {
        Ok(VmHandle::new(
            serde_json::to_string(self).map_err(|e| Error::internal(format!("ch handle: {e}")))?,
        ))
    }
    fn decode(h: &VmHandle) -> Result<ChHandle> {
        serde_json::from_str(h.as_str())
            .map_err(|e| Error::bad_parameter(format!("ch handle decode: {e}")))
    }
}

/// The Cloud Hypervisor backend.
pub struct CloudHypervisorBackend {
    config: CloudHypervisorConfig,
    counter: AtomicU64,
}

impl CloudHypervisorBackend {
    pub fn new(config: CloudHypervisorConfig) -> Self {
        CloudHypervisorBackend {
            config,
            counter: AtomicU64::new(0),
        }
    }
}

async fn ch_put(socket: &str, path: &str, body: &[u8]) -> Result<bool> {
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|e| Error::unavailable(format!("ch socket {socket}: {e}")))?;
    let head = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("ch write: {e}")))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| Error::unavailable(format!("ch write body: {e}")))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("ch flush: {e}")))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| Error::unavailable(format!("ch read: {e}")))?;
    let text = String::from_utf8_lossy(&buf);
    Ok(text.starts_with("HTTP/1.1 2") || text.starts_with("HTTP/1.0 2"))
}

#[async_trait]
impl VmBackend for CloudHypervisorBackend {
    fn name(&self) -> &str {
        "cloud-hypervisor"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::KernelRootfs],
            network_modes: vec![NetworkMode::Tap],
            max_vcpus: 254,
            max_mem_mib: 524_288,
            max_disk_mib: 2_097_152,
            supports_restricted_egress: true,
            supports_snapshot: true,
        }
    }

    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle> {
        let (kernel, rootfs) = match &spec.image {
            ImageSource::KernelRootfs { kernel, rootfs } => (kernel.clone(), rootfs.clone()),
            ImageSource::Oci(_) => {
                return Err(Error::bad_parameter(
                    "cloud-hypervisor requires kernel+rootfs",
                ))
            }
        };
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let id = format!("ch-{n}");
        let socket = format!("{}/{id}.sock", self.config.run_dir);
        match tokio::fs::remove_file(&socket).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "remove stale ch socket: {error}"
                )))
            }
        }

        let child = Command::new(&self.config.binary)
            .args(["--api-socket", &socket])
            .spawn()
            .map_err(|e| Error::unavailable(format!("spawn cloud-hypervisor: {e}")))?;
        let pid = child
            .id()
            .ok_or_else(|| Error::internal("cloud-hypervisor child has no process id"))?;
        // Detach without leaking the Child (tokio does not kill on drop).
        drop(child);

        for _ in 0..50 {
            if tokio::fs::metadata(&socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let vm_config = serde_json::json!({
            "cpus": {"boot_vcpus": spec.vcpus.max(1), "max_vcpus": spec.vcpus.max(1)},
            "memory": {"size": (spec.mem_mib.max(128) as u64) * 1024 * 1024},
            "payload": {"kernel": kernel, "cmdline": "console=ttyS0 reboot=k panic=1"},
            "disks": [{"path": rootfs}],
            "net": [{"tap": format!("ch{n}tap")}],
        });
        let create_error = match ch_put(
            &socket,
            "/api/v1/vm.create",
            vm_config.to_string().as_bytes(),
        )
        .await
        {
            Ok(true) => None,
            Ok(false) => Some(Error::unavailable("cloud-hypervisor vm.create failed")),
            Err(error) => Some(error),
        };
        if let Some(error) = create_error {
            if let Err(cleanup_error) = kill_pid(pid).await {
                tracing::warn!(%cleanup_error, pid, "failed to stop cloud-hypervisor after create failure");
            }
            if let Err(cleanup_error) = remove_socket(&socket).await {
                tracing::warn!(%cleanup_error, socket, "failed to remove cloud-hypervisor socket after create failure");
            }
            return Err(error);
        }
        ChHandle { id, socket, pid }.encode()
    }

    async fn start(&self, handle: &VmHandle) -> Result<()> {
        let h = ChHandle::decode(handle)?;
        if ch_put(&h.socket, "/api/v1/vm.boot", b"").await? {
            Ok(())
        } else {
            Err(Error::unavailable("cloud-hypervisor vm.boot failed"))
        }
    }

    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        let h = ChHandle::decode(handle)?;
        loop {
            if !pid_alive(h.pid) {
                return Err(Error::unavailable("cloud-hypervisor process exited"));
            }
            if ch_put(&h.socket, "/api/v1/vm.ping", b"").await? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Error::unavailable("cloud-hypervisor readiness deadline"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        let h = ChHandle::decode(handle)?;
        Ok(ConnectInfo {
            tunnel_key: format!("pathway/{}", h.id),
        })
    }

    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        let h = ChHandle::decode(handle)?;
        if pid_alive(h.pid) {
            Ok(ComputeStatus::Ready)
        } else {
            Ok(ComputeStatus::Failed)
        }
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        let h = ChHandle::decode(handle)?;
        if let Err(error) = ch_put(&h.socket, "/api/v1/vm.shutdown", b"").await {
            tracing::debug!(%error, "cloud-hypervisor graceful shutdown unavailable; forcing stop");
        }
        let process_result = kill_pid(h.pid).await;
        let socket_result = remove_socket(&h.socket).await;
        process_result?;
        socket_result?;
        Ok(())
    }
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    match std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
    {
        Ok(status) => status.success(),
        Err(_) => false,
    }
}

async fn kill_pid(pid: u32) -> Result<()> {
    if pid == 0 || !pid_alive(pid) {
        return Ok(());
    }
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .map_err(|e| Error::unavailable(format!("kill cloud-hypervisor {pid}: {e}")))?;
    if status.success() || !pid_alive(pid) {
        Ok(())
    } else {
        Err(Error::unavailable(format!(
            "kill cloud-hypervisor {pid} exited with {status}"
        )))
    }
}

async fn remove_socket(path: &str) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::unavailable(format!("remove socket {path}: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn capabilities_and_handle() -> TestResult {
        let be = CloudHypervisorBackend::new(CloudHypervisorConfig::default());
        assert_eq!(be.name(), "cloud-hypervisor");
        assert!(be
            .capabilities()
            .image_kinds
            .contains(&ImageKind::KernelRootfs));
        assert!(be.capabilities().supports_snapshot);
        let h = ChHandle {
            id: "ch-1".into(),
            socket: "/run/x.sock".into(),
            pid: 42,
        };
        assert_eq!(ChHandle::decode(&h.encode()?)?.pid, 42);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Cloud Hypervisor and KVM; owned by the Task 16 runtime runner"]
    async fn ch_conformance_gated() -> TestResult {
        let be = CloudHypervisorBackend::new(CloudHypervisorConfig::default());
        pw_pathways::run_conformance(&be).await?;
        Ok(())
    }
}

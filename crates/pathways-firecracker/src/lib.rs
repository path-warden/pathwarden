//! `pw-pathways-firecracker` — the Firecracker reference [`VmBackend`] (specs/pathways §3.4;
//! Requirement 4, 8).
//!
//! Drives the Firecracker REST API over a per-VM Unix socket: spawn the process, configure the guest
//! (machine config, boot source, rootfs drive, tap network interface), inject the delegated identity
//! via MMDS, and start the instance. Teardown kills the process and releases the socket + tap
//! idempotently. Compiles on all platforms; runs on Linux with KVM. Conformance is env-gated
//! (`PATHWAYS_FC_TEST=1`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod http;
mod net;

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{
    Capabilities, ComputeStatus, ConnectInfo, ImageKind, ImageSource, NetworkMode, PathwaySpec,
    VmBackend, VmHandle,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::process::Command;

/// Static configuration for the Firecracker backend (paths + a host networking base).
#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    /// Path to the `firecracker` binary.
    pub binary: String,
    /// Directory for per-VM API sockets.
    pub run_dir: String,
    /// Host CIDR template assigned to each VM's tap (the host side), e.g. `172.16.0.1/30`.
    pub host_cidr: String,
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        FirecrackerConfig {
            binary: "firecracker".into(),
            run_dir: "/run/pathways".into(),
            host_cidr: "172.16.0.1/30".into(),
        }
    }
}

/// The per-VM handle, serialized into [`VmHandle`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FcHandle {
    id: String,
    socket: String,
    tap: String,
    pid: u32,
}

impl FcHandle {
    fn encode(&self) -> Result<VmHandle> {
        let json = serde_json::to_string(self)
            .map_err(|e| Error::internal(format!("fc handle encode: {e}")))?;
        Ok(VmHandle::new(json))
    }
    fn decode(h: &VmHandle) -> Result<FcHandle> {
        serde_json::from_str(h.as_str())
            .map_err(|e| Error::bad_parameter(format!("fc handle decode: {e}")))
    }
}

/// The Firecracker backend.
pub struct FirecrackerBackend {
    config: FirecrackerConfig,
    counter: AtomicU64,
}

impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig) -> Self {
        FirecrackerBackend {
            config,
            counter: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl VmBackend for FirecrackerBackend {
    fn name(&self) -> &str {
        "firecracker"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::KernelRootfs],
            network_modes: vec![NetworkMode::Tap],
            max_vcpus: 32,
            max_mem_mib: 131_072,
            max_disk_mib: 1_048_576,
            supports_restricted_egress: true,
            supports_snapshot: false,
        }
    }

    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle> {
        let (kernel, rootfs) = match &spec.image {
            ImageSource::KernelRootfs { kernel, rootfs } => (kernel.clone(), rootfs.clone()),
            ImageSource::Oci(_) => {
                return Err(Error::bad_parameter(
                    "firecracker requires a kernel+rootfs image",
                ))
            }
        };
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let id = format!("fc-{n}");
        let socket = format!("{}/{id}.sock", self.config.run_dir);
        let tap = format!("fc{n}tap");

        // Networking first so a failure tears down before we spawn anything (Requirement 8.4).
        if let Err(e) = net::create_tap(&tap, &self.config.host_cidr).await {
            if let Err(cleanup_error) = net::delete_tap(&tap).await {
                tracing::warn!(%cleanup_error, tap, "failed to clean up tap after creation failure");
            }
            return Err(e);
        }

        // Spawn the Firecracker process bound to a fresh API socket.
        remove_socket(&socket).await?;
        let child = Command::new(&self.config.binary)
            .args(["--api-sock", &socket])
            .spawn()
            .map_err(|e| Error::unavailable(format!("spawn firecracker: {e}")))?;
        let pid = child
            .id()
            .ok_or_else(|| Error::internal("firecracker child has no process id"))?;
        // Detach: tokio does not kill the process on drop (kill_on_drop is false), so dropping
        // the handle leaves the VM running; teardown reaps it by pid.
        drop(child);

        if let Err(e) = self.configure(&socket, &tap, spec, &kernel, &rootfs).await {
            if let Err(cleanup_error) = net::delete_tap(&tap).await {
                tracing::warn!(%cleanup_error, tap, "failed to clean up tap after configuration failure");
            }
            if let Err(cleanup_error) = kill_pid(pid).await {
                tracing::warn!(%cleanup_error, pid, "failed to stop process after configuration failure");
            }
            if let Err(cleanup_error) = remove_socket(&socket).await {
                tracing::warn!(%cleanup_error, socket, "failed to remove socket after configuration failure");
            }
            return Err(e);
        }

        FcHandle {
            id,
            socket,
            tap,
            pid,
        }
        .encode()
    }

    async fn start(&self, handle: &VmHandle) -> Result<()> {
        let h = FcHandle::decode(handle)?;
        http::put(&h.socket, "/actions", br#"{"action_type":"InstanceStart"}"#).await
    }

    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        // Boot/process liveness only; tunnel-registration readiness is composed by the orchestrator.
        let h = FcHandle::decode(handle)?;
        loop {
            if pid_alive(h.pid) {
                // The instance-info endpoint returning 2xx means the API (and thus the VM) is up.
                let ready = match http::get(&h.socket, "/").await {
                    Ok((ready, _)) => ready,
                    Err(error) => {
                        tracing::debug!(%error, "firecracker readiness probe failed; retrying");
                        false
                    }
                };
                if ready {
                    return Ok(());
                }
            } else {
                return Err(Error::unavailable("firecracker process exited"));
            }
            if Instant::now() >= deadline {
                return Err(Error::unavailable("firecracker readiness deadline elapsed"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        let h = FcHandle::decode(handle)?;
        Ok(ConnectInfo {
            tunnel_key: format!("pathway/{}", h.id),
        })
    }

    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        let h = FcHandle::decode(handle)?;
        if !pid_alive(h.pid) {
            return Ok(ComputeStatus::Failed);
        }
        match http::get(&h.socket, "/").await {
            Ok((true, _)) => Ok(ComputeStatus::Ready),
            Ok((false, _)) | Err(_) => Ok(ComputeStatus::Failed),
        }
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        // Idempotent: kill the process (if any), release the tap, remove the socket.
        let h = FcHandle::decode(handle)?;
        let process_result = kill_pid(h.pid).await;
        let tap_result = net::delete_tap(&h.tap).await;
        let socket_result = remove_socket(&h.socket).await;
        process_result?;
        tap_result?;
        socket_result?;
        Ok(())
    }
}

impl FirecrackerBackend {
    async fn configure(
        &self,
        socket: &str,
        tap: &str,
        spec: &PathwaySpec,
        kernel: &str,
        rootfs: &str,
    ) -> Result<()> {
        // Wait briefly for the API socket to appear.
        for _ in 0..50 {
            if tokio::fs::metadata(socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let machine = serde_json::json!({
            "vcpu_count": spec.vcpus.max(1),
            "mem_size_mib": spec.mem_mib.max(128),
        });
        http::put(socket, "/machine-config", machine.to_string().as_bytes()).await?;

        let boot = serde_json::json!({
            "kernel_image_path": kernel,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off",
        });
        http::put(socket, "/boot-source", boot.to_string().as_bytes()).await?;

        let drive = serde_json::json!({
            "drive_id": "rootfs",
            "path_on_host": rootfs,
            "is_root_device": true,
            "is_read_only": false,
        });
        http::put(socket, "/drives/rootfs", drive.to_string().as_bytes()).await?;

        let netif = serde_json::json!({
            "iface_id": "eth0",
            "host_dev_name": tap,
        });
        http::put(
            socket,
            "/network-interfaces/eth0",
            netif.to_string().as_bytes(),
        )
        .await?;

        // Inject the delegated identity + agent config via MMDS (no static secret on disk).
        if let Some(identity) = &spec.identity {
            let mmds = serde_json::json!({
                "pathways": {
                    "cert_pem": identity.cert_pem,
                    "key_pem": identity.key_pem,
                    "ca_pem": identity.ca_pem,
                    "proxy_addr": identity.proxy_addr,
                    "proxy_sni": identity.proxy_sni,
                    "pathway_id": identity.pathway_id,
                }
            });
            http::put(socket, "/mmds", mmds.to_string().as_bytes()).await?;
        }
        Ok(())
    }
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // `kill -0` probes existence without signaling.
    match std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
    {
        Ok(status) => status.success(),
        Err(_) => false,
    }
}

async fn kill_pid(pid: u32) -> Result<()> {
    if pid == 0 {
        return Ok(());
    }
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .map_err(|e| Error::unavailable(format!("kill process {pid}: {e}")))?;
    if status.success() || !pid_alive(pid) {
        Ok(())
    } else {
        Err(Error::unavailable(format!(
            "kill process {pid} exited with {status}"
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
    fn handle_roundtrips() -> TestResult {
        let h = FcHandle {
            id: "fc-1".into(),
            socket: "/run/x.sock".into(),
            tap: "fc1tap".into(),
            pid: 1234,
        };
        let encoded = h.encode()?;
        let decoded = FcHandle::decode(&encoded)?;
        assert_eq!(decoded.id, "fc-1");
        assert_eq!(decoded.pid, 1234);
        Ok(())
    }

    #[test]
    fn capabilities_declare_kernel_rootfs_and_tap() {
        let be = FirecrackerBackend::new(FirecrackerConfig::default());
        let caps = be.capabilities();
        assert!(caps.image_kinds.contains(&ImageKind::KernelRootfs));
        assert!(caps.network_modes.contains(&NetworkMode::Tap));
        assert!(caps.supports_restricted_egress);
    }

    #[test]
    fn oci_image_rejected_by_capability() {
        use pw_pathways::EgressPolicy;
        let be = FirecrackerBackend::new(FirecrackerConfig::default());
        let spec = PathwaySpec {
            backend: "firecracker".into(),
            image: ImageSource::Oci("img".into()),
            vcpus: 1,
            mem_mib: 256,
            disk_mib: 512,
            network: NetworkMode::Tap,
            egress: EgressPolicy::unrestricted(),
            labels: Default::default(),
            ttl_secs: 60,
            identity: None,
        };
        assert!(spec.validate_against(&be.capabilities()).is_err());
    }

    /// Env-gated live conformance (needs a real `firecracker` binary, KVM, and a kernel+rootfs).
    /// Mirrors how `backend-pg`/`backend-dynamo` gate their live suites.
    #[tokio::test]
    #[ignore = "requires Firecracker and KVM; owned by the Task 16 runtime runner"]
    async fn firecracker_conformance_gated() -> TestResult {
        let be = FirecrackerBackend::new(FirecrackerConfig::default());
        pw_pathways::run_conformance(&be).await?;
        Ok(())
    }
}

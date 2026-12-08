//! `pw-pathways-qemu` — QEMU [`VmBackend`] driven via QMP (specs/pathways §3.12; Requirement 14).
//!
//! QEMU is launched with a QMP control socket (`-qmp unix:<sock>,server,nowait`); the VM is
//! configured entirely through launch arguments, and lifecycle/queries go over QMP (a line-delimited
//! JSON protocol: negotiate with `qmp_capabilities`, then `query-status`, `quit`, …). Compiles
//! everywhere, runs on Linux with KVM. Conformance is env-gated (`PATHWAYS_QEMU_TEST=1`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{
    Capabilities, ComputeStatus, ConnectInfo, ImageKind, ImageSource, NetworkMode, PathwaySpec,
    VmBackend, VmHandle,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

/// Static configuration for the QEMU backend.
#[derive(Debug, Clone)]
pub struct QemuConfig {
    /// QEMU system binary (e.g. `qemu-system-x86_64`).
    pub binary: String,
    pub run_dir: String,
}

impl Default for QemuConfig {
    fn default() -> Self {
        QemuConfig {
            binary: "qemu-system-x86_64".into(),
            run_dir: "/run/pathways-qemu".into(),
        }
    }
}

fn encode_handle(id: &str, socket: &str, pid: u32) -> VmHandle {
    VmHandle::new(format!("{id}|{socket}|{pid}"))
}

fn decode_handle(h: &VmHandle) -> Result<(String, String, u32)> {
    let parts: Vec<&str> = h.as_str().splitn(3, '|').collect();
    match parts.as_slice() {
        [id, socket, pid] => Ok((
            id.to_string(),
            socket.to_string(),
            pid.parse()
                .map_err(|error| Error::bad_parameter(format!("malformed qemu pid: {error}")))?,
        )),
        _ => Err(Error::bad_parameter("malformed qemu handle")),
    }
}

/// The QEMU backend.
pub struct QemuBackend {
    config: QemuConfig,
    counter: AtomicU64,
}

impl QemuBackend {
    pub fn new(config: QemuConfig) -> Self {
        QemuBackend {
            config,
            counter: AtomicU64::new(0),
        }
    }
}

/// Open the QMP socket and complete the capabilities negotiation, then run `command` and return the
/// raw reply line.
async fn qmp(socket: &str, command: &str) -> Result<String> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| Error::unavailable(format!("qmp connect {socket}: {e}")))?;
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    // Greeting.
    lines
        .next_line()
        .await
        .map_err(|e| Error::unavailable(format!("qmp greeting: {e}")))?
        .ok_or_else(|| Error::unavailable("qmp: no greeting"))?;
    // Negotiate.
    write
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
        .await
        .map_err(|e| Error::unavailable(format!("qmp caps: {e}")))?;
    lines
        .next_line()
        .await
        .map_err(|e| Error::unavailable(format!("qmp capabilities reply: {e}")))?
        .ok_or_else(|| Error::unavailable("qmp: no capabilities reply"))?;
    // The actual command.
    write
        .write_all(format!("{command}\n").as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("qmp cmd: {e}")))?;
    match lines.next_line().await {
        Ok(Some(line)) => Ok(line),
        _ => Err(Error::unavailable("qmp: no reply")),
    }
}

#[async_trait]
impl VmBackend for QemuBackend {
    fn name(&self) -> &str {
        "qemu"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::KernelRootfs],
            network_modes: vec![NetworkMode::Tap, NetworkMode::UserMode],
            max_vcpus: 255,
            max_mem_mib: 1_048_576,
            max_disk_mib: 8_388_608,
            supports_restricted_egress: true,
            supports_snapshot: true,
        }
    }

    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle> {
        let (kernel, rootfs) = match &spec.image {
            ImageSource::KernelRootfs { kernel, rootfs } => (kernel.clone(), rootfs.clone()),
            ImageSource::Oci(_) => return Err(Error::bad_parameter("qemu requires kernel+rootfs")),
        };
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let id = format!("qemu-{n}");
        let socket = format!("{}/{id}.qmp", self.config.run_dir);
        match tokio::fs::remove_file(&socket).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "remove stale qmp socket: {error}"
                )))
            }
        }

        // Configure the whole VM via launch args; QMP socket for control. `-S` starts paused so
        // `start` (cont) boots it.
        let child = Command::new(&self.config.binary)
            .args([
                "-machine",
                "accel=kvm",
                "-smp",
                &spec.vcpus.max(1).to_string(),
                "-m",
                &spec.mem_mib.max(128).to_string(),
                "-kernel",
                &kernel,
                "-drive",
                &format!("file={rootfs},if=virtio,format=raw"),
                "-append",
                "console=ttyS0 reboot=k panic=1",
                "-netdev",
                &format!("tap,id=net0,ifname=qemu{n}tap,script=no,downscript=no"),
                "-device",
                "virtio-net,netdev=net0",
                "-qmp",
                &format!("unix:{socket},server,nowait"),
                "-nographic",
                "-S",
            ])
            .spawn()
            .map_err(|e| Error::unavailable(format!("spawn qemu: {e}")))?;
        let pid = child
            .id()
            .ok_or_else(|| Error::internal("qemu child has no process id"))?;
        // Detach without leaking the Child (tokio does not kill on drop).
        drop(child);

        for _ in 0..50 {
            if tokio::fs::metadata(&socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Ok(encode_handle(&id, &socket, pid))
    }

    async fn start(&self, handle: &VmHandle) -> Result<()> {
        let (_, socket, _) = decode_handle(handle)?;
        let reply = qmp(&socket, "{\"execute\":\"cont\"}").await?;
        if reply.contains("error") {
            Err(Error::unavailable(format!("qemu cont: {reply}")))
        } else {
            Ok(())
        }
    }

    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        let (_, socket, pid) = decode_handle(handle)?;
        loop {
            if !pid_alive(pid) {
                return Err(Error::unavailable("qemu process exited"));
            }
            if let Ok(reply) = qmp(&socket, "{\"execute\":\"query-status\"}").await {
                if reply.contains("\"running\"") {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(Error::unavailable("qemu readiness deadline"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        let (id, _, _) = decode_handle(handle)?;
        Ok(ConnectInfo {
            tunnel_key: format!("pathway/{id}"),
        })
    }

    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        let (_, _, pid) = decode_handle(handle)?;
        if pid_alive(pid) {
            Ok(ComputeStatus::Ready)
        } else {
            Ok(ComputeStatus::Failed)
        }
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        let (_, socket, pid) = decode_handle(handle)?;
        let _ = qmp(&socket, "{\"execute\":\"quit\"}").await;
        let _ = kill_pid(pid).await;
        let _ = tokio::fs::remove_file(&socket).await;
        Ok(())
    }
}

fn pid_alive(pid: u32) -> bool {
    pid != 0
        && std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

async fn kill_pid(pid: u32) -> Result<()> {
    if pid != 0 {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn capabilities_and_handle() -> TestResult {
        let be = QemuBackend::new(QemuConfig::default());
        assert_eq!(be.name(), "qemu");
        assert!(be
            .capabilities()
            .network_modes
            .contains(&NetworkMode::UserMode));
        let h = encode_handle("qemu-3", "/run/x.qmp", 99);
        let (id, sock, pid) = decode_handle(&h)?;
        assert_eq!(
            (id.as_str(), sock.as_str(), pid),
            ("qemu-3", "/run/x.qmp", 99)
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires QEMU and KVM; owned by the Task 16 runtime runner"]
    async fn qemu_conformance_gated() -> TestResult {
        let be = QemuBackend::new(QemuConfig::default());
        pw_pathways::run_conformance(&be).await?;
        Ok(())
    }
}

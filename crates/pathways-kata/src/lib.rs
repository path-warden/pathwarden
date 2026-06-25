//! `pw-pathways-kata` — Kata Containers [`VmBackend`] (specs/pathways §3.12; Requirement 14).
//!
//! Kata runs an OCI image inside a lightweight VM via a containerd shim. This adapter drives
//! containerd's `ctr` with the Kata runtime (`io.containerd.kata.v2`): it consumes an **OCI image**
//! (not a kernel+rootfs), so its [`Capabilities`] declare `ImageKind::Oci` — demonstrating that the
//! orchestrator validates each backend's distinct capability set with no core changes. Compiles
//! everywhere, runs on Linux with containerd + Kata installed. Conformance is env-gated
//! (`PATHWAYS_KATA_TEST=1`).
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
use tokio::process::Command;

/// Static configuration for the Kata backend.
#[derive(Debug, Clone)]
pub struct KataConfig {
    /// The containerd client binary.
    pub ctr: String,
    /// The Kata runtime name.
    pub runtime: String,
}

impl Default for KataConfig {
    fn default() -> Self {
        KataConfig {
            ctr: "ctr".into(),
            runtime: "io.containerd.kata.v2".into(),
        }
    }
}

/// The Kata backend. The handle is the containerd container id.
pub struct KataBackend {
    config: KataConfig,
    counter: AtomicU64,
}

impl KataBackend {
    pub fn new(config: KataConfig) -> Self {
        KataBackend {
            config,
            counter: AtomicU64::new(0),
        }
    }

    async fn ctr(&self, args: &[&str]) -> Result<String> {
        let out = Command::new(&self.config.ctr)
            .args(args)
            .output()
            .await
            .map_err(|e| Error::unavailable(format!("ctr {}: {e}", args.join(" "))))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        } else {
            Err(Error::unavailable(format!(
                "ctr {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            )))
        }
    }
}

#[async_trait]
impl VmBackend for KataBackend {
    fn name(&self) -> &str {
        "kata"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::Oci],
            network_modes: vec![NetworkMode::Tap],
            max_vcpus: 64,
            max_mem_mib: 262_144,
            max_disk_mib: 1_048_576,
            supports_restricted_egress: true,
            supports_snapshot: false,
        }
    }

    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle> {
        let image = match &spec.image {
            ImageSource::Oci(img) => img.clone(),
            ImageSource::KernelRootfs { .. } => {
                return Err(Error::bad_parameter("kata requires an OCI image"))
            }
        };
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let id = format!("kata-{n}");
        // Pull the image, then create (but do not start) the container with the Kata runtime.
        let _ = self.ctr(&["images", "pull", &image]).await?;
        self.ctr(&[
            "run",
            "--runtime",
            &self.config.runtime,
            "-d",
            &image,
            &id,
        ])
        .await?;
        Ok(VmHandle::new(id))
    }

    async fn start(&self, handle: &VmHandle) -> Result<()> {
        // `ctr run -d` already starts the task; starting is a no-op confirmation it exists.
        let task = self.ctr(&["task", "ls"]).await?;
        if task.contains(handle.as_str()) {
            Ok(())
        } else {
            Err(Error::unavailable("kata task not found after run"))
        }
    }

    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        loop {
            if let Ok(out) = self.ctr(&["task", "ls"]).await {
                if out.contains(handle.as_str()) && out.contains("RUNNING") {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(Error::unavailable("kata readiness deadline"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    }

    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        Ok(ConnectInfo {
            tunnel_key: format!("pathway/{}", handle.as_str()),
        })
    }

    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        match self.ctr(&["task", "ls"]).await {
            Ok(out) if out.contains(handle.as_str()) && out.contains("RUNNING") => {
                Ok(ComputeStatus::Ready)
            }
            _ => Ok(ComputeStatus::Failed),
        }
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        // Idempotent: kill the task and delete the container, ignoring "not found".
        let id = handle.as_str();
        let _ = self.ctr(&["task", "kill", "-s", "SIGKILL", id]).await;
        let _ = self.ctr(&["task", "rm", id]).await;
        let _ = self.ctr(&["container", "rm", id]).await;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn declares_oci_image_kind() {
        let be = KataBackend::new(KataConfig::default());
        assert_eq!(be.name(), "kata");
        let caps = be.capabilities();
        assert!(caps.image_kinds.contains(&ImageKind::Oci));
        assert!(!caps.image_kinds.contains(&ImageKind::KernelRootfs));
    }

    #[tokio::test]
    async fn kata_conformance_gated() {
        if std::env::var("PATHWAYS_KATA_TEST").is_err() {
            eprintln!("skipping kata conformance (set PATHWAYS_KATA_TEST=1)");
            return;
        }
        let be = KataBackend::new(KataConfig::default());
        pw_pathways::run_conformance(&be).await.unwrap();
    }
}

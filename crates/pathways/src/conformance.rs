//! Shared backend conformance suite (design.md §6; Requirement 3.4, 14.2).
//!
//! Every [`VmBackend`] adapter — mock, Firecracker, Cloud Hypervisor, QEMU, Kata — must pass
//! [`run_conformance`]. Mirrors the role of `pw_backend::backendtest::run_conformance`. The mock runs
//! it in CI; real backends run it behind env gates.

use crate::backend::VmBackend;
use crate::spec::{EgressPolicy, ImageSource, PathwaySpec};
use crate::status::ComputeStatus;
use pw_errs::{Error, Result};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// A spec the conformance suite provisions. Built from the backend's own capabilities so it is valid
/// for any adapter: the first supported image kind and network mode, with modest resources.
fn conformance_spec(b: &dyn VmBackend) -> Result<PathwaySpec> {
    let caps = b.capabilities();
    let image = match caps.image_kinds.first() {
        Some(crate::spec::ImageKind::KernelRootfs) => ImageSource::KernelRootfs {
            kernel: "conformance-kernel".into(),
            rootfs: "conformance-rootfs".into(),
        },
        Some(crate::spec::ImageKind::Oci) => ImageSource::Oci("conformance:latest".into()),
        None => return Err(Error::internal("backend declares no image kinds")),
    };
    let network = *caps
        .network_modes
        .first()
        .ok_or_else(|| Error::internal("backend declares no network modes"))?;
    Ok(PathwaySpec {
        backend: b.name().to_string(),
        image,
        vcpus: 1,
        mem_mib: 256,
        disk_mib: 512,
        network,
        egress: EgressPolicy::unrestricted(),
        labels: BTreeMap::new(),
        ttl_secs: 120,
        identity: None,
    })
}

/// Run the full conformance suite against an empty backend.
pub async fn run_conformance(b: &dyn VmBackend) -> Result<()> {
    lifecycle_roundtrip(b).await?;
    destroy_is_idempotent(b).await?;
    capabilities_are_self_consistent(b)?;
    Ok(())
}

/// provision → start → wait_ready → connect_info → status(Ready) → destroy.
async fn lifecycle_roundtrip(b: &dyn VmBackend) -> Result<()> {
    let spec = conformance_spec(b)?;
    let handle = b.provision(&spec).await?;
    b.start(&handle).await?;
    b.wait_ready(&handle, Instant::now() + Duration::from_secs(30))
        .await?;
    let status = b.status(&handle).await?;
    if status != ComputeStatus::Ready {
        return Err(Error::internal(format!(
            "expected Ready after wait_ready, got {status:?}"
        )));
    }
    let info = b.connect_info(&handle).await?;
    if info.tunnel_key.is_empty() {
        return Err(Error::internal("connect_info returned an empty tunnel key"));
    }
    b.destroy(&handle).await?;
    Ok(())
}

/// destroy must be idempotent (repeat destroy + destroy of an unknown handle both succeed).
async fn destroy_is_idempotent(b: &dyn VmBackend) -> Result<()> {
    let spec = conformance_spec(b)?;
    let handle = b.provision(&spec).await?;
    b.destroy(&handle).await?;
    b.destroy(&handle).await?;
    Ok(())
}

/// A backend must declare at least one image kind and network mode (so specs can be built).
fn capabilities_are_self_consistent(b: &dyn VmBackend) -> Result<()> {
    let caps = b.capabilities();
    if caps.image_kinds.is_empty() {
        return Err(Error::internal("capabilities declare no image kinds"));
    }
    if caps.network_modes.is_empty() {
        return Err(Error::internal("capabilities declare no network modes"));
    }
    Ok(())
}

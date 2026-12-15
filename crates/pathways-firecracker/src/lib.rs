//! Firecracker owns a private userspace-egress link, sandbox, and source-authorized lifetime.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod catalog;
mod http;
mod layers;
mod lease;
mod recovery;
mod runtime;
mod sandbox;
mod self_test;
pub use catalog::CatalogConfig;
pub use sandbox::run_helper as run_sandbox_helper;
pub use sandbox::run_exec_helper as run_sandbox_exec_helper;
pub use self_test::FirecrackerSelfTest;

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{Capabilities, ComputeStatus, ConnectInfo, EffectFence, EgressPolicySnapshot,
    EgressStatus, ImageKind, NetworkMode, PathwaySpec, Placement, RuntimeIdentity, VmBackend, VmHandle};
use pw_pathways_egress::RuntimeAuthority;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::Path, sync::{Arc, Mutex, OnceLock}, time::{Duration, Instant}};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerConfig {
    pub binary: String,
    pub bubblewrap: String,
    /// A delegated cgroup-v2 subtree with cpu, memory, and pids controllers enabled.
    pub cgroup_root: String,
    /// Protected private images, ownership receipts, and per-allocation API directories.
    pub run_dir: String,
    pub catalog: CatalogConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FcHandle {
    id: String,
    socket: String,
    pid: u32,
    process_start: String,
    layer: layers::LayerHandle,
    runtime: RuntimeIdentity,
    operation_id: String,
}
impl FcHandle {
    fn encode(&self) -> Result<VmHandle> {
        serde_json::to_string(self).map(VmHandle::new).map_err(Error::internal)
    }
    fn decode(handle: &VmHandle) -> Result<Self> {
        serde_json::from_str(handle.as_str()).map_err(|_| Error::access_denied("invalid Firecracker runtime handle"))
    }
}

struct Instance {
    identity: pw_pathways::RecoveryIdentity,
    lease: lease::RuntimeLease,
    ready: OnceLock<runtime::Ready>,
    bootstrap_cleared: tokio::sync::Mutex<bool>,
}
type Instances = Arc<Mutex<HashMap<String, Arc<Instance>>>>;

pub struct FirecrackerBackend {
    config: Arc<FirecrackerConfig>,
    catalog: Arc<catalog::Catalog>,
    layers: Arc<layers::Layers>,
    authority: Arc<dyn RuntimeAuthority>,
    instances: Instances,
    fence: Option<Arc<dyn EffectFence>>,
}
impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig, authority: Arc<dyn RuntimeAuthority>) -> Result<Self> {
        let catalog = Arc::new(catalog::Catalog::load(&config.catalog)?);
        let layers = Arc::new(layers::Layers::open(Path::new(&config.run_dir))?);
        Ok(Self { config: Arc::new(config), catalog, layers, authority,
            instances: Arc::new(Mutex::new(HashMap::new())), fence: None })
    }
    fn fence(&self) -> Result<&dyn EffectFence> {
        self.fence.as_deref().ok_or_else(|| Error::access_denied("Firecracker requires a host operation fence"))
    }
    fn check_fence(&self) -> Result<()> { self.fence()?.check() }
    fn bound_handle(&self, handle: &VmHandle) -> Result<FcHandle> {
        let handle = FcHandle::decode(handle)?;
        if handle.id != handle.layer.id || handle.socket != self.layers.socket(&handle.layer)?
            || handle.runtime.generation != handle.layer.generation {
            return Err(Error::access_denied("runtime handle does not match its private allocation"));
        }
        Ok(handle)
    }
    fn instance(&self, handle: &FcHandle) -> Result<Arc<Instance>> {
        let instances = self.instances.lock().map_err(|_| Error::unavailable("runtime ownership registry poisoned"))?;
        let instance = instances.get(&handle.runtime.pathway_id)
            .ok_or_else(|| Error::unavailable("runtime has no live owner; reconciliation is required"))?;
        if instance.ready.get().is_none_or(|ready| ready.handle != *handle) {
            return Err(Error::access_denied("runtime handle differs from its retained owner"));
        }
        Ok(instance.clone())
    }
    fn live(&self, instance: &Instance) -> Result<()> {
        self.check_fence()?;
        if !instance.lease.is_live() || instance.ready.get().is_none_or(|ready| !ready.engine.status().ready) {
            return Err(Error::unavailable("runtime root or packet engine is not live"));
        }
        Ok(())
    }
    async fn registered(&self, handle: &FcHandle, instance: &Instance) -> Result<bool> {
        self.live(instance)?;
        let (ok, body) = http::get(&handle.socket, "/", self.fence()?).await?;
        if !ok { return Err(Error::unavailable("Firecracker instance state request failed")); }
        let state: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| Error::unavailable("invalid Firecracker instance state"))?;
        if state.get("state").and_then(serde_json::Value::as_str) != Some("Running") { return Ok(false); }
        let ready = instance.ready.get().ok_or_else(|| Error::unavailable("runtime preparation is incomplete"))?;
        let revision = ready.engine.status().revision;
        match self.authority.guest_registered(&handle.runtime, &handle.operation_id, &revision).await {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(error) => return Err(error),
        }
        let mut cleared = instance.bootstrap_cleared.lock().await;
        if !*cleared {
            self.live(instance)?;
            http::put(&handle.socket, "/mmds", b"{}", self.fence()?).await?;
            *cleared = true;
        }
        self.live(instance)?;
        Ok(ready.engine.status().revision == revision)
    }
}

#[async_trait]
impl VmBackend for FirecrackerBackend {
    fn with_fence(&self, fence: Arc<dyn EffectFence>) -> Result<Arc<dyn VmBackend>> {
        Ok(Arc::new(Self { config: self.config.clone(), catalog: self.catalog.clone(), layers: self.layers.clone(),
            authority: self.authority.clone(), instances: self.instances.clone(),
            fence: Some(fence) }))
    }
    fn recovery(&self) -> Option<&dyn pw_pathways::recovery::RuntimeRecovery> {
        Some(self)
    }
    fn name(&self) -> &str { "firecracker" }
    fn capabilities(&self) -> Capabilities {
        Capabilities { image_kinds: vec![ImageKind::KernelRootfs], network_modes: vec![NetworkMode::Tap],
            max_vcpus: 32, max_mem_mib: 131_072, max_disk_mib: 1_048_576,
            supports_restricted_egress: true, supports_snapshot: false }
    }
    async fn provision(&self, _spec: &PathwaySpec) -> Result<VmHandle> {
        Err(Error::access_denied("Firecracker requires an audit-released policy snapshot"))
    }
    async fn provision_released(&self, spec: &PathwaySpec, _placement: &Placement,
        snapshot: &EgressPolicySnapshot, release: &pw_audit::ReleaseRef, audit: &dyn pw_audit::Log) -> Result<VmHandle> {
        audit.check_release(release).await?;
        self.check_fence()?;
        snapshot.validate()?;
        if snapshot.policy != spec.egress || !(1..=32).contains(&spec.vcpus)
            || !(128..=131_072).contains(&spec.mem_mib) || spec.network != NetworkMode::Tap {
            return Err(Error::access_denied("runtime resources or released egress policy mismatch"));
        }
        let identity = RuntimeIdentity::from_spec(spec)?;
        let injected = spec.identity.as_ref().ok_or_else(|| Error::access_denied("missing guest identity"))?;
        if injected.operation_id != release.operation_id {
            return Err(Error::access_denied("guest delegation does not belong to the released operation"));
        }
        // Validate the capsule before allocating any process or namespace.
        let mut capsule = injected.clone();
        capsule.proxy_addr = format!("{}:{}", pw_pathways::runtime::GUEST_GATEWAY_V4, pw_pathways::runtime::GUEST_CONTROL_PORT);
        pw_pathways::GuestBootstrap::from_identity(capsule)?;
        let operation = self.fence.as_ref().ok_or_else(|| Error::access_denied("missing operation fence"))?.clone();
        let (guard, authority) = self.authority.acquire(&identity, &injected.operation_id, &snapshot.revision).await?;
        let root = guard.cancellation_token();
        let attempt = root.clone().drop_guard();
        let id = identity.pathway_id.clone();
        let recovery_identity = pw_pathways::RecoveryIdentity {
            runtime: identity.clone(), provision_operation_id: injected.operation_id.clone(),
        };
        let boot = runtime::Boot { config: self.config.clone(), layers: self.layers.clone(),
            catalog: self.catalog.clone(), fence: runtime::Fence { operation, root },
            identity, operation_id: injected.operation_id.clone() };
        let (ready, result) = tokio::sync::oneshot::channel();
        let instance = {
            let mut instances = self.instances.lock().map_err(|_| Error::unavailable("runtime ownership registry poisoned"))?;
            if instances.contains_key(&id) { return Err(Error::access_denied("runtime allocation already has an owner")); }
            let lease = lease::RuntimeLease::start(guard, boot.run(spec.clone(), snapshot.clone(), authority, ready));
            let instance = Arc::new(Instance { identity: recovery_identity, lease,
                ready: OnceLock::new(), bootstrap_cleared: tokio::sync::Mutex::new(false) });
            instances.insert(id, instance.clone());
            instance
        };
        let ready = result.await.map_err(|_| Error::unavailable("runtime preparation exited without a result"))??;
        let handle = ready.handle.encode()?;
        instance.ready.set(ready).map_err(|_| Error::internal("runtime preparation completed twice"))?;
        self.live(&instance)?;
        attempt.disarm();
        Ok(handle)
    }
    async fn start(&self, handle: &VmHandle) -> Result<()> {
        let handle = self.bound_handle(handle)?;
        let instance = self.instance(&handle)?;
        self.live(&instance)?;
        http::put(&handle.socket, "/actions", br#"{"action_type":"InstanceStart"}"#, self.fence()?).await?;
        self.live(&instance)
    }
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        let handle = self.bound_handle(handle)?;
        let instance = self.instance(&handle)?;
        loop {
            if Instant::now() >= deadline { return Err(Error::unavailable("authenticated guest readiness deadline elapsed")); }
            if tokio::time::timeout_at(deadline.into(), self.registered(&handle, &instance)).await
                .map_err(|_| Error::unavailable("authenticated guest readiness deadline elapsed"))?? { return Ok(()); }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        let handle = self.bound_handle(handle)?;
        let instance = self.instance(&handle)?;
        if !self.registered(&handle, &instance).await? { return Err(Error::unavailable("guest tunnel is not registered")); }
        Ok(ConnectInfo { tunnel_key: format!("pathway/{}", handle.runtime.pathway_id) })
    }
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        let handle = self.bound_handle(handle)?;
        let instance = self.instance(&handle)?;
        if !instance.lease.is_live() { return Ok(ComputeStatus::Terminating); }
        Ok(if self.registered(&handle, &instance).await? { ComputeStatus::Ready } else { ComputeStatus::Provisioning })
    }
    async fn update_egress_released(&self, handle: &VmHandle, expected: &str, snapshot: &EgressPolicySnapshot,
        release: &pw_audit::ReleaseRef, audit: &dyn pw_audit::Log) -> Result<EgressStatus> {
        audit.check_release(release).await?;
        let handle = self.bound_handle(handle)?;
        let instance = self.instance(&handle)?;
        self.live(&instance)?;
        let ready = instance.ready.get().ok_or_else(|| Error::unavailable("runtime preparation is incomplete"))?;
        let status = ready.engine.update(expected.to_owned(), snapshot.clone()).await?;
        self.live(&instance)?;
        Ok(status)
    }
    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        // Destruction is deny-only and must remain possible after an operation fence expires.
        let handle = self.bound_handle(handle)?;
        self.instance(&handle)?.lease.stop().await
    }
}

async fn configure(socket: &str, spec: &PathwaySpec, fence: &dyn EffectFence) -> Result<()> {
    fence.check()?;
    let mut identity = spec.identity.clone().ok_or_else(|| Error::access_denied("guest bootstrap identity is required"))?;
    identity.proxy_addr = format!("{}:{}", pw_pathways::runtime::GUEST_GATEWAY_V4, pw_pathways::runtime::GUEST_CONTROL_PORT);
    let bootstrap = pw_pathways::GuestBootstrap::from_identity(identity)?;
    let digest = pw_pathways::GuestBootstrap::digest(&bootstrap.serialize()?)?;
    let link = pw_pathways_egress::packet::LinkConfig::default();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        fence.check()?;
        match tokio::fs::symlink_metadata(socket).await {
            Ok(metadata) => {
                use std::os::unix::fs::FileTypeExt;
                if !metadata.file_type().is_socket() { return Err(Error::access_denied("runtime API path is not a socket")); }
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && Instant::now() < deadline =>
                tokio::time::sleep(Duration::from_millis(10)).await,
            Err(error) => return Err(Error::unavailable(format!("runtime API socket unavailable: {error}"))),
        }
    }
    let machine = serde_json::json!({"vcpu_count": spec.vcpus, "mem_size_mib": spec.mem_mib});
    http::put(socket, "/machine-config", &serde_json::to_vec(&machine).map_err(Error::internal)?, fence).await?;
    let boot = serde_json::json!({"kernel_image_path": sandbox::KERNEL_PATH,
        "boot_args": format!("console=ttyS0 reboot=k panic=1 pci=off ip={}::{}:255.255.255.0::eth0:off pathwarden.bootstrap_sha256={} pathwarden.pathway_id={} pathwarden.generation={}",
            link.guest_v4, link.gateway_v4, digest, bootstrap.identity.pathway_id, bootstrap.identity.generation)});
    http::put(socket, "/boot-source", &serde_json::to_vec(&boot).map_err(Error::internal)?, fence).await?;
    let drive = serde_json::json!({"drive_id":"rootfs", "path_on_host":sandbox::ROOTFS_PATH,
        "is_root_device":true, "is_read_only":false});
    http::put(socket, "/drives/rootfs", &serde_json::to_vec(&drive).map_err(Error::internal)?, fence).await?;
    let net = serde_json::json!({"iface_id":"eth0", "host_dev_name":"tap-fc", "guest_mac":
        format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", link.guest_mac[0], link.guest_mac[1],
            link.guest_mac[2], link.guest_mac[3], link.guest_mac[4], link.guest_mac[5])});
    http::put(socket, "/network-interfaces/eth0", &serde_json::to_vec(&net).map_err(Error::internal)?, fence).await?;
    http::put(socket, "/mmds/config", br#"{"version":"V2","network_interfaces":["eth0"],"ipv4_address":"169.254.169.254"}"#, fence).await?;
    let document = serde_json::json!({"pathways": bootstrap});
    http::put(socket, "/mmds", &serde_json::to_vec(&document).map_err(Error::internal)?, fence).await
}

#[cfg(test)]
mod catalog_tests;

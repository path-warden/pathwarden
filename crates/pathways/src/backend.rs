//! The `VmBackend` trait and the backend registry (design.md §3.2; Requirements 2.1, 2.5, 2.6).
//!
//! Every VM system implements [`VmBackend`]; the orchestration core drives all of them through this
//! one contract, so local and remote backends are indistinguishable to the core. Backends are
//! resolved by name via [`BackendRegistry`].

use crate::qualification::QualifiedRuntime;
use crate::spec::{Capabilities, ConnectInfo, EgressPolicySnapshot, EgressStatus, PathwaySpec, VmHandle};
use crate::ComputeStatus;
use async_trait::async_trait;
use pw_audit::{Log, ReleaseRef};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

/// A concrete host placement selected during admission.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Placement {
    pub host_id: String,
    pub host_binding: Option<pw_identity::HostBinding>,
    pub capacity: u32,
    pub checks: Vec<pw_backend::Condition>,
}

/// Durable resource usage for one host.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReservationUsage {
    pub pathways: u64,
    pub vcpus: u64,
    pub memory_mib: u64,
    pub disk_mib: u64,
}

/// Stable backend key for durable host usage counters.
pub fn host_usage_key(host_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(host_id.as_bytes());
    format!("/pathway_usage/host/{:x}", hash.finalize())
}

/// Host-local authority checked immediately before each external runtime effect.
///
/// Implementations bind the exclusive journal owner, durable generation, management lease,
/// operation deadline and cancellation. A remote token alone cannot satisfy this interface.
pub trait EffectFence: Send + Sync {
    fn check(&self) -> Result<()>;
}

/// The backend-agnostic VM lifecycle contract (Requirement 2.1). Every method returns [`Result`];
/// implementations never panic.
#[async_trait]
pub trait VmBackend: Send + Sync {
    /// The stable backend name used for registry lookup and audit attribution.
    fn name(&self) -> &str;

    /// Bind one host operation without exposing host ownership details to the orchestrator.
    /// Adapters must explicitly implement per-effect fencing before serving authenticated RPC.
    fn with_fence(&self, _fence: Arc<dyn EffectFence>) -> Result<Arc<dyn VmBackend>> {
        Err(Error::access_denied(
            "backend does not implement host effect fencing",
        ))
    }

    /// Restart recovery is an explicit capability, not inferred from a missing live owner.
    fn recovery(&self) -> Option<&dyn crate::recovery::RuntimeRecovery> {
        None
    }

    /// What this backend supports; the orchestrator validates each spec against it.
    /// Read-only eligible placement metadata. The default is an unbounded local host.
    async fn placements(&self, _spec: &PathwaySpec) -> Result<Vec<Placement>> {
        Ok(vec![Placement {
            host_id: "local".to_owned(),
            host_binding: None,
            capacity: 0,
            checks: Vec::new(),
        }])
    }
    fn capabilities(&self) -> Capabilities;

    /// Materialize (but do not necessarily boot) a runtime; returns its opaque handle.
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;
    /// Audit-gated provisioning hook. Remote implementations must forward the exact reference.
    async fn provision_released(
        &self,
        spec: &PathwaySpec,
        _placement: &Placement,
        _egress: &EgressPolicySnapshot,
        release: &ReleaseRef,
        audit: &dyn Log,
    ) -> Result<VmHandle> {
        audit.check_release(release).await?;
        self.provision(spec).await
    }

    /// Update the running runtime's egress policy after backend proof.
    async fn update_egress_released(
        &self,
        _handle: &VmHandle,
        _expected_revision: &str,
        _snapshot: &EgressPolicySnapshot,
        _release: &ReleaseRef,
        _audit: &dyn Log,
    ) -> Result<EgressStatus> {
        Err(Error::unavailable("egress policy updates are unsupported by this backend"))
    }

    /// Boot the provisioned runtime.
    async fn start_released(
        &self,
        handle: &VmHandle,
        release: &ReleaseRef,
        audit: &dyn Log,
    ) -> Result<()> {
        audit.check_release(release).await?;
        self.start(handle).await
    }

    async fn start(&self, handle: &VmHandle) -> Result<()>;

    /// Block until the runtime is process/boot-ready or `deadline` elapses. (Tunnel-registration
    /// readiness is composed by the orchestrator on top of this — design §3.2.)
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;
    async fn wait_ready_released(
        &self,
        handle: &VmHandle,
        deadline: Instant,
        release: &ReleaseRef,
        audit: &dyn Log,
    ) -> Result<()> {
        audit.check_release(release).await?;
        self.wait_ready(handle, deadline).await
    }

    /// Reachability metadata once the runtime is up.
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn connect_info_released(
        &self,
        handle: &VmHandle,
        release: &ReleaseRef,
        audit: &dyn Log,
    ) -> Result<ConnectInfo> {
        audit.check_release(release).await?;
        self.connect_info(handle).await
    }

    /// The runtime's current compute status as the backend observes it.
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn status_released(
        &self,
        handle: &VmHandle,
        release: &ReleaseRef,
        audit: &dyn Log,
    ) -> Result<ComputeStatus> {
        audit.check_release(release).await?;
        self.status(handle).await
    }

    /// Tear down the runtime and reclaim host resources. MUST be idempotent.
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
    /// Authenticated runtime qualification is unsupported unless an adapter explicitly implements it.
    async fn qualification(&self, _spec: &PathwaySpec) -> Result<Option<QualifiedRuntime>> {
        Ok(None)
    }
}

/// Resolves backends by name. Unknown names fail closed (Requirement 2.6).
#[derive(Default, Clone)]
pub struct BackendRegistry {
    map: HashMap<String, Arc<dyn VmBackend>>,
}

impl BackendRegistry {
    pub fn new() -> Self {
        BackendRegistry {
            map: HashMap::new(),
        }
    }

    /// Register a backend under its own [`VmBackend::name`].
    pub fn register(&mut self, backend: Arc<dyn VmBackend>) {
        self.map.insert(backend.name().to_string(), backend);
    }

    /// Look up a backend by name, or fail with a clear [`Error::BadParameter`].
    pub fn get(&self, name: &str) -> Result<Arc<dyn VmBackend>> {
        self.map
            .get(name)
            .cloned()
            .ok_or_else(|| Error::bad_parameter(format!("unknown backend: {name}")))
    }

    /// Whether a backend is registered under `name`.
    pub fn contains(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    /// The set of registered backend names (sorted for deterministic output).
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.map.keys().cloned().collect();
        names.sort();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;
    use pw_test_support::TestResult;

    #[test]
    fn resolve_registered_backend() -> TestResult {
        let mut reg = BackendRegistry::new();
        reg.register(Arc::new(MockBackend::new("mock")));
        assert!(reg.contains("mock"));
        let be = reg.get("mock")?;
        assert_eq!(be.name(), "mock");
        Ok(())
    }

    #[test]
    fn unknown_backend_is_rejected() {
        let reg = BackendRegistry::new();
        assert!(matches!(reg.get("nope"), Err(Error::BadParameter(_))));
        assert!(!reg.contains("nope"));
    }

    #[test]
    fn names_are_sorted() {
        let mut reg = BackendRegistry::new();
        reg.register(Arc::new(MockBackend::new("zeta")));
        reg.register(Arc::new(MockBackend::new("alpha")));
        assert_eq!(reg.names(), vec!["alpha".to_string(), "zeta".to_string()]);
    }
}

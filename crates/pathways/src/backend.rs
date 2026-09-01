//! The `VmBackend` trait and the backend registry (design.md §3.2; Requirements 2.1, 2.5, 2.6).
//!
//! Every VM system implements [`VmBackend`]; the orchestration core drives all of them through this
//! one contract, so local and remote backends are indistinguishable to the core. Backends are
//! resolved by name via [`BackendRegistry`].

use crate::spec::{Capabilities, ConnectInfo, PathwaySpec, VmHandle};
use crate::status::ComputeStatus;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

/// The backend-agnostic VM lifecycle contract (Requirement 2.1). Every method returns [`Result`];
/// implementations never panic.
#[async_trait]
pub trait VmBackend: Send + Sync {
    /// The stable backend name used for registry lookup and audit attribution.
    fn name(&self) -> &str;

    /// What this backend supports; the orchestrator validates each spec against it.
    fn capabilities(&self) -> Capabilities;

    /// Materialize (but do not necessarily boot) a runtime; returns its opaque handle.
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;

    /// Boot the provisioned runtime.
    async fn start(&self, handle: &VmHandle) -> Result<()>;

    /// Block until the runtime is process/boot-ready or `deadline` elapses. (Tunnel-registration
    /// readiness is composed by the orchestrator on top of this — design §3.2.)
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;

    /// Reachability metadata once the runtime is up.
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;

    /// The runtime's current compute status as the backend observes it.
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;

    /// Tear down the runtime and reclaim host resources. MUST be idempotent.
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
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

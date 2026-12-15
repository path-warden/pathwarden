//! Runtime authority acquisition independent of host transport and VM implementation.
use std::sync::Arc;
use async_trait::async_trait;
use pw_errs::Result;
use pw_pathways::RuntimeIdentity;
use pw_session::guard::SessionGuard;
use crate::EgressAuthority;

#[async_trait]
pub trait RuntimeAuthority: Send + Sync {
    /// Acquire a root whose lifetime is independent of the provisioning RPC deadline.
    /// Its owner must attach and join packet-engine and VM cleanup before returning success.
    async fn acquire(
        &self,
        runtime: &RuntimeIdentity,
        operation_id: &str,
        revision: &str,
    ) -> Result<(SessionGuard, Arc<dyn EgressAuthority>)>;

    /// Prove current authenticated guest registration against the source control plane.
    /// A running process or a previously observed registration cannot satisfy this check.
    /// `false` is an authenticated not-yet-registered result, not a transport/admission failure.
    async fn guest_registered(
        &self,
        runtime: &RuntimeIdentity,
        operation_id: &str,
        revision: &str,
    ) -> Result<bool>;
}

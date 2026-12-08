//! The delegated-identity seam (design.md §3.8; Requirement 9).
//!
//! A Pathway must hold a **short-lived, non-renewable** identity derived from its owner's authority —
//! never a renewable bot credential or a user private key. The orchestrator mints it through a
//! [`Delegator`]; this core trait is implemented by the shared credential authority used by Auth,
//! browser sessions, and the orchestrator.

use async_trait::async_trait;
use pw_errs::Result;
use pw_identity::AuthContext;
use std::time::Duration;

/// A minted credential pair and its finite trust enrollment.
///
/// The enrollment contains the independently-issued recovery material needed to
/// validate the delegated certificate's finite trust view. It intentionally does
/// not implement `Debug` because it carries a private recovery key.
#[derive(Clone)]
pub struct DelegatedCreds {
    pub cert_pem: String,
    pub key_pem: String,
    pub trust: pw_authclient::TrustEnrollment,
}

/// Mints the short-lived delegated identity bound to a Pathway.
#[async_trait]
pub trait Delegator: Send + Sync {
    /// Issue a delegated identity only after durable authorization for this operation.
    async fn delegate(
        &self,
        owner: &AuthContext,
        roles: Vec<String>,
        pathway_id: &str,
        ttl: Duration,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<DelegatedCreds>;
}

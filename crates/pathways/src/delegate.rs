//! The delegated-identity seam (design.md §3.8; Requirement 9).
//!
//! A Pathway must hold a **short-lived, non-renewable** identity derived from its owner's authority —
//! never a renewable bot credential or a user private key. The orchestrator mints it through a
//! [`Delegator`]; the trait lives here in the dependency-light core so backends and the orchestrator
//! share one definition, while the default implementation (which talks to the auth API) lives in the
//! orchestrator service.

use async_trait::async_trait;
use pw_errs::Result;
use pw_identity::CertIdentity;
use std::time::Duration;

/// A minted credential pair (PEM). Mirrors `pw_ca::CertPair` without taking the heavy CA dependency
/// into the core crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedCreds {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
}

/// Mints the short-lived delegated identity bound to a Pathway.
#[async_trait]
pub trait Delegator: Send + Sync {
    /// Issue a non-renewable, bot-name-less credential for `owner`, scoped to `roles` (which the
    /// caller has already constrained to a subset of the owner's roles), bound to `pathway_id`, and
    /// valid for at most `ttl`.
    async fn delegate(
        &self,
        owner: &CertIdentity,
        roles: Vec<String>,
        pathway_id: &str,
        ttl: Duration,
    ) -> Result<DelegatedCreds>;
}

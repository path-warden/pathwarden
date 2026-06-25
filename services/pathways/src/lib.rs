//! `pw-pathways-svc` — the Pathways orchestrator (specs/pathways §3.1; Requirements 1, 6, 9-13).
//!
//! The backend-agnostic control plane for ephemeral compute: it authorizes and quota-checks Pathway
//! creates, mints each Pathway's delegated identity ([`CaDelegator`]), drives the selected
//! [`pw_pathways::VmBackend`] through the lifecycle state machine, persists records via
//! [`pw_backend::Backend`], audits every step, and reclaims runtimes on expiry, lock, or shutdown.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod delegate;
pub mod orchestrator;
pub mod policy;
pub mod readiness;
pub mod record;
pub mod service;

#[cfg(test)]
mod orchestrator_tests;

pub use delegate::CaDelegator;
pub use orchestrator::{CreateReq, Orchestrator, OrchestratorDeps};
pub use policy::{EffectiveLimits, PathwayPolicy};
pub use readiness::{ImmediateReadiness, NeverReady, PoolReadiness, ReadinessProbe};
pub use record::{Pathway, PathwayStore, PATHWAY_PREFIX};
pub use service::PathwaysSvc;

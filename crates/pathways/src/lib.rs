//! `pw-pathways` — the backend-agnostic core of the Pathways ephemeral-compute feature
//! (specs/pathways; Requirements 2, 3, 6, 9).
//!
//! This crate is intentionally dependency-light (errors, identity, serde, tokio) so every backend
//! adapter can depend on it without a cycle — the same role `pw-backend` plays for storage. It owns:
//!
//! - [`PathwaySpec`]/[`Capabilities`] and the single capability gate [`PathwaySpec::validate_against`];
//! - the [`ComputeStatus`] state machine ([`can_transition`]);
//! - the [`VmBackend`] trait and its [`BackendRegistry`];
//! - the in-process [`MockBackend`] and the [`run_conformance`] suite;
//! - the [`Delegator`] seam for minting a Pathway's short-lived identity.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod backend;
pub mod conformance;
pub mod delegate;
pub mod mock;
pub mod spec;
pub mod status;

pub use backend::{BackendRegistry, VmBackend};
pub use conformance::run_conformance;
pub use delegate::{DelegatedCreds, Delegator};
pub use mock::{MockBackend, MockControls};
pub use spec::{
    Capabilities, ConnectInfo, EgressMode, EgressPolicy, ImageKind, ImageSource, InjectedIdentity,
    NetworkMode, PathwaySpec, VmHandle,
};
pub use status::{can_transition, ComputeStatus};

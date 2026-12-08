//! `pw-pathways` — the backend-agnostic core of the Pathways ephemeral-compute feature
//! (specs/pathways; Requirements 2, 3, 6, 9).
//!
//! Backend adapters share these contracts without depending on the orchestrator service. It owns:
//!
//! - [`PathwaySpec`]/[`Capabilities`] and the single capability gate [`PathwaySpec::validate_against`];
//! - signed qualification profiles and live runtime authority checks;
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
pub mod protected;
pub mod qualification;
pub mod recovery;
pub mod scope;
pub mod spec;
pub mod bootstrap;
pub mod runtime;
pub use runtime::RuntimeIdentity;

pub use bootstrap::{GuestBootstrap, BOOTSTRAP_VERSION, MAX_BOOTSTRAP_BYTES};

pub use scope::RuntimeScope;
pub mod status;

pub use backend::{
    host_usage_key, BackendRegistry, EffectFence, Placement, ReservationUsage, VmBackend,
};
pub use conformance::run_conformance;
pub use delegate::{DelegatedCreds, Delegator};
pub use mock::{MockBackend, MockControls};
pub use recovery::{
    AbsenceProof, InventoryEntry, InventoryPage, InventoryState, RecoveryIdentity,
    RecoveryRequest, RuntimeRecovery, INVENTORY_PAGE_SIZE,
};
pub use qualification::{
    CapabilityProfile, ProbeResult, ProfileFiles, QualificationInputs, QualificationRecord,
    QualifiedProfile, QualifiedRuntime, RuntimeMeasurement, Topology,
};
pub use spec::{
    Capabilities, ConnectInfo, EgressMode, EgressPolicy, EgressPolicySnapshot, EgressStatus,
    ImageKind, ImageSource, InjectedIdentity,
    NetworkMode, PathwaySpec, VmHandle,
};
pub use status::{can_transition, ComputeStatus};

#[cfg(test)]
mod qualification_tests;

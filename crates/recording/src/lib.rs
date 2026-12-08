//! Durable session recording (specs/session-recording).
//!
//! This crate turns the thin [`pw_session::Recorder`] contract into a durable, replayable recording
//! subsystem backed by the cluster [`pw_backend::Backend`]:
//!
//! - [`format`] — the on-disk event format (byte-exact stored events; asciicast v2 rendering).
//! - [`index`] — recording metadata records, lifecycle state, and backend key layout.
//! - [`BackendRecorder`] — stamps timing, buffers, and appends chunks to the backend.
//! - [`PolicyRecorder`] — applies the configured failure policy around a recorder.
//! - [`RecordingStore`] — the read side: list/filter, fetch metadata, stream events, export.
//! - [`run_retention_sweep`] — the coordinated retention deletion pass.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod format;
pub mod frames;
pub mod index;

mod policy;
mod recorder;
mod retention;
mod store;

pub use frames::{replay_frames, ForwardingRecorder, RecordingFrame};
pub use policy::{FailurePolicy, PolicyRecorder, TeardownHook};
pub use recorder::{recover_interrupted, recover_interrupted_page, BackendRecorder};
pub use retention::run_retention_sweep;
pub use store::{Page, RecordingStore};

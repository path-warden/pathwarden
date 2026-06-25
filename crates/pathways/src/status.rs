//! The Pathway compute-status state machine (design.md §4.4; Requirements 6.1, 6.5).
//!
//! Transitions are validated by [`can_transition`]; the orchestrator rejects an invalid transition
//! without mutating the record. Keeping the edge set in one pure function makes it exhaustively
//! unit-testable.

use serde::{Deserialize, Serialize};

/// The lifecycle state of a Pathway's runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeStatus {
    /// Record created; provisioning not yet started.
    Pending,
    /// The backend is materializing the runtime.
    Provisioning,
    /// The runtime is up and reachable through its tunnel.
    Ready,
    /// Teardown is in progress.
    Terminating,
    /// Teardown complete (terminal).
    Terminated,
    /// An unrecoverable failure (may still be retried into `Terminating` for cleanup).
    Failed,
}

impl ComputeStatus {
    /// Whether this is a terminal state for which no further runtime work is expected.
    pub fn is_terminal(self) -> bool {
        matches!(self, ComputeStatus::Terminated)
    }

    /// Whether a Pathway in this state still has (or may still have) a live runtime to reach or reap.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            ComputeStatus::Pending
                | ComputeStatus::Provisioning
                | ComputeStatus::Ready
                | ComputeStatus::Terminating
        )
    }
}

/// Whether `to` is a permitted successor of `from`. Mirrors the design's state diagram exactly.
pub fn can_transition(from: ComputeStatus, to: ComputeStatus) -> bool {
    use ComputeStatus::*;
    matches!(
        (from, to),
        (Pending, Provisioning)
            | (Provisioning, Ready)
            | (Provisioning, Failed)
            | (Ready, Terminating)
            | (Terminating, Terminated)
            | (Pending, Failed)
            | (Ready, Failed)
            | (Terminating, Failed)
            | (Failed, Terminating)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::ComputeStatus::*;
    use super::*;

    const ALL: [ComputeStatus; 6] = [
        Pending,
        Provisioning,
        Ready,
        Terminating,
        Terminated,
        Failed,
    ];

    /// The complete set of valid edges. The exhaustive test below asserts every pair NOT in this set
    /// is rejected — so flipping any single edge (add or remove) fails a test.
    const VALID: [(ComputeStatus, ComputeStatus); 9] = [
        (Pending, Provisioning),
        (Provisioning, Ready),
        (Provisioning, Failed),
        (Ready, Terminating),
        (Terminating, Terminated),
        (Pending, Failed),
        (Ready, Failed),
        (Terminating, Failed),
        (Failed, Terminating),
    ];

    #[test]
    fn every_valid_edge_is_permitted() {
        for (from, to) in VALID {
            assert!(can_transition(from, to), "{from:?} -> {to:?} should be valid");
        }
    }

    #[test]
    fn every_invalid_edge_is_rejected() {
        for &from in &ALL {
            for &to in &ALL {
                let expected = VALID.contains(&(from, to));
                assert_eq!(
                    can_transition(from, to),
                    expected,
                    "{from:?} -> {to:?} expected valid={expected}"
                );
            }
        }
    }

    #[test]
    fn self_transitions_are_rejected() {
        for &s in &ALL {
            assert!(!can_transition(s, s), "{s:?} -> {s:?} must be rejected");
        }
    }

    #[test]
    fn terminated_is_terminal_and_has_no_successors() {
        assert!(Terminated.is_terminal());
        for &to in &ALL {
            assert!(!can_transition(Terminated, to));
        }
    }

    #[test]
    fn liveness_classification() {
        assert!(Pending.is_live());
        assert!(Provisioning.is_live());
        assert!(Ready.is_live());
        assert!(Terminating.is_live());
        assert!(!Terminated.is_live());
        assert!(!Failed.is_live());
    }
}

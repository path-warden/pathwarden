//! Counts reflect accepted delivery records, not a live provider probe. This
//! projection cannot authorize cleanup or manufacture a successful readback.
use crate::okta::{
    assignment::{
        diagnostics::{self, Failure},
        Edge, Phase,
    },
    governance::Governance,
    Lifecycle,
};
use pw_backend::Condition;
use pw_errs::Result;

#[derive(Default)]
pub(super) struct Counts {
    pub pending_grants: usize,
    pub confirmed: usize,
    pub revokes: usize,
    pub failed: usize,
    pub oldest: Option<u64>,
    pub unknown_age: bool,
    pub last: Option<(u64, Failure)>,
}

impl Counts {
    pub async fn observe(
        &mut self,
        ctx: &Governance<'_>,
        edge: &Edge,
        revision: &str,
        state: Lifecycle,
        now: u64,
    ) -> Result<Condition> {
        let (health, fence) = diagnostics::current(ctx, edge, revision).await?;
        if let Some((at, failure)) = health.and_then(|r| r.failure.map(|f| (r.at, f))) {
            self.failed += 1;
            if self.last.is_none_or(|(previous, _)| at >= previous) {
                self.last = Some((at, failure));
            }
        }
        let expired = edge.approval.expires_at <= now;
        let ending = state == Lifecycle::Paused || expired;
        match (edge.phase, ending) {
            (Phase::Drained, _) | (Phase::Ready, true) => (), // no remote exposure
            (Phase::RevokeDispatched, _) | (Phase::Confirmed | Phase::GrantDispatched, true) => {
                self.revokes += 1;
                let since = edge
                    .revoke_started_at
                    .or_else(|| expired.then_some(edge.approval.expires_at));
                if let Some(time) = since {
                    self.oldest = Some(self.oldest.map_or(time, |old| old.min(time)));
                } else {
                    self.unknown_age = true;
                }
            }
            (Phase::Confirmed, false) => self.confirmed += 1,
            (Phase::Ready | Phase::GrantDispatched, false) => self.pending_grants += 1,
        }
        Ok(fence)
    }
}

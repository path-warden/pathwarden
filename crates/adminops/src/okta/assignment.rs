//! Journal a single, explicitly delegated direct assignment before delivery.
//! Provider success is never a receipt: a later independent read advances the phase.
use super::{
    governance::{review::Approval, Governance},
    Integration, IntegrationMode, Privilege,
};
use pw_backend::{authority::AdmissionChecks, Condition};
use pw_errs::{Error, Result};
use pw_okta_client::{catalog::Kind, AppAssignmentWriter, AssignmentState};
use serde::{Deserialize, Serialize};

pub(super) mod diagnostics;
use diagnostics::{record, Failure};
mod registrations;
pub use registrations::Writers;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Ready,
    GrantDispatched,
    Confirmed,
    RevokeDispatched,
    Drained,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Edge {
    pub kind: Kind,
    pub id: String,
    pub user: String,
    pub approval: Approval,
    pub enrollment_revision: u64,
    #[serde(default)]
    pub consented_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_started_at: Option<u64>,
    pub org: String,
    pub origin: String,
    pub workforce_app: String,
    pub preview_id: String,
    pub owns_direct_edge: bool,
    pub phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Delivery {
    Expired,
    Confirmed,
    PendingReadback,
    NeedsOwnershipReview,
    Drained,
    Inherited,
}

pub(super) fn key(ctx: &Governance<'_>, kind: &Kind, id: &str, user: &str) -> String {
    ctx.key(
        match kind {
            Kind::App => "app-edges",
            Kind::Group => "group-edges",
        },
        &format!("{id}/{user}"),
    )
}

/// Missing/changed authority is not the same as an incomplete observation.
pub(super) struct Desired {
    pub same_decision: bool,
    pub retain_nested: bool,
    pub fresh_until: u64,
}

pub(super) struct Run<'a> {
    pub writer: &'a AppAssignmentWriter,
    pub enrollment: &'a Integration,
    pub edge: Edge,
    pub fence: Condition,
    pub checks: AdmissionChecks,
    pub desired: Desired,
}
impl Run<'_> {
    pub(super) async fn deliver(
        mut self,
        ctx: &Governance<'_>,
        clock: impl Fn() -> Result<u64>,
    ) -> Result<Delivery> {
        let e = self.enrollment;
        let edge = &mut self.edge;
        let withdrawing = e.lifecycle == super::Lifecycle::Paused && !self.desired.same_decision;
        if !(withdrawing || (e.enabled && e.lifecycle == super::Lifecycle::Active))
            || e.mode != IntegrationMode::Managed
            || !e.prerequisites.writer
            || e.org_id != edge.org
            || e.org_origin != edge.origin
            || e.workforce_app_id != edge.workforce_app
            || self.writer.enrolled_scope() != (edge.origin.as_str(), edge.workforce_app.as_str())
        {
            return Err(Error::access_denied("writer outside accepted consent"));
        }
        let key = key(ctx, &edge.kind, &edge.id, &edge.user);
        let mut checks = self.checks;
        let ended = || -> Result<bool> {
            Ok(!self.desired.same_decision || clock()? >= edge.approval.expires_at)
        };
        if edge.phase == Phase::Drained {
            ctx.verify(checks, vec![self.fence]).await?;
            return Ok(Delivery::Drained);
        }
        let observed = if edge.phase == Phase::Ready && ended()? {
            AssignmentState::Absent
        } else {
            match self.writer.read_target(&edge.kind, &edge.id, &edge.user).await {
                Ok(observation) => observation,
                Err(_) => {
                    record(ctx, edge, &self.fence, &checks, Some(Failure::ReadbackUnavailable)).await?;
                    return Err(Error::unavailable("assignment readback unavailable"));
                }
            }
        };
        let done = ended()?;
        let result = match (edge.phase, observed, done) {
            (Phase::Ready, _, true) => Ok((Phase::Drained, Delivery::Expired)),
            (Phase::Ready | Phase::Confirmed, AssignmentState::Absent, false)
                if edge.owns_direct_edge =>
            {
                Ok((Phase::GrantDispatched, Delivery::PendingReadback))
            }
            (Phase::Ready, AssignmentState::Inherited, false) => Err(Delivery::Inherited),
            (Phase::Confirmed, AssignmentState::Inherited, false) => {
                Ok((Phase::Ready, Delivery::Inherited))
            }
            (Phase::GrantDispatched | Phase::Confirmed, AssignmentState::Direct, true)
                if self.desired.retain_nested => Err(Delivery::NeedsOwnershipReview),
            (Phase::GrantDispatched | Phase::Confirmed, AssignmentState::Direct, true)
                if edge.owns_direct_edge =>
            {
                Ok((Phase::RevokeDispatched, Delivery::PendingReadback))
            }
            (Phase::GrantDispatched, AssignmentState::Direct, false) if edge.owns_direct_edge => {
                Ok((Phase::Confirmed, Delivery::Confirmed))
            }
            (Phase::Confirmed, AssignmentState::Direct, false) => Err(Delivery::Confirmed),
            (Phase::GrantDispatched, AssignmentState::Absent | AssignmentState::Inherited, _) => {
                Err(Delivery::PendingReadback)
            }
            (Phase::Confirmed, AssignmentState::Absent | AssignmentState::Inherited, true)
            | (Phase::RevokeDispatched, AssignmentState::Absent | AssignmentState::Inherited, _) => {
                Ok((Phase::Drained, Delivery::Drained))
            }
            (Phase::RevokeDispatched, AssignmentState::Direct, _) => Err(Delivery::PendingReadback),
            _ => Err(Delivery::NeedsOwnershipReview),
        };
        let (next, status) = match result {
            Ok(t) => t,
            Err(status) => {
                if status != Delivery::PendingReadback {
                    let failure = (status == Delivery::NeedsOwnershipReview).then_some(Failure::OwnershipReview);
                    record(ctx, edge, &self.fence, &checks, failure).await?;
                }
                ctx.verify(checks, vec![self.fence]).await?;
                return Ok(if status == Delivery::Confirmed && ended()? {
                    Delivery::Expired
                } else {
                    status
                });
            }
        };
        let grant = next == Phase::GrantDispatched;
        let grant_deadline = edge.approval.expires_at.min(self.desired.fresh_until);
        if grant && (clock()? >= grant_deadline || e.revision != edge.enrollment_revision) {
            record(ctx, edge, &self.fence, &checks, Some(Failure::StaleAuthority)).await?;
            return Err(Error::access_denied(
                "fresh decision and observations required to grant",
            ));
        }
        if next == Phase::RevokeDispatched {
            checks.extend(ctx.lifecycle_admit(Privilege::Cleanup).await?.1);
        }
        let request = if grant || next == Phase::RevokeDispatched {
            match self.writer.prepare_target(&edge.kind, &edge.id, &edge.user, grant).await {
                Ok(request) => Some(request),
                Err(_) => {
                    record(ctx, edge, &self.fence, &checks, Some(Failure::WriterUnavailable)).await?;
                    return Err(Error::unavailable("assignment writer unavailable"));
                }
            }
        } else {
            None
        };
        let event = match next {
            Phase::GrantDispatched => "okta.assignment.grant_intent",
            Phase::RevokeDispatched => "okta.assignment.revoke_intent",
            Phase::Ready => "okta.assignment.inherited",
            Phase::Confirmed => "okta.assignment.confirmed",
            Phase::Drained => "okta.assignment.drained",
        };
        if grant && clock()? >= grant_deadline {
            return Err(Error::access_denied("grant window closed"));
        }
        if next == Phase::RevokeDispatched {
            edge.revoke_started_at = Some(clock()?);
        }
        edge.phase = next;
        let revision = ctx
            .publish(
                key.clone(),
                edge,
                checks.clone(),
                vec![self.fence],
                event,
                None,
            )
            .await?;
        if let Some(request) = request {
            // Fence the exact intent, governance, subject, role and session again after
            // journaling. A lost reply leaves an unresolved intent, never an automatic retry.
            let intent = Condition::Revision { key: ctx.physical(key)?, revision };
            checks.add_conditions(vec![intent.clone()]);
            let retirement_checks = checks.clone();
            let outcome = checks
                .commit(|conditions| async move {
                    ctx.backend.watermark(&conditions).await?;
                    if !grant || clock()? < grant_deadline {
                        Ok(Some(request.send().await.is_ok()))
                    } else {
                        // The provider call is known not to have started. Retire the
                        // journaled intent rather than leaving an unbounded pending grant.
                        Ok(None)
                    }
                })
                .await?;
            if outcome == Some(false) {
                record(ctx, edge, &intent, &retirement_checks, Some(Failure::OutcomeUnknown)).await?;
            }
            if grant && outcome.is_none() {
                edge.phase = Phase::Drained;
                // retirement_checks contains the post-publication intent revision.
                ctx.publish(
                    self::key(ctx, &edge.kind, &edge.id, &edge.user),
                    edge,
                    retirement_checks,
                    vec![],
                    "okta.assignment.drained",
                    None,
                )
                .await?;
                return Ok(Delivery::Expired);
            }
        }
        Ok(status)
    }
}

#[cfg(test)]
mod tests;

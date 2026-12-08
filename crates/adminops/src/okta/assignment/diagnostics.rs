//! Non-authorizing delivery observations. A failed read must never advance the
//! assignment's intent revision (another replica may be about to send it).
use super::{Edge, Governance};
use pw_backend::{authority::AdmissionChecks, Condition};
use pw_errs::{Error, Result};
use pw_okta_client::catalog::Kind;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::okta) enum Failure {
    ReadbackUnavailable,
    WriterUnavailable,
    OutcomeUnknown,
    OwnershipReview,
    StaleAuthority,
}

impl Failure {
    fn event(self) -> &'static str {
        match self {
            Self::ReadbackUnavailable => "okta.assignment.readback_unavailable",
            Self::WriterUnavailable => "okta.assignment.writer_unavailable",
            Self::OutcomeUnknown => "okta.assignment.outcome_unknown",
            Self::OwnershipReview => "okta.assignment.ownership_review",
            Self::StaleAuthority => "okta.assignment.stale_authority",
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(in crate::okta) struct Observation {
    revision: String,
    pub at: u64,
    pub failure: Option<Failure>,
}

fn key(ctx: &Governance<'_>, edge: &Edge) -> String {
    let domain = match edge.kind {
        Kind::App => "app-delivery-status",
        Kind::Group => "group-delivery-status",
    };
    ctx.key(domain, &format!("{}/{}", edge.id, edge.user))
}

pub(in crate::okta) async fn current(
    ctx: &Governance<'_>,
    edge: &Edge,
    revision: &str,
) -> Result<(Option<Observation>, Condition)> {
    let (row, fence) = ctx.load::<Observation>(&key(ctx, edge)).await?;
    Ok((row.filter(|r| r.revision == revision), fence))
}

pub(in crate::okta) async fn record(
    ctx: &Governance<'_>,
    edge: &Edge,
    fence: &Condition,
    checks: &AdmissionChecks,
    failure: Option<Failure>,
) -> Result<()> {
    let Condition::Revision { revision, .. } = fence else {
        return Err(Error::access_denied("accepted assignment required"));
    };
    let (prior, guard) = current(ctx, edge, revision).await?;
    if prior.and_then(|r| r.failure) == failure {
        return Ok(());
    }
    let row = Observation {
        revision: revision.clone(),
        at: crate::okta::governance::writes::clock()?,
        failure,
    };
    ctx.save(
        key(ctx, edge),
        &row,
        checks.clone(),
        vec![fence.clone(), guard],
        failure.map_or("okta.assignment.readback_restored", Failure::event),
    )
    .await
}

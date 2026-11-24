//! Write consent is an exact-edge capability; enabling managed mode alone grants nothing.
use super::{
    decode,
    review::{self, Approval},
    Governance,
};
use crate::okta::{
    assignment::{self, Desired, Edge, Phase, Run},
    IntegrationMode, Privilege,
};
use pw_errs::{Error, Result};
use pw_okta_client::{catalog::Kind, AssignmentState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Op {
    Preview,
    Confirm,
    Reconcile,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    op: Op,
    kind: Kind,
    id: String,
    upstream_id: String,
    preview_id: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Plan {
    preview_id: String,
    actor: String,
    enrollment_revision: u64,
    catalog_version: u64,
    policy_version: u64,
    approval: Approval,
    valid_until: u64,
}
pub(in crate::okta) fn clock() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Error::unavailable("system clock unavailable"))
}
fn conflict() -> Error {
    Error::already_exists("write preview changed or already consumed")
}
pub(in crate::okta) fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(in crate::okta) async fn reconcile(
    ctx: &Governance<'_>,
    writers: &assignment::Writers,
    kind: Kind,
    id: &str,
    user: &str,
) -> Result<assignment::Delivery> {
    let (enrollment, checks) = ctx.admit(Privilege::EnableWrites).await?;
    let writer = writers.for_enrollment(&enrollment)?;
    let key = assignment::key(ctx, &kind, &id, &user);
    let (edge, fence) = ctx.load::<Edge>(&key).await?;
    let edge = edge.ok_or_else(|| Error::access_denied("no accepted obligation"))?;
    if edge.kind != kind || edge.id != id || edge.user != user {
        return Err(Error::access_denied("edge identity mismatch"));
    }
    let o = review::observation(ctx, &kind, &id, &user).await?;
    let mut checks = checks;
    checks.add_conditions(o.checks);
    // An expired workforce observation cannot justify a new grant or repair. It
    // is not evidence that an existing membership should be revoked.
    let fresh_until = if o.approval.is_some() {
        o.fresh_until.min(
            super::super::schedule::health(ctx.backend, ctx.audit, &enrollment)
                .await?
                .grant_deadline(),
        )
    } else {
        o.fresh_until
    };
    let now = clock()?;
    if edge.phase != Phase::Drained
        && o.approval
            .as_ref()
            .is_some_and(|current| current != &edge.approval && current.expires_at > now)
    {
        // A successor decision is neither authority to reuse this consent nor
        // evidence that an independently desired assignment may be removed.
        assignment::diagnostics::record(ctx, &edge, &fence, &checks, Some(assignment::diagnostics::Failure::OwnershipReview)).await?;
        ctx.verify(checks, vec![fence]).await?;
        return Ok(assignment::Delivery::NeedsOwnershipReview);
    }
    let desired = Desired {
        same_decision: o.approval.as_ref() == Some(&edge.approval),
        retain_nested: o.retain_nested,
        fresh_until,
    };
    Run {
        writer,
        enrollment: &enrollment,
        edge,
        fence,
        checks,
        desired,
    }
    .deliver(ctx, clock)
    .await
}

pub async fn command(
    ctx: &Governance<'_>,
    writers: &assignment::Writers,
    input: Value,
) -> Result<Value> {
    let Command {
        op,
        kind,
        id,
        upstream_id: user,
        preview_id,
    } = decode(input)?;
    if !identifier(&id) || !identifier(&user) || (op == Op::Confirm) != preview_id.is_some() {
        return Err(Error::bad_parameter(
            "exact target, subject and operation required",
        ));
    }
    if op == Op::Reconcile {
        return reconcile(ctx, writers, kind, &id, &user)
            .await
            .map(|status| json!({"status": status}));
    }
    let (mut enrollment, mut checks) = ctx.admit(Privilege::EnableWrites).await?;
    let writer = writers.for_enrollment(&enrollment)?;
    let key = assignment::key(ctx, &kind, &id, &user);
    let (edge, fence) = ctx.load::<Edge>(&key).await?;
    let o = review::observation(ctx, &kind, &id, &user).await?;
    checks.add_conditions(o.checks);
    // An expired workforce observation cannot justify a new grant or repair. It
    // is not evidence that an existing membership should be revoked.
    let fresh_until = if o.approval.is_some() {
        o.fresh_until.min(super::super::schedule::health(ctx.backend, ctx.audit, &enrollment).await?.grant_deadline())
    } else {
        o.fresh_until
    };
    let pk = ctx.key(
        match kind {
            Kind::App => "app-write-previews",
            Kind::Group => "group-write-previews",
        },
        &format!("{id}/{user}"),
    );
    let (stored, pc) = ctx.load::<Plan>(&pk).await?;
    let checked_at = clock()?;
    if op == Op::Confirm
        && !stored.as_ref().is_some_and(|p| {
            Some(&p.preview_id) == preview_id.as_ref()
                && p.actor == ctx.actor()
                && p.valid_until > checked_at
                && p.enrollment_revision == enrollment.revision
                && p.policy_version == o.policy_version
                && p.catalog_version == o.catalog_version
                && o.approval.as_ref() == Some(&p.approval)
        })
    {
        return Err(conflict());
    }
    let approval = o
        .approval
        .ok_or_else(|| Error::access_denied("current approved decision required"))?;
    if edge.as_ref().is_some_and(|e| {
        e.phase != Phase::Drained
            || e.approval == approval
            || preview_id.as_ref() == Some(&e.preview_id)
    }) {
        return Err(conflict());
    }
    let deadline = fresh_until.min(approval.expires_at);
    if clock()? >= deadline {
        return Err(conflict());
    }
    if o.catalog_basis.is_some() {
        return Err(Error::access_denied(
            "existing direct or inherited assignment is independent",
        ));
    }
    let observed = writer
        .read_target(&kind, &id, &user)
        .await
        .map_err(|_| Error::unavailable("cannot verify proposed assignment"))?;
    if observed != AssignmentState::Absent {
        if let (Op::Confirm, Some(mut plan)) = (&op, stored) {
            // A conflicting read retires the preview even if the external edge
            // disappears again before its original deadline.
            plan.valid_until = 0;
            ctx.save(pk, &plan, checks, vec![fence, pc], "okta.assignment.preview_invalidated").await?;
        }
        return Err(conflict());
    }
    let now = clock()?;
    if now >= deadline {
        return Err(conflict());
    }
    let scope = match kind {
        Kind::App => "okta.apps.manage",
        Kind::Group => "okta.groups.manage",
    };
    if op == Op::Preview {
        let plan = Plan {
            preview_id: crate::random_token()?,
            actor: ctx.actor().into(),
            enrollment_revision: enrollment.revision,
            catalog_version: o.catalog_version,
            policy_version: o.policy_version,
            valid_until: deadline.min(now.saturating_add(120)),
            approval,
        };
        let response = json!({"preview_id":plan.preview_id,"kind":kind,"id":id,"upstream_id":user,"change":"grant_direct","ownership":"delegate this previously absent direct edge, including repair and removal; never adopt existing access","required_scope":scope,"revision":enrollment.revision,"policy_version":plan.policy_version,"catalog_version":plan.catalog_version,"decision_version":plan.approval.version,"grant_expires_at":plan.approval.expires_at,"preview_expires_at":plan.valid_until});
        ctx.save(
            pk,
            &plan,
            checks,
            vec![fence, pc],
            "okta.assignment.previewed",
        )
        .await?;
        return Ok(response);
    }
    let plan = stored.ok_or_else(conflict)?;
    if now >= plan.valid_until {
        return Err(conflict());
    }
    let promote = enrollment.mode == IntegrationMode::ReadOnly;
    if promote {
        enrollment.mode = IntegrationMode::Managed;
        enrollment.revision = enrollment
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::internal("integration revision exhausted"))?;
        enrollment.prerequisites.writer = true;
        enrollment.writer_credential_ref = Some("deployment:assignment-writer".into());
    }
    let revision = enrollment.revision;
    let edge = Edge {
        kind,
        id,
        user,
        approval,
        enrollment_revision: revision,
        consented_at: Some(now),
        revoke_started_at: None,
        org: enrollment.org_id.clone(),
        origin: enrollment.org_origin.clone(),
        workforce_app: enrollment.workforce_app_id.clone(),
        preview_id: plan.preview_id,
        owns_direct_edge: true,
        phase: Phase::Ready,
    };
    ctx.publish(
        key,
        &edge,
        checks,
        vec![fence, pc],
        "okta.assignment.consented",
        promote.then_some(super::Companion::Promotion(&enrollment)),
    )
    .await?;
    Ok(json!({"revision":revision,"status":"consented"}))
}

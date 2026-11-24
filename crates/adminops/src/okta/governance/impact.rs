//! Read-only, redacted impact projection for governance policy changes.
use super::{catalog, policy, review, Governance};
use crate::okta::assignment;
use pw_backend::Condition;
use pw_errs::Result;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ImpactRow {
    pub kind: catalog::Kind,
    pub id: String,
    pub name: String,
    pub disposition: &'static str,
    pub direct_assignments: u64,
    pub inherited_assignments: u64,
    pub approved_requests: u64,
    pub pending_requests: u64,
    pub stale_managed_grants: u64,
    pub retained_provider_assignments: u64,
    pub residual_obligations: u64,
}

pub(super) async fn assess(
    ctx: &Governance<'_>,
    old: &[policy::List],
    new: &[policy::List],
    catalog: &catalog::Catalog,
) -> Result<(Vec<ImpactRow>, Vec<Condition>)> {
    let mut conditions = Vec::new();
    let mut rows = Vec::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| pw_errs::Error::unavailable("system clock unavailable"))?
        .as_secs();
    for prior in old.iter().filter(|l| l.active) {
        let index = new
            .binary_search_by(|row| (&row.kind, &row.id).cmp(&(&prior.kind, &prior.id)))
            .map_err(|_| pw_errs::Error::internal("projection lost a governed list"))?;
        let next = &new[index];
        if next.active && prior.scope_version == next.scope_version {
            continue;
        }
        let disposition = if next.active {
            "scope_changed"
        } else {
            "retired"
        };
        rows.push(project(ctx, prior, disposition, catalog, now, &mut conditions).await?);
    }
    Ok((rows, conditions))
}

async fn project(
    ctx: &Governance<'_>,
    list: &policy::List,
    disposition: &'static str,
    catalog: &catalog::Catalog,
    now: u64,
    conditions: &mut Vec<Condition>,
) -> Result<ImpactRow> {
    let (direct, inherited) = catalog
        .targets
        .binary_search_by(|t| (&t.kind, &t.id).cmp(&(&list.kind, &list.id)))
        .ok()
        .map(|i| {
            let target = &catalog.targets[i];
            let direct = target
                .members
                .values()
                .filter(|b| matches!(b, catalog::Basis::Direct))
                .count() as u64;
            (direct, target.members.len() as u64 - direct)
        })
        .unwrap_or((0, 0));
    let (book, book_condition) = review::request_book(ctx, &list.kind, &list.id).await?;
    conditions.push(book_condition);
    let mut approved = 0;
    let mut pending = 0;
    let mut stale = 0;
    let mut residual = 0;
    for (user, request) in &book {
        if list.review_due > now
            && request.scope_version == list.scope_version
            && request.expires_at > now
        {
            match request.status {
                review::Status::Approved => approved += 1,
                review::Status::Pending => pending += 1,
                review::Status::Denied | review::Status::Withdrawn => {}
            }
        }
        let (edge, condition) = ctx
            .load::<assignment::Edge>(&assignment::key(ctx, &list.kind, &list.id, user))
            .await?;
        conditions.push(condition);
        let Some(edge) = edge else {
            continue;
        };
        if edge.phase != assignment::Phase::Drained {
            residual += 1;
            // Even a still-approved edge loses its previous scope authority on relabel.
            if edge.approval.scope_version == list.scope_version {
                stale += 1;
            }
        }
    }
    Ok(ImpactRow {
        kind: list.kind.clone(),
        id: list.id.clone(),
        name: list.name.clone(),
        disposition,
        direct_assignments: direct,
        inherited_assignments: inherited,
        approved_requests: approved,
        pending_requests: pending,
        stale_managed_grants: stale,
        retained_provider_assignments: direct + inherited,
        residual_obligations: residual,
    })
}

//! Scheduled delivery starts from accepted obligations, never from catalog members or previews.
use super::{accepted_snapshot, writes, Governance, IntegrationMode, Privilege, RevisionTarget};
use crate::okta::{
    assignment::{self, Edge, Phase, Writers},
    Lifecycle, OktaAuthority,
};
use pw_audit::Log;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use std::sync::Arc;

const PAGE: usize = 64;

async fn deliver(ctx: &Governance<'_>, writers: &Writers, item: &Item) -> Result<()> {
    let edge: Edge = ctx.accepted_item(item).await?;
    if item.key != ctx.physical(assignment::key(ctx, &edge.kind, &edge.id, &edge.user))? {
        return Err(Error::access_denied("assignment key mismatch"));
    }
    if edge.phase != Phase::Drained
        && writes::reconcile(ctx, writers, edge.kind, &edge.id, &edge.user).await?
            == assignment::Delivery::NeedsOwnershipReview
    {
        return Err(Error::access_denied("assignment ownership review required"));
    }
    Ok(())
}

/// Perform one pass for one deployment registration. Each edge re-enters the same
/// fenced decision path as manual reconciliation; enumeration is not write authority.
/// Paused enrollments require explicit lifecycle drain and are never swept here.
pub async fn sweep(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    authority: &OktaAuthority,
    writers: &Writers,
    cluster: &str,
    tenant: &str,
    integration_id: &str,
) -> Result<()> {
    let Some((e, _)) = accepted_snapshot(backend, audit, cluster, tenant, integration_id).await?
    else {
        return Ok(());
    };
    if e.mode != IntegrationMode::Managed
        || e.lifecycle != Lifecycle::Active
        || !e.enabled
        || !e.prerequisites.writer
    {
        return Ok(());
    }
    writers.for_enrollment(&e)?;
    let ctx = Governance::new(
        backend,
        audit,
        authority,
        RevisionTarget {
            cluster,
            tenant,
            integration_id,
            expected_revision: e.revision,
        },
    );
    let (_, checks) = ctx.admit(Privilege::EnableWrites).await?;
    let mut deferred = false;
    for domain in ["app-edges", "group-edges"] {
        let mut start = ctx.physical(ctx.key(domain, ""))?;
        let end = format!("{start}\u{7f}");
        loop {
            // Stop enumeration on role withdrawal, pause, or generation change.
            checks.check()?;
            backend.watermark(checks.conditions()).await?;
            let page = backend.get_range(&start, &end, PAGE).await?;
            for item in &page {
                // A failed provider read or an invalid edge must not starve other revokes.
                if deliver(&ctx, writers, item).await.is_err() {
                    deferred = true;
                }
            }
            if page.len() < PAGE {
                break;
            }
            if let Some(last) = page.last() {
                start.clone_from(&last.key);
                // Inclusive start; suffixes are hexadecimal. Avoid NUL in SQL text keys.
                start.push('!');
            }
        }
    }
    if deferred {
        Err(Error::unavailable("assignment delivery deferred"))
    } else {
        Ok(())
    }
}

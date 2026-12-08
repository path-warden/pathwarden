use super::*;
use crate::okta::governance::effective::Resolver;
use pw_backend::authority::AdmissionChecks;

pub(super) async fn discover(
    ctx: &Governance<'_>,
    scope: &Scope,
    subject: &ExternalSubject,
    eligible: impl Fn(&List) -> bool,
    checks: AdmissionChecks,
    mut predicates: Vec<Condition>,
) -> Result<Value> {
    let mut resolver = Resolver::new(ctx, &scope.policy, &scope.catalog, scope.time, subject);
    let mut rows = Vec::new();
    let mut valid_until = scope.catalog.observed_at.saturating_add(301);
    for list in scope.policy.lists.iter().filter(|l| l.active) {
        let target = scope.observed(&list.kind, &list.id)?;
        let basis = target.members.get(&subject.upstream_id);
        let access = resolver.resolve(&list.kind, &list.id).await?;
        let entitled = access.expires_at > scope.time;
        let can_request = eligible(list) && list.review_due > scope.time;
        if !entitled && basis.is_none() && !can_request {
            continue;
        }
        let record = resolver.record(&list.kind, &list.id).filter(|r| {
            r.requester == subject.subject
                && r.denial_generation == subject.denial_generation
                && r.scope_version == list.scope_version
        });
        let status = record.map(|r| match r.status {
            Status::Denied => "denied",
            Status::Withdrawn => "withdrawn",
            _ if r.expires_at <= scope.time => "expired",
            Status::Pending => "pending",
            Status::Approved => "approved",
        });
        let launch =
            entitled && basis.is_some() && list.kind == Kind::App && target.launch_url.is_some();
        if entitled {
            valid_until = valid_until.min(access.expires_at);
        }
        let member_grant = if entitled && access.direct_member {
            Some(policy::grant_id(ctx, &list.kind, &list.id)?)
        } else {
            None
        };
        rows.push(json!({"kind":list.kind,"id":list.id,"name":list.name,"requestable":can_request && !entitled && !matches!(status,Some("pending"|"approved")),"status":status,"request_version":record.map(|r|r.version),"expires_at":record.map(|r|r.expires_at),"local_entitled":entitled,"provider_confirmed":basis.is_some(),"assignment_basis":basis,"member_grant":member_grant,"basis_count":access.basis_count,"entitled_until":entitled.then_some(access.expires_at),"launchable":launch,"confirmed":launch}));
    }
    predicates.extend(resolver.into_conditions());
    ctx.verify(checks, predicates).await?;
    if now()? >= valid_until {
        return Err(denied());
    }
    Ok(json!({"apps":rows}))
}

pub(super) async fn launch(
    ctx: &Governance<'_>,
    scope: &Scope,
    subject: &ExternalSubject,
    kind: &Kind,
    id: &str,
    checks: AdmissionChecks,
    mut predicates: Vec<Condition>,
) -> Result<Value> {
    if *kind != Kind::App {
        return Err(denied());
    }
    let target = scope.observed(kind, id)?;
    if !target.members.contains_key(&subject.upstream_id) {
        return Err(denied());
    }
    let url = target.launch_url.as_ref().ok_or_else(denied)?;
    let mut resolver = Resolver::new(ctx, &scope.policy, &scope.catalog, scope.time, subject);
    let effective = resolver.resolve(kind, id).await?;
    if effective.expires_at <= scope.time {
        return Err(denied());
    }
    predicates.extend(resolver.into_conditions());
    ctx.verify(checks, predicates).await?;
    let time = now()?;
    if time >= effective.expires_at
        || !matches!(time.checked_sub(scope.catalog.observed_at), Some(0..=300))
    {
        return Err(denied());
    }
    Ok(json!({"url":url}))
}

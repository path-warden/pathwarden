use super::super::{effective, membership, Governance};
use super::{book_key, denied, now, reason_ok, subject, Book, ReviewCommand, Scope, Status};
use crate::okta::Privilege;
use jiff::{tz::TimeZone, ToSpan, Timestamp, Zoned};
use pw_errs::{Error, Result};
use serde_json::{json, Value};
fn certification_horizon(now: Zoned) -> Result<u64> {
    now.checked_add(6.months())
        .map_err(|_| Error::unavailable("review horizon unavailable"))
        .map(|value| value.timestamp().as_second().max(0) as u64)
}

fn certification_allowed(request_expires_at: Option<u64>, now: u64) -> bool {
    request_expires_at.is_none_or(|expiry| expiry > now)
}


pub async fn handle(ctx: &Governance<'_>, cmd: ReviewCommand) -> Result<Value> {
    let (_, mut checks) = ctx.admit(Privilege::Review).await?;
    let (scope, predicates) = Scope::read(ctx).await?;
    let (kind, id) = match &cmd {
        ReviewCommand::Pending { kind, id }
        | ReviewCommand::Approved { kind, id }
        | ReviewCommand::Members { kind, id }
        | ReviewCommand::Decide { kind, id, .. }
        | ReviewCommand::Remove { kind, id, .. }
        | ReviewCommand::Certify { kind, id, .. } => (kind.clone(), id.clone()),
    };
    let list = scope
        .policy
        .lists
        .iter()
        .find(|l| l.kind == kind && l.id == id && l.active)
        .ok_or_else(denied)?;
    let target = scope.observed(&kind, &id)?;
    if !list.owners.iter().any(|o| o == ctx.actor()) {
        return Err(denied());
    }
    let key = book_key(ctx, &kind, &id);
    let (book, c) = ctx.load::<Book>(&key).await?;
    let mut book = book.unwrap_or_default();
    checks.add_conditions(vec![c]);
    match cmd {
        ReviewCommand::Pending { .. } | ReviewCommand::Approved { .. } => {
            let status = if matches!(cmd, ReviewCommand::Pending { .. }) {
                Status::Pending
            } else {
                Status::Approved
            };
            let requests: Vec<_> = book.values().filter(|r| r.status == status && r.expires_at > scope.time && r.scope_version == list.scope_version)
                .map(|r| json!({"kind":kind,"id":id,"upstream_id":r.upstream_id,"version":r.version,"reason":r.reason,"expires_at":r.expires_at,"status":r.status,"requester":r.requester,"reviewer":r.reviewer,"decision_reason":r.decision_reason,"policy_version":r.policy_version})).collect();
            ctx.verify(checks, predicates).await?;
            Ok(json!({"requests":requests}))
        }
        ReviewCommand::Members { .. } => {
            let mk = membership::key(ctx, &kind, &id);
            let (records, mc) = ctx.load::<membership::Book>(&mk).await?;
            let records = records.unwrap_or_default();
            let users = target
                .members
                .keys()
                .chain(records.keys())
                .chain(
                    book.iter()
                        .filter(|(_, r)| r.status == Status::Approved)
                        .map(|(u, _)| u),
                )
                .cloned()
                .collect();
            let (rows, conditions) = effective::roster_access(
                ctx,
                &scope.policy,
                &scope.catalog,
                scope.time,
                &kind,
                &id,
                users,
            )
            .await?;
            checks.add_conditions(vec![mc]);
            checks.add_conditions(conditions);
            let mut members = Vec::new();
            for (user, (identity, access)) in rows {
                let basis = target.members.get(&user);
                let rec = records.get(&user);
                let req = book.get(&user);
                let approved = req.filter(|r| r.status == Status::Approved);
                let active = identity.as_ref().filter(|_| access.is_some());
                let live = approved.filter(|r| {
                    r.expires_at > scope.time
                        && r.scope_version == list.scope_version
                        && active.is_some_and(|s| {
                            r.requester == s.subject && r.denial_generation == s.denial_generation
                        })
                });
                let nested = access.as_ref().is_some_and(|e| e.nested_until > scope.time);
                if basis.is_none() && rec.is_none() && approved.is_none() && !nested {
                    continue;
                }
                let mirrored = effective::is_mirror(&scope.policy, &kind, &id, &user);
                let imported = req.is_none() && basis.is_some() && !mirrored;
                let removed = rec.is_some_and(|r| r.status == membership::Status::Removed);
                let certified = rec.filter(|r| {
                    r.status == membership::Status::Certified
                        && r.scope_version == list.scope_version
                        && active.is_some_and(|s| {
                            r.subject.as_ref() == Some(&s.subject)
                                && r.denial_generation == Some(s.denial_generation)
                        })
                });
                let due = certified
                    .and_then(|r| r.certified_until)
                    .unwrap_or(list.review_due);
                let local = access.as_ref().filter(|e| e.expires_at > scope.time);
                let nested_only = nested && !imported && live.is_none();
                let status = if live.is_some() {
                    "approved"
                } else if removed {
                    "removed"
                } else if mirrored {
                    "mirrored"
                } else if nested_only {
                    "nested_only"
                } else if let Some(r) = req {
                    match r.status {
                        Status::Pending => "pending",
                        Status::Approved => "expired",
                        Status::Denied => "denied",
                        Status::Withdrawn => "withdrawn",
                    }
                } else if certified.is_some() {
                    "certified"
                } else {
                    "imported"
                };
                let version = rec.map_or(0, |r| r.version);
                members.push(json!({"kind":kind,"id":id,"upstream_id":user,"status":status,"nested_only":nested_only,
                    "assignment_basis":basis,"provider_confirmed":basis.is_some(),"local_entitled":local.is_some(),"basis_count":local.map_or(0,|e|e.basis_count),"entitled_until":local.map(|e|e.expires_at),
                    "version":version,"removal_version":approved.map_or(version,|r|r.version),"review_due":due,"overdue":due<=scope.time,"expires_at":req.map(|r|r.expires_at),
                    "can_remove":approved.is_some() || (active.is_some() && imported && !removed),"can_certify":active.is_some_and(|s|s.subject!=ctx.actor()) && !removed && (imported||live.is_some()),
                    "requester":req.map(|r|&r.requester),"reviewer":rec.map(|r|r.actor.as_str()).or_else(||req.and_then(|r|r.reviewer.as_deref())),
                    "reason":req.map(|r|&r.reason),"decision_reason":rec.map(|r|r.reason.as_str()).or_else(||req.and_then(|r|r.decision_reason.as_deref())),
                    "policy_version":rec.map(|r|r.policy_version).or_else(||req.map(|r|r.policy_version))}));
            }
            ctx.verify(checks, predicates).await?;
            Ok(
                json!({"members":members,"review_due":list.review_due,"overdue":list.review_due <= scope.time}),
            )
        }
        ReviewCommand::Remove {
            upstream_id,
            expected_version,
            reason,
            ..
        } => {
            if !reason_ok(&reason) {
                return Err(Error::bad_parameter("removal reason required"));
            }
            let mk = membership::key(ctx, &kind, &id);
            let (records, mc) = ctx.load::<membership::Book>(&mk).await?;
            let mut records = records.unwrap_or_default();
            let prior = records.get(&upstream_id);
            if !book
                .get(&upstream_id)
                .is_some_and(|r| r.status == Status::Approved)
                && (prior.is_some_and(|r| r.version != expected_version)
                    || prior.is_none() && expected_version != 0)
            {
                return Err(Error::already_exists("membership changed"));
            }
            if let Some(r) = book.get_mut(&upstream_id) {
                if r.status == Status::Approved {
                    if r.version != expected_version {
                        return Err(Error::already_exists("approval changed"));
                    }
                    r.version = r
                        .version
                        .checked_add(1)
                        .ok_or_else(|| Error::internal("request version exhausted"))?;
                    r.status = Status::Withdrawn;
                    r.reviewer = Some(ctx.actor().into());
                    r.decision_reason = Some(reason);
                    let result = json!({"status":r.status,"version":r.version});
                    ctx.save(key, &book, checks, predicates, "okta.governance.removed")
                        .await?;
                    return Ok(result);
                }
            }
            if !target.members.contains_key(&upstream_id)
                || book.contains_key(&upstream_id)
                || effective::is_mirror(&scope.policy, &kind, &id, &upstream_id)
                || prior.is_some_and(|r| r.status == membership::Status::Removed)
            {
                return Err(denied());
            }
            if prior.is_none() && records.len() >= 2048 {
                return Err(Error::bad_parameter("membership review limit reached"));
            }
            let version = match prior {
                Some(r) => r
                    .version
                    .checked_add(1)
                    .ok_or_else(|| Error::internal("membership version exhausted"))?,
                None => 1,
            };
            let (subject, subject_check) = subject(ctx, &upstream_id).await?;
            records.insert(
                upstream_id.clone(),
                membership::Record {
                    upstream_id: upstream_id.clone(),
                    actor: ctx.actor().into(),
                    requester: book.get(&upstream_id).map(|r| r.requester.clone()),
                    target: id.clone(),
                    policy_version: scope.policy.version,
                    scope_version: list.scope_version,
                    reason,
                    expires_at: list.review_due,
                    certified_until: None,
                    subject: Some(subject.subject),
                    denial_generation: Some(subject.denial_generation),
                    version,
                    status: membership::Status::Removed,
                },
            );
            checks.add_conditions(vec![mc, subject_check]);
            let result = json!({"status":"removed","version":version});
            ctx.save(
                mk,
                &records,
                checks,
                predicates,
                "okta.governance.membership_removed",
            )
            .await?;
            Ok(result)
        }
        ReviewCommand::Certify {
            upstream_id,
            expected_version,
            reason,
            ..
        } => {
            if !reason_ok(&reason) {
                return Err(Error::bad_parameter("certification reason required"));
            }
            let (subject, subject_check) = subject(ctx, &upstream_id).await?;
            if subject.subject == ctx.actor() {
                return Err(denied());
            }
            if let Some(r) = book.get(&upstream_id) {
                if r.status != Status::Approved
                    || r.scope_version != list.scope_version
                    || r.requester != subject.subject
                    || r.denial_generation != subject.denial_generation
                {
                    return Err(denied());
                }
            } else if !target.members.contains_key(&upstream_id)
                || effective::is_mirror(&scope.policy, &kind, &id, &upstream_id)
            {
                return Err(denied());
            }
            let mk = membership::key(ctx, &kind, &id);
            let (records, mc) = ctx.load::<membership::Book>(&mk).await?;
            let mut records = records.unwrap_or_default();
            let prior = records.get(&upstream_id);
            if prior.is_some_and(|r| {
                r.version != expected_version || r.status == membership::Status::Removed
            }) || prior.is_none() && expected_version != 0
                || !certification_allowed(book.get(&upstream_id).map(|r| r.expires_at), scope.time)
            {
                return Err(Error::already_exists("membership changed"));
            }
            if prior.is_none() && records.len() >= 2048 {
                return Err(Error::bad_parameter("membership review limit reached"));
            }
            let version = match prior {
                Some(r) => r
                    .version
                    .checked_add(1)
                    .ok_or_else(|| Error::internal("membership version exhausted"))?,
                None => 1,
            };
            let horizon = certification_horizon(Timestamp::now().to_zoned(TimeZone::UTC))?;
            records.insert(
                upstream_id.clone(),
                membership::Record {
                    upstream_id: upstream_id.clone(),
                    actor: ctx.actor().into(),
                    requester: book.get(&upstream_id).map(|r| r.requester.clone()),
                    target: id.clone(),
                    policy_version: scope.policy.version,
                    scope_version: list.scope_version,
                    reason,
                    expires_at: horizon,
                    certified_until: Some(horizon),
                    subject: Some(subject.subject),
                    denial_generation: Some(subject.denial_generation),
                    version,
                    status: membership::Status::Certified,
                },
            );
            checks.add_conditions(vec![mc, subject_check]);
            let result = json!({"status":"certified","version":version,"certified_until":horizon});
            ctx.save(
                mk,
                &records,
                checks,
                predicates,
                "okta.governance.membership_certified",
            )
            .await?;
            Ok(result)
        }
        ReviewCommand::Decide {
            upstream_id,
            approve,
            reason,
            expected_version,
            ..
        } => {
            let (s, c) = subject(ctx, &upstream_id).await?;
            let r = book.get_mut(&upstream_id).ok_or_else(denied)?;
            if ctx.actor() == s.subject
                || list.review_due <= now()?
                || r.requester != s.subject
                || r.denial_generation != s.denial_generation
                || r.expires_at <= now()?
                || r.scope_version != list.scope_version
            {
                return Err(denied());
            }
            if !reason_ok(&reason) {
                return Err(Error::bad_parameter("decision reason required"));
            }
            if r.version != expected_version || r.status != Status::Pending {
                return Err(Error::already_exists("request version or state changed"));
            }
            r.version = r
                .version
                .checked_add(1)
                .ok_or_else(|| Error::internal("request version exhausted"))?;
            r.status = if approve {
                Status::Approved
            } else {
                Status::Denied
            };
            r.policy_version = scope.policy.version;
            r.reviewer = Some(ctx.actor().into());
            r.decision_reason = Some(reason);
            checks.add_conditions(vec![c]);
            let response = json!({"version":r.version,"status":r.status});
            ctx.save(key, &book, checks, predicates, "okta.governance.reviewed")
                .await?;
            Ok(response)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{certification_allowed, certification_horizon};
    use jiff::{civil::DateTime, tz::TimeZone};

    #[test]
    fn a05_overdue_certification_renews_review_only() -> Result<(), Box<dyn std::error::Error>> {
        let now = DateTime::new(2026, 1, 15, 0, 0, 0, 0)?.to_zoned(TimeZone::UTC)?;
        let now_seconds = now.timestamp().as_second() as u64;
        let horizon = certification_horizon(now)?;
        assert!(horizon > now_seconds);
        assert!(certification_allowed(Some(now_seconds + 1), now_seconds));
        assert!(!certification_allowed(Some(now_seconds), now_seconds));
        assert!(!certification_allowed(Some(now_seconds - 1), now_seconds));
        Ok(())
    }
}
